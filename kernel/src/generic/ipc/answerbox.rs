//! QuarkOS IPC Answerbox with true blocking WaitQueue support.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use quark_abi::ipc::{
    IpcAnswer, IpcCall, IPC_CALL_ANSWERED, IPC_CALL_DISCARD_ANSWER, IPC_CALL_NOTIF,
};
use quark_abi::{CapHandle, Errno, TaskId};
use crate::generic::proc::thread::{ThreadPriority, ThreadState};
use crate::generic::proc::{schedule_yield, SCHEDULER};
use crate::generic::synch::{IrqSpinLock, WaitQueue};
use crate::hal::{CpuHal, CurrentCpu};
use super::call::IpcCallItem;

pub const MAX_CALLED_CALLS: usize = 256;
pub const MAX_PENDING_IPC_CALLS: usize = MAX_CALLED_CALLS;
pub const MAX_PENDING_ANSWERS: usize = 256;
pub const MAX_ANSWERED_CALLS: usize = 256;
pub const MAX_INFLIGHT_DATA_BYTES: usize = 1024 * 1024; // 1 MiB
pub const IRQ_RING_CAPACITY: usize = 64;

pub struct Answerbox {
    pub task_id: TaskId,
    pub closed: bool,
    pub inflight_data_bytes: usize,
    pub called_calls: VecDeque<IpcCallItem>,
    pub answered_calls: VecDeque<IpcCallItem>,
    pub pending_answers: VecDeque<IpcCallItem>,
    pub irq_ring: [Option<(u32, usize, CapHandle)>; IRQ_RING_CAPACITY],
    pub irq_head: usize,
    pub irq_tail: usize,
    pub irq_count: usize,
    pub waitq: WaitQueue,
}

impl Answerbox {
    pub fn new(task_id: TaskId) -> Self {
        Self {
            task_id,
            closed: false,
            inflight_data_bytes: 0,
            called_calls: VecDeque::with_capacity(8),
            answered_calls: VecDeque::with_capacity(8),
            pending_answers: VecDeque::with_capacity(8),
            irq_ring: [None; IRQ_RING_CAPACITY],
            irq_head: 0,
            irq_tail: 0,
            irq_count: 0,
            waitq: WaitQueue::new(),
        }
    }

    #[inline]
    fn item_data_len(item: &IpcCallItem) -> usize {
        item.data.as_ref().map(|d| d.len()).unwrap_or(0)
    }

    /// Enqueues a hardware IRQ notification into a fixed-size ring with zero heap allocation.
    pub fn enqueue_irq_notif(&mut self, irq: u32, badge: usize, handle: CapHandle) -> bool {
        if self.closed || self.irq_count >= self.irq_ring.len() {
            return false;
        }
        self.irq_ring[self.irq_tail] = Some((irq, badge, handle));
        self.irq_tail = (self.irq_tail + 1) % self.irq_ring.len();
        self.irq_count += 1;
        self.waitq.wake_one_handoff(Some(ThreadPriority::Realtime));
        true
    }

    fn pop_irq_call_item(&mut self) -> Option<IpcCallItem> {
        if self.irq_count == 0 {
            return None;
        }
        let (irq, badge, handle) = self.irq_ring[self.irq_head].take()?;
        self.irq_head = (self.irq_head + 1) % self.irq_ring.len();
        self.irq_count -= 1;
        let mut call = IpcCall::new(100);
        call.args[0] = irq as usize;
        call.args[1] = badge;
        call.args[2] = handle.0 as usize;
        Some(IpcCallItem::new(call, None, IPC_CALL_NOTIF))
    }

    fn pop_incoming_call(&mut self) -> Option<IpcCallItem> {
        if let Some(notif) = self.pop_irq_call_item() {
            return Some(notif);
        }
        let call = self.called_calls.pop_front()?;
        if (call.flags & IPC_CALL_NOTIF) == 0 && call.caller_box.is_some() {
            // Move full item (with `data` Vec<u8>) into `pending_answers` with zero payload clone.
            let meta = IpcCallItem {
                call_id: call.call_id,
                call: call.call,
                answer: call.answer,
                caller_box: call.caller_box.clone(),
                sender_task_id: call.sender_task_id,
                flags: call.flags,
                data: None,
                attached_cap: call.attached_cap.clone(),
                received_cap_handle: None,
            };
            self.pending_answers.push_back(call);
            return Some(meta);
        }
        self.inflight_data_bytes = self
            .inflight_data_bytes
            .saturating_sub(Self::item_data_len(&call));
        Some(call)
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        self.closed || self.called_calls.len() >= MAX_CALLED_CALLS
    }

    /// Bounded call enqueue returning the original `IpcCallItem` on rejection (zero loss on forward rollback).
    pub fn try_enqueue_call(
        &mut self,
        item: IpcCallItem,
        caller_prio: Option<ThreadPriority>,
    ) -> Result<(), (Errno, IpcCallItem)> {
        if self.closed {
            return Err((Errno::EHangup, item));
        }
        if self.called_calls.len() >= MAX_CALLED_CALLS {
            return Err((Errno::EAgain, item));
        }
        let needs_pending = (item.flags & IPC_CALL_NOTIF) == 0 && item.caller_box.is_some();
        if needs_pending
            && self
                .called_calls
                .len()
                .saturating_add(self.pending_answers.len())
                >= MAX_PENDING_ANSWERS
        {
            return Err((Errno::EAgain, item));
        }
        let data_len = Self::item_data_len(&item);
        let Some(next_bytes) = self.inflight_data_bytes.checked_add(data_len) else {
            return Err((Errno::EAgain, item));
        };
        if next_bytes > MAX_INFLIGHT_DATA_BYTES {
            return Err((Errno::EAgain, item));
        }
        self.inflight_data_bytes = next_bytes;
        self.called_calls.push_back(item);
        self.waitq.wake_one_handoff(caller_prio);
        Ok(())
    }

    pub fn enqueue_call(&mut self, item: IpcCallItem) -> Result<(), Errno> {
        self.try_enqueue_call(item, None).map_err(|(e, _)| e)
    }

    pub fn enqueue_call_from(&mut self, item: IpcCallItem, caller_prio: Option<ThreadPriority>) -> Result<(), Errno> {
        self.try_enqueue_call(item, caller_prio).map_err(|(e, _)| e)
    }

    pub fn pop_call(&mut self) -> Option<IpcCallItem> {
        let item = self.called_calls.pop_front()?;
        self.inflight_data_bytes = self
            .inflight_data_bytes
            .saturating_sub(Self::item_data_len(&item));
        Some(item)
    }

    pub fn enqueue_answer(&mut self, mut item: IpcCallItem) {
        item.data = None;
        item.attached_cap = None;
        if self.closed || self.answered_calls.len() >= MAX_ANSWERED_CALLS {
            return;
        }
        self.answered_calls.push_back(item);
        self.waitq.wake_one_handoff(None);
    }

    pub fn pop_answer(&mut self) -> Option<IpcCallItem> {
        let item = self.answered_calls.pop_front()?;
        self.inflight_data_bytes = self
            .inflight_data_bytes
            .saturating_sub(Self::item_data_len(&item));
        Some(item)
    }

    /// Removes and returns an in-flight call awaiting `sys_ipc_answer` by `call_id`.
    pub fn take_pending_call(&mut self, call_id: usize) -> Option<IpcCallItem> {
        let taken = if let Some(pos) = self.pending_answers.iter().position(|c| c.call_id == call_id) {
            self.pending_answers.remove(pos)
        } else if let Some(pos) = self.called_calls.iter().position(|c| c.call_id == call_id) {
            self.called_calls.remove(pos)
        } else {
            None
        }?;
        self.inflight_data_bytes = self
            .inflight_data_bytes
            .saturating_sub(Self::item_data_len(&taken));
        Some(taken)
    }

    /// Restores a previously removed pending call on failed `sys_ipc_forward` rollback.
    /// If already `closed`, strips payload/capability and returns `Some(item)` for `EHangup` delivery.
    pub fn restore_pending_call(&mut self, mut item: IpcCallItem) -> Option<IpcCallItem> {
        if self.closed {
            item.data = None;
            item.attached_cap = None;
            return Some(item);
        }
        self.inflight_data_bytes = self
            .inflight_data_bytes
            .saturating_add(Self::item_data_len(&item));
        self.pending_answers.push_back(item);
        None
    }

    /// Records the destination handle published into receiver `CapTable` at `sys_ipc_wait`.
    pub fn set_pending_received_cap(&mut self, call_id: usize, handle: CapHandle) {
        if let Some(c) = self.pending_answers.iter_mut().find(|c| c.call_id == call_id) {
            c.received_cap_handle = Some(handle);
        }
    }

    /// Clears `received_cap_handle` on a pending call (e.g. if `copy_to_curr_user` fails in `sys_ipc_wait`).
    pub fn clear_pending_received_cap(&mut self, call_id: usize) {
        if let Some(c) = self.pending_answers.iter_mut().find(|c| c.call_id == call_id) {
            c.received_cap_handle = None;
        }
    }

    /// Closes this `Answerbox`, clears internal queues/cycles, wakes waiters, and returns
    /// pending callers to notify with `Errno::EHangup` after releasing `self`'s lock.
    pub fn close(&mut self) -> Vec<IpcCallItem> {
        self.closed = true;
        let mut notify = Vec::new();
        while let Some(mut item) = self.called_calls.pop_front() {
            item.data = None;
            item.attached_cap = None;
            if item.caller_box.is_some() && (item.flags & IPC_CALL_DISCARD_ANSWER) == 0 {
                notify.push(item);
            }
        }
        while let Some(mut item) = self.pending_answers.pop_front() {
            item.data = None;
            item.attached_cap = None;
            if item.caller_box.is_some() && (item.flags & IPC_CALL_DISCARD_ANSWER) == 0 {
                notify.push(item);
            }
        }
        self.answered_calls.clear();
        self.inflight_data_bytes = 0;
        self.irq_ring = [None; IRQ_RING_CAPACITY];
        self.irq_head = 0;
        self.irq_tail = 0;
        self.irq_count = 0;
        self.waitq.wake_all();
        notify
    }

    /// Closes `abox` and delivers `Errno::EHangup` answers to all waiting callers lock-safely.
    pub fn close_box(abox: &Arc<IrqSpinLock<Answerbox>>) {
        let pending = abox.lock().close();
        for mut item in pending {
            if let Some(cb) = item.caller_box.take() {
                item.data = None;
                item.attached_cap = None;
                item.answer = IpcAnswer {
                    retval: Errno::EHangup,
                    _pad0: 0,
                    args: [0; 5],
                };
                item.flags |= IPC_CALL_ANSWERED;
                cb.lock().enqueue_answer(item);
            }
        }
    }

    /// Aborts a pending call in `abox` (e.g., receiver `copy_to_curr_user` fault) and delivers `err`
    /// to its waiting caller without holding two Answerbox locks simultaneously.
    pub fn abort_pending_call(abox: &Arc<IrqSpinLock<Answerbox>>, call_id: usize, err: Errno) {
        let taken = abox.lock().take_pending_call(call_id);
        if let Some(mut item) = taken {
            item.data = None;
            item.attached_cap = None;
            if (item.flags & IPC_CALL_DISCARD_ANSWER) == 0 {
                if let Some(cb) = item.caller_box.take() {
                    item.answer = IpcAnswer {
                        retval: err,
                        _pad0: 0,
                        args: [0; 5],
                    };
                    item.flags |= IPC_CALL_ANSWERED;
                    cb.lock().enqueue_answer(item);
                }
            }
        }
    }

    /// Returns the `TaskId` of the caller awaiting reply on `call_id`.
    pub fn pending_call_caller_task(&self, call_id: usize) -> Option<TaskId> {
        self.pending_answers
            .iter()
            .chain(self.called_calls.iter())
            .find(|c| c.call_id == call_id)
            .and_then(|c| c.caller_box.as_ref())
            .map(|b| b.lock().task_id)
    }

    /// Clones attached `IPC_M_DATA_WRITE` payload bytes for pending `call_id`.
    pub fn peek_pending_data(&self, call_id: usize) -> Option<alloc::vec::Vec<u8>> {
        self.pending_answers
            .iter()
            .chain(self.called_calls.iter())
            .find(|c| c.call_id == call_id)
            .and_then(|c| c.data.clone())
    }

    fn wait_loop<F>(abox: &IrqSpinLock<Answerbox>, mut try_take: F) -> Result<IpcCallItem, Errno>
    where
        F: FnMut(&mut Answerbox) -> Option<IpcCallItem>,
    {
        let saved_irq = CurrentCpu::is_irq_enabled();
        loop {
            CurrentCpu::disable_irq();
            let mut g = abox.lock();
            if g.closed {
                drop(g);
                if saved_irq {
                    CurrentCpu::enable_irq();
                }
                return Err(Errno::EHangup);
            }
            if let Some(item) = try_take(&mut g) {
                drop(g);
                if saved_irq {
                    CurrentCpu::enable_irq();
                }
                return Ok(item);
            }
            if let Some(curr) = SCHEDULER.lock().current_thread() {
                let mut cg = curr.lock();
                if cg.state == ThreadState::Terminated
                    || cg.task.as_ref().map(|t| t.is_killed()).unwrap_or(false)
                {
                    drop(cg);
                    drop(g);
                    if saved_irq {
                        CurrentCpu::enable_irq();
                    }
                    return Err(Errno::EHangup);
                }
                cg.state = ThreadState::Blocked;
                drop(cg);
                g.waitq.enqueue_blocked(curr);
            }
            drop(g);
            schedule_yield();
        }
    }

    /// Sleeps atomically without lost wakeups until an incoming call arrives.
    pub fn wait_for_call(abox: &IrqSpinLock<Answerbox>) -> Result<IpcCallItem, Errno> {
        Self::wait_loop(abox, |g| g.pop_incoming_call())
    }

    /// Sleeps atomically without lost wakeups until `call_id` answer (or any answer if 0) arrives.
    pub fn wait_for_answer(abox: &IrqSpinLock<Answerbox>, call_id: usize) -> Result<IpcCallItem, Errno> {
        Self::wait_loop(abox, |g| {
            let pos = if call_id == 0 {
                if g.answered_calls.is_empty() { None } else { Some(0) }
            } else {
                g.answered_calls.iter().position(|c| c.call_id == call_id)
            };
            pos.and_then(|idx| {
                let ans = g.answered_calls.remove(idx)?;
                let len = Self::item_data_len(&ans);
                g.inflight_data_bytes = g.inflight_data_bytes.saturating_sub(len);
                Some(ans)
            })
        })
    }

    /// Waits for either an answered call or an incoming call/IRQ notification (blocking).
    pub fn wait_any_blocking(abox: &IrqSpinLock<Answerbox>) -> Result<IpcCallItem, Errno> {
        Self::wait_loop(abox, |g| {
            if let Some(item) = g.pop_irq_call_item() {
                return Some(item);
            }
            if let Some(item) = g.pop_answer() {
                return Some(item);
            }
            g.pop_incoming_call()
        })
    }
}

pub static IPC_BOX_0: IrqSpinLock<Option<Arc<IrqSpinLock<Answerbox>>>> = IrqSpinLock::new(None);
pub fn set_ipc_box_0(box_0: Arc<IrqSpinLock<Answerbox>>) { *IPC_BOX_0.lock() = Some(box_0); }
pub fn get_ipc_box_0() -> Option<Arc<IrqSpinLock<Answerbox>>> { IPC_BOX_0.lock().as_ref().cloned() }
