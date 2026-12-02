//! Real Blocking WaitQueue implementation without busy-waiting.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
use quark_abi::Errno;
use crate::generic::proc::thread::{Thread, ThreadPriority, ThreadState};
use crate::generic::proc::{schedule_yield, SCHEDULER};
use crate::generic::synch::IrqSpinLock;
use crate::hal::{CpuHal, CurrentCpu, CurrentInterrupt, InterruptHal};

pub struct WaitQueue {
    waiters: IrqSpinLock<VecDeque<Arc<IrqSpinLock<Thread>>>>,
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self { waiters: IrqSpinLock::new(VecDeque::new()) }
    }

    /// Marks `thread` as `ThreadState::Blocked` and queues it under IRQ protection.
    pub fn enqueue_blocked(&self, thread: Arc<IrqSpinLock<Thread>>) {
        {
            let mut g = thread.lock();
            g.state = ThreadState::Blocked;
            g.wake_ns = None;
            g.timed_out = false;
        }
        self.waiters.lock().push_back(thread);
    }

    /// Blocks the current thread (`ThreadState::Blocked`) and yields to scheduler.
    pub fn sleep(&self) {
        let saved_irq = CurrentCpu::is_irq_enabled();
        CurrentCpu::disable_irq();
        if let Some(curr) = SCHEDULER.lock().current_thread() {
            self.enqueue_blocked(curr);
        }
        schedule_yield();
        if saved_irq {
            CurrentCpu::enable_irq();
        }
    }

    /// Atomically checks `*atomic_word == expected`, sleeps until woken or `timeout_ns` elapses.
    pub fn sleep_if_eq(
        &self,
        atomic_word: &AtomicU32,
        expected: u32,
        timeout_ns: u64,
    ) -> Result<(), Errno> {
        self.sleep_if_eq_pinned(atomic_word, expected, timeout_ns, ())
    }

    /// Like `sleep_if_eq`, releasing `pin` strictly after reading `*atomic_word` and queueing the waiter.
    pub fn sleep_if_eq_pinned<P>(
        &self,
        atomic_word: &AtomicU32,
        expected: u32,
        timeout_ns: u64,
        pin: P,
    ) -> Result<(), Errno> {
        let saved_irq = CurrentCpu::is_irq_enabled();
        CurrentCpu::disable_irq();
        let Some(curr) = SCHEDULER.lock().current_thread() else {
            drop(pin);
            if saved_irq {
                CurrentCpu::enable_irq();
            }
            return Err(Errno::ENoEnt);
        };

        let deadline = if timeout_ns > 0 && timeout_ns < u64::MAX {
            Some(CurrentCpu::monotonic_ns().saturating_add(timeout_ns))
        } else {
            None
        };

        {
            let mut q = self.waiters.lock();
            if atomic_word.load(Ordering::Acquire) != expected {
                drop(q);
                drop(pin);
                if saved_irq {
                    CurrentCpu::enable_irq();
                }
                return Err(Errno::EAgain);
            }
            {
                let mut cg = curr.lock();
                cg.state = ThreadState::Blocked;
                cg.wake_ns = deadline;
                cg.timed_out = false;
            }
            q.push_back(Arc::clone(&curr));
        }
        drop(pin);

        if let Some(target_ns) = deadline {
            crate::generic::proc::scheduler::add_sleeper(Arc::clone(&curr));
            let delta = target_ns.saturating_sub(CurrentCpu::monotonic_ns());
            if delta < 2_000_000 {
                CurrentInterrupt::schedule_timer_ns(delta);
            }
        }

        schedule_yield();

        let timed_out = {
            let mut cg = curr.lock();
            let flag = cg.timed_out;
            cg.timed_out = false;
            cg.wake_ns = None;
            flag
        };
        if saved_irq {
            CurrentCpu::enable_irq();
        }
        if timed_out {
            Err(Errno::ETimeout)
        } else {
            Ok(())
        }
    }

    /// Atomically enqueues current thread onto this `WaitQueue`, drops `guard`, invokes `after_drop`, and schedules out.
    /// Callers must mask IRQs prior to acquiring `guard` to prevent lost wakeups.
    pub fn sleep_with_guard_then<G, F: FnOnce()>(&self, guard: G, after_drop: F) {
        let saved_irq = CurrentCpu::is_irq_enabled();
        CurrentCpu::disable_irq();
        if let Some(curr) = SCHEDULER.lock().current_thread() {
            self.enqueue_blocked(curr);
        }
        drop(guard);
        after_drop();
        schedule_yield();
        if saved_irq {
            CurrentCpu::enable_irq();
        }
    }

    /// Atomically enqueues current thread onto this `WaitQueue`, drops `guard`, and schedules out.
    /// Callers must mask IRQs prior to acquiring `guard` to prevent lost wakeups.
    pub fn sleep_with_guard<G>(&self, guard: G) {
        self.sleep_with_guard_then(guard, || {});
    }

    /// Wakes up to `max_count` actively blocked waiters (`Blocked -> Ready`) without holding `waiters` across `SCHEDULER`.
    pub fn wake_n(&self, max_count: usize) -> usize {
        let mut woken = 0usize;
        while woken < max_count {
            let Some(th) = self.waiters.lock().pop_front() else {
                break;
            };
            let should_wake = {
                let mut g = th.lock();
                if g.state == ThreadState::Blocked {
                    g.wake_ns = None;
                    g.timed_out = false;
                    true
                } else {
                    false
                }
            };
            if should_wake {
                SCHEDULER.lock().enqueue_ready(th);
                woken += 1;
            }
        }
        woken
    }

    /// Wakes the oldest blocked waiter (`Blocked -> Ready`) and pushes it onto scheduler runqueue.
    pub fn wake_one(&self) -> bool {
        self.wake_n(1) > 0
    }

    /// Wakes the highest-priority (smallest `ThreadPriority` ordinal) actively blocked waiter.
    pub fn wake_highest_prio(&self) -> bool {
        loop {
            let picked = {
                let mut q = self.waiters.lock();
                if q.is_empty() {
                    return false;
                }
                let mut best_idx = 0usize;
                let mut best_prio = u8::MAX;
                for (i, item) in q.iter().enumerate() {
                    if let Some(g) = item.try_lock() {
                        if g.state == ThreadState::Blocked {
                            let p = g.priority as u8;
                            if p < best_prio {
                                best_prio = p;
                                best_idx = i;
                                if p == 0 {
                                    break;
                                }
                            }
                        }
                    }
                }
                q.remove(best_idx)
            };
            let Some(th) = picked else {
                return false;
            };
            let should_wake = {
                let mut g = th.lock();
                if g.state == ThreadState::Blocked {
                    g.wake_ns = None;
                    g.timed_out = false;
                    true
                } else {
                    false
                }
            };
            if should_wake {
                SCHEDULER.lock().enqueue_ready(th);
                return true;
            }
        }
    }

    /// Wakes one waiter with Direct IPC Handoff (front-of-queue + optional priority boost).
    pub fn wake_one_handoff(&self, boost_prio: Option<ThreadPriority>) -> bool {
        loop {
            let Some(th) = self.waiters.lock().pop_front() else {
                return false;
            };
            let should_wake = {
                let mut g = th.lock();
                if g.state == ThreadState::Blocked {
                    g.wake_ns = None;
                    g.timed_out = false;
                    true
                } else {
                    false
                }
            };
            if should_wake {
                SCHEDULER.lock().enqueue_ready_handoff(th, boost_prio);
                return true;
            }
        }
    }

    /// Alias kept for existing callers.
    pub fn wakeup_one(&self) -> bool {
        self.wake_one()
    }

    /// Wakes all blocked waiters belonging to `task_id` without disturbing peer tasks on shared SHM.
    pub fn wake_task(&self, task_id: quark_abi::TaskId) -> usize {
        let extracted: alloc::vec::Vec<Arc<IrqSpinLock<Thread>>> = {
            let mut q = self.waiters.lock();
            let mut keep = VecDeque::new();
            let mut out = alloc::vec::Vec::new();
            while let Some(th) = q.pop_front() {
                let belongs = th
                    .try_lock()
                    .map(|g| g.task.as_ref().map(|t| t.id == task_id).unwrap_or(false))
                    .unwrap_or(false);
                if belongs {
                    out.push(th);
                } else {
                    keep.push_back(th);
                }
            }
            *q = keep;
            out
        };

        let mut woken = 0usize;
        for th in extracted {
            let should_wake = {
                let mut g = th.lock();
                if g.state == ThreadState::Blocked {
                    g.wake_ns = None;
                    g.timed_out = false;
                    true
                } else {
                    false
                }
            };
            if should_wake {
                SCHEDULER.lock().enqueue_ready(th);
                woken += 1;
            }
        }
        woken
    }

    /// Wakes all blocked waiters (`Blocked -> Ready`).
    pub fn wake_all(&self) -> usize {
        self.wake_n(usize::MAX)
    }

    pub fn waiter_count(&self) -> usize {
        self.waiters.lock().len()
    }
}
