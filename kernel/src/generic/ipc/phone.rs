//! QuarkOS IPC Phone asymmetric connection primitive.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use quark_abi::{Errno, TaskId};
use quark_abi::ipc::{IpcCall, IPC_M_PHONE_HUNGUP};
use crate::generic::proc::SCHEDULER;
use crate::generic::synch::IrqSpinLock;
use super::answerbox::Answerbox;
use super::call::IpcCallItem;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PhoneState { Disconnected, Connected, Hungup }

pub struct Phone {
    pub state: PhoneState,
    pub caller_task_id: TaskId,
    pub callee_box: Option<Arc<IrqSpinLock<Answerbox>>>,
}

impl Phone {
    pub fn new_connected(caller_task_id: TaskId, callee_box: Arc<IrqSpinLock<Answerbox>>) -> Self {
        Self { state: PhoneState::Connected, caller_task_id, callee_box: Some(callee_box) }
    }

    pub fn send_call(
        &mut self,
        call: IpcCall,
        caller_box: Option<Arc<IrqSpinLock<Answerbox>>>,
        flags: u32,
    ) -> Result<usize, Errno> {
        self.send_call_with_data(call, caller_box, flags, None)
    }

    pub fn send_call_with_data(
        &mut self,
        call: IpcCall,
        caller_box: Option<Arc<IrqSpinLock<Answerbox>>>,
        flags: u32,
        data: Option<Vec<u8>>,
    ) -> Result<usize, Errno> {
        self.send_call_with_data_and_cap(call, caller_box, flags, data, None)
    }

    pub fn send_call_with_data_and_cap(
        &mut self,
        call: IpcCall,
        caller_box: Option<Arc<IrqSpinLock<Answerbox>>>,
        flags: u32,
        data: Option<Vec<u8>>,
        attached_cap: Option<(crate::generic::cap::CapObject, quark_abi::CapRights)>,
    ) -> Result<usize, Errno> {
        if self.state != PhoneState::Connected { return Err(Errno::EHangup); }
        let target = self.callee_box.as_ref().map(Arc::clone).ok_or(Errno::EHangup)?;
        let mut item = IpcCallItem::new(call, caller_box, flags);
        item.sender_task_id = self.caller_task_id;
        item.data = data;
        item.attached_cap = attached_cap;
        let id = item.call_id;
        let caller_prio = SCHEDULER
            .try_lock()
            .and_then(|s| s.current_thread())
            .and_then(|t| t.try_lock().map(|g| g.priority));
        target.lock().enqueue_call_from(item, caller_prio)?;
        Ok(id)
    }

    pub fn hangup(&mut self, caller_box: Option<Arc<IrqSpinLock<Answerbox>>>) -> Result<(), Errno> {
        if self.state == PhoneState::Connected {
            if let Some(target) = &self.callee_box {
                let mut item = IpcCallItem::new(IpcCall::new(IPC_M_PHONE_HUNGUP), caller_box, 0);
                item.sender_task_id = self.caller_task_id;
                let _ = target.lock().enqueue_call(item);
            }
        }
        self.state = PhoneState::Hungup;
        self.callee_box = None;
        Ok(())
    }
}
