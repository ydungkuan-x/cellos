//! IPC Call and Message Data structures.
//!

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};
use quark_abi::ipc::{IpcAnswer, IpcCall};
use quark_abi::{CapHandle, CapRights, TaskId};
use crate::generic::cap::CapObject;
use crate::generic::synch::IrqSpinLock;
use super::answerbox::Answerbox;

static NEXT_CALL_ID: AtomicUsize = AtomicUsize::new(1);

#[derive(Clone)]
pub struct IpcCallItem {
    pub call_id: usize,
    pub call: IpcCall,
    pub answer: IpcAnswer,
    pub caller_box: Option<Arc<IrqSpinLock<Answerbox>>>,
    pub sender_task_id: TaskId,
    pub flags: u32,
    pub data: Option<Vec<u8>>,
    pub attached_cap: Option<(CapObject, CapRights)>,
    pub received_cap_handle: Option<CapHandle>,
}

impl fmt::Debug for IpcCallItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcCallItem")
            .field("call_id", &self.call_id)
            .field("call", &self.call)
            .field("answer", &self.answer)
            .field("flags", &self.flags)
            .field("data_len", &self.data.as_ref().map(|d| d.len()))
            .field("has_attached_cap", &self.attached_cap.is_some())
            .finish()
    }
}

impl IpcCallItem {
    pub fn new(call: IpcCall, caller_box: Option<Arc<IrqSpinLock<Answerbox>>>, flags: u32) -> Self {
        let call_id = NEXT_CALL_ID.fetch_add(1, Ordering::Relaxed);
        let sender_task_id = caller_box
            .as_ref()
            .map(|b| b.lock().task_id)
            .unwrap_or(TaskId(0));
        Self {
            call_id,
            call,
            answer: IpcAnswer::default(),
            caller_box,
            sender_task_id,
            flags,
            data: None,
            attached_cap: None,
            received_cap_handle: None,
        }
    }
}
