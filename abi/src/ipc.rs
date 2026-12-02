//! QuarkOS IPC (Inter-Process Communication) protocol definitions.

use crate::errno::Errno;
use crate::types::{CapHandle, TaskId};

pub const IPC_CALL_LEN: usize = 6;
pub const IPC_MAX_ASYNC_CALLS: usize = 64;
pub const DATA_XFER_LIMIT: usize = 64 * 1024;

// Flags for IPC calls
pub const IPC_CALL_ANSWERED: u32 = 1 << 0;
pub const IPC_CALL_DISCARD_ANSWER: u32 = 1 << 1;
pub const IPC_CALL_FORWARDED: u32 = 1 << 2;
pub const IPC_CALL_NOTIF: u32 = 1 << 3;
pub const IPC_CALL_AUTO_REPLY: u32 = 1 << 4;
pub const IPC_CALL_ATTACH_CAP: u32 = 1 << 5;

// Forwarding flags
pub const IPC_FF_NONE: u32 = 0;
pub const IPC_FF_ROUTE_FROM_ME: u32 = 1 << 0;

// Data transfer flags
pub const IPC_XF_NONE: u32 = 0;
pub const IPC_XF_RESTRICT: u32 = 1 << 0;

// System-specific IPC methods
pub const IPC_M_PHONE_HUNGUP: usize = 0;
pub const IPC_M_CONNECT_TO_ME: usize = 1;
pub const IPC_M_CONNECT_ME_TO: usize = 2;
pub const IPC_M_DATA_READ: usize = 3;
pub const IPC_M_DATA_WRITE: usize = 4;
pub const IPC_M_SHARE_IN: usize = 5;
pub const IPC_M_SHARE_OUT: usize = 6;
/// Crash notification sent to parent `exception_box`: arg0=task_id, arg1=pc, arg2=addr, arg3=cause.
pub const IPC_M_TASK_CRASHED: usize = 0x0009;
pub const IPC_FIRST_USER_METHOD: usize = 1024;

/// Outgoing IPC Call descriptor.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct IpcCall {
    pub method: usize,
    pub args: [usize; 5],
    pub label: usize,
}

impl IpcCall {
    pub const fn new(method: usize) -> Self {
        Self {
            method,
            args: [0; 5],
            label: 0,
        }
    }
}

/// Incoming IPC Answer descriptor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct IpcAnswer {
    pub retval: Errno,
    pub _pad0: u32,
    pub args: [usize; 5],
}

impl Default for IpcAnswer {
    fn default() -> Self {
        Self {
            retval: Errno::EOk,
            _pad0: 0,
            args: [0; 5],
        }
    }
}

/// Full IPC message payload passed between userspace and microkernel.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct IpcData {
    pub args: [usize; IPC_CALL_LEN],
    pub task_id: TaskId,
    pub flags: u32,
    pub _pad0: u32,
    pub request_label: usize,
    pub answer_label: usize,
    pub cap_handle: CapHandle,
    pub _pad1: u32,
}

impl IpcData {
    pub const fn new() -> Self {
        Self {
            args: [0; IPC_CALL_LEN],
            task_id: TaskId(0),
            flags: 0,
            _pad0: 0,
            request_label: 0,
            answer_label: 0,
            cap_handle: CapHandle(0),
            _pad1: 0,
        }
    }

    #[inline]
    pub fn imethod(&self) -> usize {
        self.args[0]
    }

    #[inline]
    pub fn set_imethod(&mut self, val: usize) {
        self.args[0] = val;
    }

    #[inline]
    pub fn retval(&self) -> Errno {
        Errno::from_i32(self.args[0] as i32)
    }

    #[inline]
    pub fn set_retval(&mut self, err: Errno) {
        self.args[0] = err.as_i32() as usize;
    }

    #[inline]
    pub fn arg1(&self) -> usize {
        self.args[1]
    }

    #[inline]
    pub fn set_arg1(&mut self, val: usize) {
        self.args[1] = val;
    }

    #[inline]
    pub fn arg2(&self) -> usize {
        self.args[2]
    }

    #[inline]
    pub fn set_arg2(&mut self, val: usize) {
        self.args[2] = val;
    }

    #[inline]
    pub fn arg3(&self) -> usize {
        self.args[3]
    }

    #[inline]
    pub fn set_arg3(&mut self, val: usize) {
        self.args[3] = val;
    }

    #[inline]
    pub fn arg4(&self) -> usize {
        self.args[4]
    }

    #[inline]
    pub fn set_arg4(&mut self, val: usize) {
        self.args[4] = val;
    }

    #[inline]
    pub fn arg5(&self) -> usize {
        self.args[5]
    }

    #[inline]
    pub fn set_arg5(&mut self, val: usize) {
        self.args[5] = val;
    }
}
