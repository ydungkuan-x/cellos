//! Server-side QuarkOS IPC Answerbox and Request Dispatcher.

use quark_abi::ipc::{IpcData, IPC_CALL_NOTIF, IPC_M_CONNECT_ME_TO};
use quark_abi::types::{CapHandle, TaskId};
use quark_abi::Errno;
use quark_rt::syscall::{
    decode_raw_errno, sys_ipc_answer, sys_ipc_forward, sys_ipc_read_call_data, sys_ipc_wait_call,
};

#[derive(Clone, Debug)]
pub struct IpcCallItem {
    pub call_id: usize,
    pub task_id: TaskId,
    pub method: usize,
    pub args: [usize; 5],
    pub cap_handle: CapHandle,
    pub is_notification: bool,
}

pub struct Answerbox;

impl Answerbox {
    pub const fn new() -> Self {
        Self
    }

    pub fn wait_call(&self) -> Result<IpcCallItem, Errno> {
        let mut data = IpcData::new();
        let res = sys_ipc_wait_call(&mut data);
        if res != 0 {
            return Err(decode_raw_errno(res));
        }

        let is_notif = (data.flags & IPC_CALL_NOTIF) != 0;
        let item = IpcCallItem {
            call_id: data.request_label,
            task_id: data.task_id,
            method: data.imethod(),
            args: [
                data.arg1(),
                data.arg2(),
                data.arg3(),
                data.arg4(),
                data.arg5(),
            ],
            cap_handle: data.cap_handle,
            is_notification: is_notif,
        };

        Ok(item)
    }

    pub fn forward_call(&self, call_id: usize, target_phone: CapHandle) -> Result<(), Errno> {
        sys_ipc_forward(call_id, target_phone, 0)
    }

    pub fn read_call_data(&self, call_id: usize, out: &mut [u8]) -> Result<usize, Errno> {
        sys_ipc_read_call_data(call_id, out)
    }

    pub fn answer(
        &self,
        call_id: usize,
        retval: Errno,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
    ) {
        sys_ipc_answer(call_id, retval.as_i32() as usize, a1, a2, a3, a4);
    }

    pub fn answer_ok(&self, call_id: usize, a1: usize, a2: usize) {
        self.answer(call_id, Errno::EOk, a1, a2, 0, 0);
    }

    pub fn answer_err(&self, call_id: usize, err: Errno) {
        self.answer(call_id, err, 0, 0, 0, 0);
    }

    /// Completes an `IPC_M_DATA_READ` request by copying `data` back into caller's output buffer.
    pub fn answer_data(&self, call_id: usize, data: &[u8]) {
        sys_ipc_answer(
            call_id,
            Errno::EOk.as_i32() as usize,
            data.as_ptr() as usize,
            data.len(),
            0,
            0,
        );
    }
}

pub trait IpcServer {
    fn handle_call(&mut self, call: &IpcCallItem, answerbox: &Answerbox) -> Result<(), Errno>;

    fn handle_connect_me_to(&mut self, call: &IpcCallItem, answerbox: &Answerbox) {
        answerbox.answer_ok(call.call_id, 0, 0);
    }
}

pub fn run_event_loop(mut server: impl IpcServer) -> ! {
    let answerbox = Answerbox::new();
    loop {
        match answerbox.wait_call() {
            Ok(call) => {
                if call.method == IPC_M_CONNECT_ME_TO {
                    server.handle_connect_me_to(&call, &answerbox);
                } else {
                    let _ = server.handle_call(&call, &answerbox);
                }
            }
            Err(_) => {
                // Yield or sleep on wait failure
            }
        }
    }
}
