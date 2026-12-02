//! Client-side QuarkOS IPC Phone abstraction.

use quark_abi::ipc::{
    IpcAnswer, IpcData, DATA_XFER_LIMIT, IPC_CALL_ANSWERED, IPC_M_CONNECT_ME_TO,
    IPC_M_CONNECT_TO_ME, IPC_M_DATA_READ, IPC_M_DATA_WRITE,
};
use quark_abi::types::CapHandle;
use quark_abi::Errno;
use quark_rt::syscall::{
    decode_raw_errno, sys_ipc_call, sys_ipc_call_discard, sys_ipc_hangup, sys_ipc_share_in,
    sys_ipc_share_in_with_flags, sys_ipc_share_out, sys_ipc_wait_answer,
};
use quark_abi::types::VirtAddr;
use quark_abi::AreaFlags;
use crate::protocol::SERVICE_NS;

#[derive(Copy, Clone, Debug)]
pub struct Phone {
    pub handle: CapHandle,
}

/// QuarkOS client communication session over an IPC Phone capability.
pub type Session = Phone;

impl Phone {
    pub const fn new(handle: CapHandle) -> Self {
        Self { handle }
    }

    pub fn ns() -> Self {
        Self::new(CapHandle(SERVICE_NS as u32))
    }

    pub fn call_async(
        &self,
        method: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        label: usize,
    ) -> usize {
        sys_ipc_call(self.handle, method, a1, a2, a3, a4, label)
    }

    pub fn call_notify(&self, method: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> usize {
        sys_ipc_call_discard(self.handle, method, a1, a2, a3, a4)
    }

    pub fn call_sync(
        &self,
        method: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
    ) -> Result<IpcAnswer, Errno> {
        let label = 0xAA55;
        let call_id = self.call_async(method, a1, a2, a3, a4, label);
        if (call_id as isize) < 0 {
            return Err(decode_raw_errno(call_id));
        }
        if call_id == 0 {
            return Err(Errno::EIo);
        }

        let mut data = IpcData::new();
        loop {
            let res = sys_ipc_wait_answer(call_id, &mut data);
            if res != 0 {
                return Err(decode_raw_errno(res));
            }
            if (data.flags & IPC_CALL_ANSWERED) != 0 && (data.request_label == call_id || data.request_label == 0) {
                let retval = data.retval();
                let mut answer = IpcAnswer::default();
                answer.retval = retval;
                answer.args[0] = data.arg1();
                answer.args[1] = data.arg2();
                answer.args[2] = data.arg3();
                answer.args[3] = data.arg4();
                answer.args[4] = data.arg5();
                return Ok(answer);
            }
        }
    }

    pub fn connect_to_service(service_id: usize) -> Result<Phone, Errno> {
        let ns_phone = Self::ns();
        for _ in 0..32 {
            let answer = ns_phone.call_sync(IPC_M_CONNECT_ME_TO, service_id, 0, 0, 0)?;
            if answer.retval == Errno::EOk {
                let cap_val = answer.args[0] as u32;
                return Ok(Phone::new(CapHandle(cap_val)));
            }
            if answer.retval != Errno::ENoEnt {
                return Err(answer.retval);
            }
            quark_rt::syscall::sys_thread_yield();
        }
        Err(Errno::ENoEnt)
    }

    /// Registers caller's `Answerbox` as `service_id` with Naming Service via `IPC_M_CONNECT_TO_ME`.
    pub fn register_service(&self, service_id: usize) -> Result<(), Errno> {
        let ans = self.call_sync(IPC_M_CONNECT_TO_ME, service_id, 0, 0, 0)?;
        if ans.retval == Errno::EOk {
            Ok(())
        } else {
            Err(ans.retval)
        }
    }

    pub fn write_data(&self, data: &[u8], a2: usize, a3: usize) -> Result<IpcAnswer, Errno> {
        self.call_sync(
            IPC_M_DATA_WRITE,
            data.as_ptr() as usize,
            data.len(),
            a2,
            a3,
        )
    }

    pub fn read_data(&self, out: &mut [u8], a2: usize, a3: usize) -> Result<usize, Errno> {
        let capped = out.len().min(DATA_XFER_LIMIT);
        let ans = self.call_sync(
            IPC_M_DATA_READ,
            out.as_mut_ptr() as usize,
            capped,
            a2,
            a3,
        )?;
        if ans.retval != Errno::EOk {
            return Err(ans.retval);
        }
        Ok(ans.args[1].min(capped))
    }

    /// Creates/truncates a `/tmp/...` file via VFS (`IPC_M_DATA_WRITE` carrying path) and returns FD.
    pub fn vfs_create(&self, path: &str) -> Result<usize, Errno> {
        let ans = self.write_data(path.as_bytes(), 0, crate::protocol::VFS_CREATE)?;
        if ans.retval == Errno::EOk {
            Ok(ans.args[0])
        } else {
            Err(ans.retval)
        }
    }

    /// Opens a VFS file by path string via `IPC_M_DATA_WRITE` and returns FD.
    pub fn vfs_open_path(&self, path: &str) -> Result<usize, Errno> {
        let ans = self.write_data(path.as_bytes(), 0, crate::protocol::VFS_OPEN)?;
        if ans.retval == Errno::EOk {
            Ok(ans.args[0])
        } else {
            Err(ans.retval)
        }
    }

    /// Writes up to `DATA_XFER_LIMIT` (64 KB) bytes to `fd` via `IPC_M_DATA_WRITE` (`VFS_WRITE_BULK`).
    pub fn vfs_write_bulk(&self, fd: usize, data: &[u8]) -> Result<usize, Errno> {
        let slice = &data[..data.len().min(DATA_XFER_LIMIT)];
        let ans = self.write_data(slice, fd, crate::protocol::VFS_WRITE_BULK)?;
        if ans.retval == Errno::EOk {
            Ok(ans.args[0])
        } else {
            Err(ans.retval)
        }
    }

    /// Reads up to `DATA_XFER_LIMIT` (64 KB) bytes from `fd` via `IPC_M_DATA_READ` (`VFS_READ_BULK`).
    pub fn vfs_read_bulk(&self, fd: usize, out: &mut [u8]) -> Result<usize, Errno> {
        self.read_data(out, fd, crate::protocol::VFS_READ_BULK)
    }

    /// Removes a `/tmp/...` file via `IPC_M_DATA_WRITE` (`VFS_UNLINK`).
    pub fn vfs_unlink(&self, path: &str) -> Result<(), Errno> {
        let ans = self.write_data(path.as_bytes(), 0, crate::protocol::VFS_UNLINK)?;
        if ans.retval == Errno::EOk {
            Ok(())
        } else {
            Err(ans.retval)
        }
    }

    pub fn hangup(&self) -> Result<(), Errno> {
        sys_ipc_hangup(self.handle)
    }

    pub fn share_out(&self, vaddr: VirtAddr, token: usize, size: usize) -> Result<usize, Errno> {
        sys_ipc_share_out(self.handle, vaddr, token, size)
    }

    pub fn share_in(&self, target_vaddr: VirtAddr, token: usize) -> Result<usize, Errno> {
        sys_ipc_share_in(self.handle, target_vaddr, token)
    }

    pub fn share_in_with_flags(
        &self,
        target_vaddr: VirtAddr,
        token: usize,
        extra_flags: AreaFlags,
    ) -> Result<usize, Errno> {
        sys_ipc_share_in_with_flags(self.handle, target_vaddr, token, extra_flags)
    }
}
