//! Thin Microkernel Syscall Dispatcher for QuarkOS.
//!
//! Decodes syscall numbers and routes them to the responsible subsystem (`proc`, `mm`, `ipc`,
//! `ddi`, `sysinfo`) with strict typed capability enforcement.

use quark_abi::{Errno, SyscallId};
use crate::generic::{ddi, ipc, mm, proc, synch, sysinfo};
use crate::generic::syscall::copy::{copy_from_curr_user, validate_user_buffer};
use crate::hal::{ConsoleHal, CpuHal, CurrentConsole, CurrentCpu};

#[inline]
fn encode_ret(res: Result<usize, Errno>) -> usize {
    match res {
        Ok(v) => v,
        Err(e) => -(e as i32) as usize,
    }
}

/// Primary architecture-independent syscall entry point.
pub fn syscall_dispatch(
    id: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> usize {
    let Some(sys) = SyscallId::from_usize(id) else {
        return encode_ret(Err(Errno::ENotSup));
    };

    let res = match sys {
        SyscallId::Kio => sys_kio(a0, a1),
        SyscallId::Reboot => proc::sys::sys_reboot(),

        SyscallId::ThreadCreate => proc::sys::sys_thread_create(a0, a1),
        SyscallId::ThreadExit => proc::sys::sys_thread_exit(),
        SyscallId::ThreadGetId => Ok(proc::sys::sys_thread_get_id()),
        SyscallId::ThreadUsleep => Ok(proc::sys::sys_thread_usleep(a0)),
        SyscallId::TaskGetId => Ok(proc::sys::sys_task_get_id()),
        SyscallId::TaskSetName => proc::sys::sys_task_set_name(a0, a1),
        SyscallId::TaskKill => proc::sys::sys_task_kill(a0),
        SyscallId::TaskExit => Ok(proc::sys::sys_task_exit()),
        SyscallId::TaskSpawn => proc::sys::sys_task_spawn(a0, a1, a2, a3, a4),

        SyscallId::AsAreaCreate => mm::sys::sys_as_area_create(a0, a1, a2, a3),
        SyscallId::AsAreaChangeFlags => mm::sys::sys_as_area_change_flags(a0, a1),
        SyscallId::AsAreaDestroy => mm::sys::sys_as_area_destroy(a0),

        SyscallId::IpcCall => ipc::sys::sys_ipc_call(a0, a1, a2, a3, a4, a5),
        SyscallId::IpcAnswer => ipc::sys::sys_ipc_answer(a0, a1, a2, a3, a4, a5),
        SyscallId::IpcForward => ipc::sys::sys_ipc_forward(a0, a1, a2),
        SyscallId::IpcWait => ipc::sys::sys_ipc_wait(a0, a1, a2, a3),
        SyscallId::IpcHangup => ipc::sys::sys_ipc_hangup(a0),
        SyscallId::IrqAck => ddi::sys::sys_irq_ack(a0 as u32),
        SyscallId::CapGrant => ipc::sys::sys_cap_grant(a0 as u64, a1 as u32, a2 as u32),
        SyscallId::CapRevoke => ipc::sys::sys_cap_revoke(a0),

        SyscallId::MmioMap => ddi::sys::sys_mmio_map(a0, a1, a2, a3, a4),
        SyscallId::MmioUnmap => ddi::sys::sys_mmio_unmap(a0),
        SyscallId::DmaAlloc => ddi::sys::sys_dma_alloc(a0, a1, a2, a3),
        SyscallId::DmaFree => ddi::sys::sys_dma_free(a0),
        SyscallId::DmaPin => ddi::sys::sys_dma_pin(a0),
        SyscallId::DmaUnpin => ddi::sys::sys_dma_unpin(a0),
        SyscallId::IrqSubscribe => ddi::sys::sys_irq_subscribe(a0, a1),
        SyscallId::IrqUnsubscribe => ddi::sys::sys_irq_unsubscribe(a0 as u32),

        SyscallId::InitrdModName => sysinfo::sys_initrd_mod_name(a0, a1, a2),
        SyscallId::SysinfoGetValue => sysinfo::sys_sysinfo_get(a0, a1, a2),
        SyscallId::CapList => proc::sys::sys_cap_list(a0, a1),
        SyscallId::SysinfoGetData => sysinfo::sys_sysinfo_device_get(a0, a1, a2, a3),

        SyscallId::ClockMonotonic => Ok(CurrentCpu::monotonic_ns() as usize),
        SyscallId::FutexWait => synch::sys_futex_wait(a0, a1 as u32, a2),
        SyscallId::FutexWake => synch::sys_futex_wake(a0, a1),
        SyscallId::ThreadSetPriority => proc::sys::sys_thread_set_priority(a0),
        SyscallId::ThreadSetProfile => proc::sys::sys_thread_set_profile(a0, a1),

        SyscallId::Unknown => Err(Errno::ENotSup),
    };

    if proc::REAP_PENDING.load(core::sync::atomic::Ordering::Relaxed) > 0 {
        proc::reap_dead_threads_bounded(4);
    }
    proc::sync_asid_generation_if_needed();
    encode_ret(res)
}

fn sys_kio(a0: usize, len: usize) -> Result<usize, Errno> {
    let charge = if len == 0 { 1 } else { len.min(512) };
    if let Some(task) = proc::sys::curr_task() {
        task.check_kio_rate_limit(charge, CurrentCpu::monotonic_ns())?;
    }
    if len == 0 {
        let _guard = crate::generic::klog::LOGGER.lock();
        CurrentConsole::early_putc(a0 as u8);
        return Ok(0);
    }
    let capped = len.min(512);
    validate_user_buffer(a0, capped)?;
    let mut buf = [0u8; 512];
    copy_from_curr_user(&mut buf[..capped], a0)?;
    let _guard = crate::generic::klog::LOGGER.lock();
    if let Ok(s) = core::str::from_utf8(&buf[..capped]) {
        CurrentConsole::early_puts(s);
    } else {
        for &b in &buf[..capped] {
            CurrentConsole::early_putc(b);
        }
    }
    Ok(0)
}
