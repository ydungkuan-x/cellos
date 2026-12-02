//! Low-level architecture-specific system call wrappers for QuarkOS userspace.

use quark_abi::cap::{CapDesc, CapRights, CapTransfer, CapType, TaskSpawnReq, CAP_NIL};
use quark_abi::ddi::{
    DeviceKind, DmaAllocReq, DmaAllocResp, DmaPinReq, DmaSgEntry, IrqRegisterReq, PhysMapReq,
    SysinfoDevice,
};
use quark_abi::ipc::IpcData;
use quark_abi::types::{CapHandle, PhysAddr, TaskId, VirtAddr};
use quark_abi::{AreaFlags, Errno, SyscallId, PAGE_SIZE_4K};

/// Raw 6-argument architecture-specific system call dispatcher.
#[inline(always)]
pub fn raw_syscall(
    sysno: SyscallId,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> usize {
    let id = sysno as usize;

    #[cfg(target_arch = "aarch64")]
    {
        let ret: usize;
        // SAFETY: Invokes AArch64 Supervisor Call with syscall number in x8 and arguments in x0-x5.
        unsafe {
            core::arch::asm!(
                "svc #0",
                in("x8") id,
                inout("x0") a0 => ret,
                in("x1") a1,
                in("x2") a2,
                in("x3") a3,
                in("x4") a4,
                in("x5") a5,
                options(nostack)
            );
        }
        ret
    }

    #[cfg(target_arch = "riscv64")]
    {
        let ret: usize;
        // SAFETY: Invokes RISC-V environment call with syscall number in a7 and arguments in a0-a5.
        unsafe {
            core::arch::asm!(
                "ecall",
                in("a7") id,
                inout("a0") a0 => ret,
                in("a1") a1,
                in("a2") a2,
                in("a3") a3,
                in("a4") a4,
                in("a5") a5,
                options(nostack)
            );
        }
        ret
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    {
        let _ = (id, a0, a1, a2, a3, a4, a5);
        0
    }
}

#[inline(always)]
fn decode_errno(ret: usize) -> Errno {
    let signed = ret as isize;
    if signed < 0 {
        Errno::from_i32((-signed) as i32)
    } else {
        Errno::from_i32(ret as i32)
    }
}

#[inline(always)]
fn check_ret(ret: usize) -> Result<usize, Errno> {
    let signed = ret as isize;
    if signed < 0 {
        Err(Errno::from_i32((-signed) as i32))
    } else {
        Ok(ret)
    }
}

pub fn sys_kio_putc(c: u8) {
    raw_syscall(SyscallId::Kio, c as usize, 0, 0, 0, 0, 0);
}

pub fn sys_kio_write(s: &str) {
    for chunk in s.as_bytes().chunks(512) {
        raw_syscall(
            SyscallId::Kio,
            chunk.as_ptr() as usize,
            chunk.len(),
            0,
            0,
            0,
            0,
        );
    }
}

pub fn sys_task_get_id() -> TaskId {
    let id = raw_syscall(SyscallId::TaskGetId, 0, 0, 0, 0, 0, 0);
    TaskId(id as u64)
}

pub fn sys_task_set_name(name: &str) -> Result<(), Errno> {
    let ret = raw_syscall(
        SyscallId::TaskSetName,
        name.as_ptr() as usize,
        name.len(),
        0,
        0,
        0,
        0,
    );
    check_ret(ret).map(|_| ())
}

pub fn sys_task_kill(target: TaskId) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::TaskKill, target.0 as usize, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

pub fn sys_task_exit() -> ! {
    raw_syscall(SyscallId::TaskExit, 0, 0, 0, 0, 0, 0);
    loop {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Halting loop
        unsafe { core::arch::asm!("wfe"); }
        #[cfg(target_arch = "riscv64")]
        core::hint::spin_loop();
    }
}

pub fn sys_thread_yield() {
    raw_syscall(SyscallId::ThreadUsleep, 0, 0, 0, 0, 0, 0);
}

#[inline]
pub fn sys_thread_get_id() -> usize {
    raw_syscall(SyscallId::ThreadGetId, 0, 0, 0, 0, 0, 0)
}

pub fn sys_thread_usleep(us: usize) {
    raw_syscall(SyscallId::ThreadUsleep, us, 0, 0, 0, 0, 0);
}

#[inline]
pub fn sys_clock_monotonic_ns() -> u64 {
    raw_syscall(SyscallId::ClockMonotonic, 0, 0, 0, 0, 0, 0) as u64
}

#[inline]
pub fn sys_futex_wait(
    word: &core::sync::atomic::AtomicU32,
    expected: u32,
    timeout_ns: u64,
) -> Result<(), Errno> {
    let ret = raw_syscall(
        SyscallId::FutexWait,
        word as *const core::sync::atomic::AtomicU32 as usize,
        expected as usize,
        timeout_ns as usize,
        0,
        0,
        0,
    );
    check_ret(ret).map(|_| ())
}

#[inline]
pub fn sys_futex_wake(
    word: &core::sync::atomic::AtomicU32,
    max_count: usize,
) -> Result<usize, Errno> {
    let ret = raw_syscall(
        SyscallId::FutexWake,
        word as *const core::sync::atomic::AtomicU32 as usize,
        max_count,
        0,
        0,
        0,
        0,
    );
    check_ret(ret)
}

#[inline]
pub fn sys_thread_set_priority(priority: usize) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::ThreadSetPriority, priority, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

#[inline]
pub fn sys_thread_set_profile(thread_cap: CapHandle, profile_cap: CapHandle) -> Result<(), Errno> {
    let ret = raw_syscall(
        SyscallId::ThreadSetProfile,
        thread_cap.0 as usize,
        profile_cap.0 as usize,
        0,
        0,
        0,
        0,
    );
    check_ret(ret).map(|_| ())
}

/// Discovers the caller's highest-priority `CapType::Profile` handle and applies it to the current thread.
pub fn sys_apply_profile_cap() -> Result<(), Errno> {
    let mut descs = [CapDesc::default(); 64];
    let count = sys_cap_list(&mut descs)?.min(descs.len());
    let mut best: Option<(u64, CapHandle)> = None;
    for c in descs.iter().take(count) {
        if c.cap_type == CapType::Profile && c.rights.contains(CapRights::WRITE) {
            if best.map_or(true, |(b_prio, _)| c.base_addr < b_prio) {
                best = Some((c.base_addr, c.handle));
            }
        }
    }
    let Some((_, profile_cap)) = best else {
        return Err(Errno::EPerm);
    };
    sys_thread_set_profile(CAP_NIL, profile_cap)
}

pub fn sys_thread_create(entry: usize, user_sp: usize) -> Result<usize, Errno> {
    let ret = raw_syscall(SyscallId::ThreadCreate, entry, user_sp, 0, 0, 0, 0);
    check_ret(ret)
}

pub fn sys_thread_exit(status: usize) -> ! {
    raw_syscall(SyscallId::ThreadExit, status, 0, 0, 0, 0, 0);
    loop {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Halting loop
        unsafe { core::arch::asm!("wfe"); }
        #[cfg(target_arch = "riscv64")]
        core::hint::spin_loop();
    }
}

pub fn sys_try_reboot() -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::Reboot, 0, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

pub fn sys_reboot() -> ! {
    raw_syscall(SyscallId::Reboot, 0, 0, 0, 0, 0, 0);
    loop {}
}

pub fn sys_as_area_create(vaddr: VirtAddr, size: usize, flags: AreaFlags) -> Result<VirtAddr, Errno> {
    let mut bound: usize = 0;
    let bound_ptr = &mut bound as *mut usize as usize;
    let ret = raw_syscall(
        SyscallId::AsAreaCreate,
        vaddr.0,
        size,
        flags.bits() as usize,
        bound_ptr,
        0,
        0,
    );
    check_ret(ret)?;
    Ok(VirtAddr(bound))
}

pub fn sys_as_area_destroy(vaddr: VirtAddr) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::AsAreaDestroy, vaddr.0, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

pub fn sys_as_area_change_flags(vaddr: VirtAddr, flags: AreaFlags) -> Result<(), Errno> {
    let ret = raw_syscall(
        SyscallId::AsAreaChangeFlags,
        vaddr.0,
        flags.bits() as usize,
        0,
        0,
        0,
        0,
    );
    check_ret(ret).map(|_| ())
}

/// Maps physical MMIO registers into current task using structured ABI `PhysMapReq` (returns mapped VA).
pub fn sys_mmio_map_req(req: &PhysMapReq, vaddr: VirtAddr) -> Result<VirtAddr, Errno> {
    let ret = raw_syscall(
        SyscallId::MmioMap,
        req as *const PhysMapReq as usize,
        vaddr.0,
        0,
        0,
        0,
        0,
    );
    check_ret(ret).map(VirtAddr)
}

pub fn sys_mmio_unmap(vaddr: VirtAddr) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::MmioUnmap, vaddr.0, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

/// Convenience wrapper packing arguments into `PhysMapReq`.
pub fn sys_mmio_map(
    paddr: PhysAddr,
    vaddr: VirtAddr,
    pages: usize,
    flags: AreaFlags,
    cap_handle: CapHandle,
) -> Result<VirtAddr, Errno> {
    let req = PhysMapReq {
        phys_addr: paddr.0,
        size: pages.max(1) * PAGE_SIZE_4K,
        flags: flags.bits(),
        cap_handle,
    };
    sys_mmio_map_req(&req, vaddr)
}

/// Allocates contiguous physical DMA frames using structured ABI `DmaAllocReq` / `DmaAllocResp`
/// with optional cacheability flags (such as `AreaFlags::WRITE_COMBINE`).
pub fn sys_dma_alloc_req_flags(req: &DmaAllocReq, flags: AreaFlags) -> Result<DmaAllocResp, Errno> {
    let mut resp = DmaAllocResp::default();
    let ret = raw_syscall(
        SyscallId::DmaAlloc,
        req as *const DmaAllocReq as usize,
        &mut resp as *mut DmaAllocResp as usize,
        (flags & AreaFlags::WRITE_COMBINE).bits() as usize,
        0,
        0,
        0,
    );
    check_ret(ret)?;
    Ok(resp)
}

/// Allocates contiguous physical DMA frames using structured ABI `DmaAllocReq` / `DmaAllocResp`.
pub fn sys_dma_alloc_req(req: &DmaAllocReq) -> Result<DmaAllocResp, Errno> {
    sys_dma_alloc_req_flags(req, AreaFlags::empty())
}

pub fn sys_dma_free(vaddr: VirtAddr) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::DmaFree, vaddr.0, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

/// Pins `[vaddr, vaddr + size)` using mutable `DmaPinReq` (populates `req.pin_cap`).
pub fn sys_dma_pin_req(req: &mut DmaPinReq) -> Result<usize, Errno> {
    let ret = raw_syscall(
        SyscallId::DmaPin,
        req as *mut DmaPinReq as usize,
        0,
        0,
        0,
        0,
        0,
    );
    check_ret(ret)
}

/// Pins `[vaddr, vaddr + size)` into coalesced physical scatter-gather segments (`DmaPin`),
/// returning `(segment_count, pin_cap)`.
pub fn sys_dma_pin_pinned(
    cap_handle: CapHandle,
    vaddr: usize,
    size: usize,
    out_entries: &mut [DmaSgEntry],
) -> Result<(usize, CapHandle), Errno> {
    let mut req = DmaPinReq {
        vaddr,
        size,
        out_entries_ptr: out_entries.as_mut_ptr() as usize,
        max_entries: out_entries.len(),
        cap_handle,
        pin_cap: CAP_NIL,
    };
    let count = sys_dma_pin_req(&mut req)?;
    Ok((count, req.pin_cap))
}

/// Pins `[vaddr, vaddr + size)` into coalesced physical scatter-gather segments (`DmaPin`).
pub fn sys_dma_pin(
    cap_handle: CapHandle,
    vaddr: usize,
    size: usize,
    out_entries: &mut [DmaSgEntry],
) -> Result<usize, Errno> {
    let (count, _) = sys_dma_pin_pinned(cap_handle, vaddr, size, out_entries)?;
    Ok(count)
}

/// Releases a pinned DMA capability token obtained from `DmaPin` (`DmaUnpin`).
pub fn sys_dma_unpin(pin_cap: CapHandle) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::DmaUnpin, pin_cap.0 as usize, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

/// Registers hardware IRQ delivery onto caller's `Answerbox` using structured ABI `IrqRegisterReq`.
pub fn sys_irq_subscribe_req(req: &IrqRegisterReq) -> Result<CapHandle, Errno> {
    let ret = raw_syscall(
        SyscallId::IrqSubscribe,
        req as *const IrqRegisterReq as usize,
        0,
        0,
        0,
        0,
        0,
    );
    let handle = check_ret(ret)?;
    Ok(CapHandle(handle as u32))
}

pub fn sys_irq_subscribe(inr: u32, cap_handle: CapHandle) -> Result<(), Errno> {
    let req = IrqRegisterReq {
        irq: inr,
        _pad0: 0,
        badge: inr as usize,
        cap_handle,
        _pad1: 0,
    };
    sys_irq_subscribe_req(&req).map(|_| ())
}

pub fn sys_irq_ack(inr: u32) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::IrqAck, inr as usize, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

pub fn sys_irq_unsubscribe(inr: u32) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::IrqUnsubscribe, inr as usize, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

pub fn sys_ipc_share_out(phone: CapHandle, vaddr: VirtAddr, token: usize, size: usize) -> Result<usize, Errno> {
    let flags_ph = ((quark_abi::ipc::IPC_CALL_DISCARD_ANSWER as usize) << 32) | (phone.0 as usize);
    let ret = raw_syscall(
        SyscallId::IpcCall,
        flags_ph,
        quark_abi::ipc::IPC_M_SHARE_OUT,
        vaddr.0,
        token,
        size,
        0,
    );
    check_ret(ret)
}

/// Creates a scoped SHM offer bound to the client awaiting reply on `call_id` (returns unguessable token).
pub fn sys_ipc_share_out_for_call(call_id: usize, vaddr: VirtAddr, size: usize) -> Result<usize, Errno> {
    sys_ipc_share_out(CAP_NIL, vaddr, call_id, size)
}

pub fn sys_ipc_share_in_with_flags(
    phone: CapHandle,
    target_vaddr: VirtAddr,
    token: usize,
    extra_flags: AreaFlags,
) -> Result<usize, Errno> {
    let mut mapped_va: usize = 0;
    let flags_ph = ((quark_abi::ipc::IPC_CALL_DISCARD_ANSWER as usize) << 32) | (phone.0 as usize);
    let ret = raw_syscall(
        SyscallId::IpcCall,
        flags_ph,
        quark_abi::ipc::IPC_M_SHARE_IN,
        target_vaddr.0,
        token,
        &mut mapped_va as *mut usize as usize,
        (extra_flags & AreaFlags::WRITE_COMBINE).bits() as usize,
    );
    let r = check_ret(ret)?;
    Ok(if mapped_va != 0 { mapped_va } else { r })
}

pub fn sys_ipc_share_in(phone: CapHandle, target_vaddr: VirtAddr, token: usize) -> Result<usize, Errno> {
    sys_ipc_share_in_with_flags(phone, target_vaddr, token, AreaFlags::empty())
}

pub fn sys_ipc_forward(call_id: usize, phone: CapHandle, flags: usize) -> Result<(), Errno> {
    let ret = raw_syscall(
        SyscallId::IpcForward,
        call_id,
        phone.0 as usize,
        flags,
        0,
        0,
        0,
    );
    check_ret(ret).map(|_| ())
}

pub fn sys_ipc_read_call_data(call_id: usize, out: &mut [u8]) -> Result<usize, Errno> {
    let ret = raw_syscall(
        SyscallId::IpcWait,
        out.as_mut_ptr() as usize,
        3,
        call_id,
        out.len(),
        0,
        0,
    );
    check_ret(ret)
}

pub fn sys_ipc_call_discard(
    phone: CapHandle,
    method: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
) -> usize {
    let flags_ph = ((quark_abi::ipc::IPC_CALL_DISCARD_ANSWER as usize) << 32) | (phone.0 as usize);
    raw_syscall(
        SyscallId::IpcCall,
        flags_ph,
        method,
        a1,
        a2,
        a3,
        a4,
    )
}

pub fn sys_ipc_call(
    phone: CapHandle,
    method: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    _label: usize,
) -> usize {
    raw_syscall(
        SyscallId::IpcCall,
        phone.0 as usize,
        method,
        a1,
        a2,
        a3,
        a4,
    )
}

pub fn sys_ipc_answer(
    callid: usize,
    retval: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
) -> usize {
    raw_syscall(
        SyscallId::IpcAnswer,
        callid,
        retval,
        a1,
        a2,
        a3,
        a4,
    )
}

pub fn sys_ipc_wait(data: &mut IpcData) -> usize {
    let data_ptr = data as *mut IpcData as usize;
    raw_syscall(SyscallId::IpcWait, data_ptr, 0, 0, 0, 0, 0)
}

pub fn sys_ipc_wait_call(data: &mut IpcData) -> usize {
    let data_ptr = data as *mut IpcData as usize;
    raw_syscall(SyscallId::IpcWait, data_ptr, 1, 0, 0, 0, 0)
}

pub fn sys_ipc_wait_answer(call_id: usize, data: &mut IpcData) -> usize {
    let data_ptr = data as *mut IpcData as usize;
    raw_syscall(SyscallId::IpcWait, data_ptr, 2, call_id, 0, 0, 0)
}

pub fn sys_ipc_hangup(phone: CapHandle) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::IpcHangup, phone.0 as usize, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

pub fn sys_cap_grant(dst_task: TaskId, src_handle: CapHandle, rights: quark_abi::CapRights) -> Result<CapHandle, Errno> {
    let ret = raw_syscall(
        SyscallId::CapGrant,
        dst_task.0 as usize,
        src_handle.0 as usize,
        rights.bits() as usize,
        0,
        0,
        0,
    );
    check_ret(ret).map(|h| CapHandle(h as u32))
}

pub fn sys_cap_revoke(cap_handle: CapHandle) -> Result<(), Errno> {
    let ret = raw_syscall(SyscallId::CapRevoke, cap_handle.0 as usize, 0, 0, 0, 0, 0);
    check_ret(ret).map(|_| ())
}

pub fn sys_sysinfo_get_value(key: &str) -> Result<u64, Errno> {
    let mut val: u64 = 0;
    let ret = raw_syscall(
        SyscallId::SysinfoGetValue,
        key.as_ptr() as usize,
        key.len(),
        &mut val as *mut u64 as usize,
        0,
        0,
        0,
    );
    check_ret(ret)?;
    Ok(val)
}

/// Queries a typed hardware `SysinfoDevice` by index/kind (`SyscallId::SysinfoGetData`).
pub fn sys_sysinfo_get_device(index: usize, kind: Option<DeviceKind>) -> Result<SysinfoDevice, Errno> {
    let mut dev = SysinfoDevice::default();
    let kind_val = kind.map_or(0usize, |k| k as usize);
    let ret = raw_syscall(
        SyscallId::SysinfoGetData,
        index,
        kind_val,
        0,
        &mut dev as *mut SysinfoDevice as usize,
        0,
        0,
    );
    check_ret(ret)?;
    Ok(dev)
}

/// Queries the `index`-th `SysinfoDevice` matching compatible pattern (`SyscallId::SysinfoGetData`).
pub fn sys_sysinfo_find_device_by_compat(index: usize, compat: &str) -> Result<SysinfoDevice, Errno> {
    let mut dev = SysinfoDevice::default();
    let ret = raw_syscall(
        SyscallId::SysinfoGetData,
        index,
        compat.as_ptr() as usize,
        compat.len(),
        &mut dev as *mut SysinfoDevice as usize,
        0,
        0,
    );
    check_ret(ret)?;
    Ok(dev)
}

/// Reads the `index`-th module name from `initrd.tar` (`SyscallId::InitrdModName`).
pub fn sys_initrd_module_name(index: usize, buf: &mut [u8]) -> Result<usize, Errno> {
    let ret = raw_syscall(
        SyscallId::InitrdModName,
        index,
        buf.as_mut_ptr() as usize,
        buf.len(),
        0,
        0,
        0,
    );
    check_ret(ret)
}

/// Enumerates capabilities held in the caller's `CapTable` (`SyscallId::CapList`).
pub fn sys_cap_list(out: &mut [CapDesc]) -> Result<usize, Errno> {
    let ret = raw_syscall(
        SyscallId::CapList,
        out.as_mut_ptr() as usize,
        out.len(),
        0,
        0,
        0,
        0,
    );
    check_ret(ret)
}

/// Spawns an isolated ELF64 task by module name from `initrd.tar` and delegates `grants` (`SyscallId::TaskSpawn`).
pub fn sys_task_spawn_initrd(
    name: &str,
    spawn_cap: CapHandle,
    grants: &[CapTransfer],
) -> Result<TaskId, Errno> {
    let req = TaskSpawnReq {
        name_ptr: name.as_ptr() as usize,
        name_len: name.len(),
        grants_ptr: grants.as_ptr() as usize,
        grants_count: grants.len(),
        spawn_cap,
        _pad: 0,
    };
    let ret = raw_syscall(
        SyscallId::TaskSpawn,
        &req as *const TaskSpawnReq as usize,
        0,
        0,
        0,
        0,
        0,
    );
    let tid = check_ret(ret)?;
    Ok(TaskId(tid as u64))
}

pub fn decode_raw_errno(ret: usize) -> Errno {
    decode_errno(ret)
}

pub const INVALID_CAP: CapHandle = CAP_NIL;
