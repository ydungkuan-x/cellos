//! Process, Thread, Capability Inspection, and Task Spawning System Call Handlers.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use quark_abi::mm::AreaFlags;
use quark_abi::{CapDesc, CapHandle, CapRights, CapTransfer, CapType, Errno, TaskId, TaskSpawnReq, VirtAddr, CAP_NIL};
use crate::generic::cap::{CapObject, CapTable, DmaCap};
use crate::generic::elf::{ElfBinary, USER_STACK_SIZE};
use crate::generic::mm::{AddressSpace, PAGE_SIZE};
use crate::generic::proc::scheduler::SCHEDULER;
use crate::generic::proc::task::{get_task, Task};
use crate::generic::proc::thread::ThreadState;
use crate::generic::proc::{
    reap_dead_threads, schedule_yield, sleep_current_us, terminate_task_threads,
    try_spawn_user_thread, try_spawn_user_thread_with_stack, wait_task_off_cpu,
};
use crate::generic::syscall::copy::{
    copy_from_curr_user, copy_to_curr_user, validate_user_buffer, validate_user_buffer_flags,
};
use crate::hal::{CpuHal, CurrentCpu, CurrentIommu, CurrentMmu, IommuHal, MmuHal};
use crate::kprintln;

#[inline]
pub fn curr_task() -> Option<Arc<Task>> {
    SCHEDULER.lock().current_thread()?.lock().task.clone()
}

pub fn sys_reboot() -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::EPerm)?;
    task.cap_table.lock().authorize_spawn(CAP_NIL)?;
    CurrentCpu::reboot();
}

pub fn sys_thread_create(entry: usize, user_sp: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let (final_sp, allocated_stack) = {
        let mut as_space = task.as_space.lock();
        as_space.validate_range(entry, 4, AreaFlags::EXEC | AreaFlags::USER)?;
        if user_sp == 0 {
            let guard_base = as_space
                .find_free_region_aslr(USER_STACK_SIZE + PAGE_SIZE, PAGE_SIZE)
                .ok_or(Errno::ENoMem)?;
            let stack_base = guard_base.offset(PAGE_SIZE);
            as_space.map_user_stack(guard_base, stack_base, USER_STACK_SIZE)?;
            (stack_base.as_usize() + USER_STACK_SIZE - 16, Some(stack_base))
        } else {
            if (user_sp & 0xF) != 0 || user_sp < PAGE_SIZE {
                return Err(Errno::EInval);
            }
            let check_base = user_sp.checked_sub(16).ok_or(Errno::EInval)?;
            as_space.validate_range(
                check_base,
                16,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            )?;
            (user_sp, None)
        }
    };
    let th = match try_spawn_user_thread_with_stack(
        "user-thread",
        VirtAddr::new(entry),
        VirtAddr::new(final_sp),
        Arc::clone(&task),
        allocated_stack,
    ) {
        Ok(th) => th,
        Err(e) => {
            if let Some(stack_base) = allocated_stack {
                let _ = task.as_space.lock().unmap_user_stack(stack_base);
            }
            return Err(e);
        }
    };
    let tid = th.lock().id.as_u64() as usize;
    Ok(tid)
}

pub fn sys_thread_usleep(us: usize) -> usize {
    sleep_current_us(us);
    0
}

pub fn sys_thread_exit() -> ! {
    crate::generic::proc::thread_exit();
}

pub fn sys_thread_get_id() -> usize {
    SCHEDULER
        .lock()
        .current_thread()
        .map(|c| c.lock().id.as_u64() as usize)
        .unwrap_or(0)
}

pub fn sys_thread_yield() -> usize {
    schedule_yield();
    0
}

pub fn sys_thread_set_priority(prio: usize) -> Result<usize, Errno> {
    let curr = SCHEDULER.lock().current_thread().ok_or(Errno::ENoEnt)?;
    if prio == 0 {
        let task = curr.lock().task.clone().ok_or(Errno::EPerm)?;
        task.cap_table.lock().authorize_realtime()?;
    }
    let clamped = if prio == 0 { 0 } else { prio.clamp(1, 2) };
    let p = crate::generic::proc::ThreadPriority::from_usize(clamped);
    let mut g = curr.lock();
    g.base_priority = p;
    g.recalc_priority();
    Ok(0)
}

/// Applies a capability-backed scheduler priority profile (`CapType::Profile`) to a target thread
/// (or the calling thread when `thread_cap_raw == CAP_NIL`).
pub fn sys_thread_set_profile(thread_cap_raw: usize, profile_cap_raw: usize) -> Result<usize, Errno> {
    if thread_cap_raw > u32::MAX as usize || profile_cap_raw > u32::MAX as usize {
        return Err(Errno::EInval);
    }
    let caller = curr_task().ok_or(Errno::EPerm)?;
    let thread_cap = CapHandle(thread_cap_raw as u32);
    let profile_cap = CapHandle(profile_cap_raw as u32);
    if profile_cap == CAP_NIL {
        return Err(Errno::EPerm);
    }

    let (target_prio, cap_thread) = {
        let tbl = caller.cap_table.lock();
        let CapObject::Profile(prio) =
            tbl.get_typed(profile_cap, CapType::Profile, CapRights::WRITE)?
        else {
            return Err(Errno::EPerm);
        };
        let th = if thread_cap != CAP_NIL {
            let CapObject::Thread(t) =
                tbl.get_typed(thread_cap, CapType::Thread, CapRights::WRITE)?
            else {
                return Err(Errno::EPerm);
            };
            Some(t)
        } else {
            None
        };
        (prio, th)
    };

    let target_thread = match cap_thread {
        Some(t) => t,
        None => SCHEDULER.lock().current_thread().ok_or(Errno::ENoEnt)?,
    };

    let eff_prio = {
        let mut g = target_thread.lock();
        g.base_priority = target_prio;
        g.recalc_priority();
        g.deadline_ns = CurrentCpu::monotonic_ns().saturating_add(g.priority.quantum_ns());
        g.priority
    };
    crate::generic::proc::scheduler::promote_ready_thread(&target_thread, eff_prio);
    Ok(0)
}

pub fn sys_task_get_id() -> usize {
    curr_task().map(|t| t.id.as_u64() as usize).unwrap_or(0)
}

/// Switches to kernel page table before reclaiming the current task, then yields forever.
pub fn terminate_current_task_and_yield() -> ! {
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    if let Some(c) = SCHEDULER.lock().current_thread() {
        c.lock().state = ThreadState::Terminated;
    }
    if let Some(task) = curr_task() {
        task.mark_killed();
        terminate_task_threads(task.id);
        if wait_task_off_cpu(task.id) {
            task.cleanup();
        } else {
            task.cleanup_resources_nonblocking();
        }
        drop(task);
    }
    loop {
        schedule_yield();
    }
}

pub fn sys_task_exit() -> usize {
    terminate_current_task_and_yield();
}

/// Sets the caller task's diagnostic display name (`TaskSetName`).
pub fn sys_task_set_name(name_ptr: usize, name_len: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    if name_len == 0 || name_len > 64 {
        return Err(Errno::EInval);
    }
    validate_user_buffer(name_ptr, name_len)?;
    let mut buf = [0u8; 64];
    copy_from_curr_user(&mut buf[..name_len], name_ptr)?;
    let s = core::str::from_utf8(&buf[..name_len]).map_err(|_| Errno::EInval)?;
    task.set_display_name(s);
    Ok(0)
}

/// Kills target task cleanly (`TaskKill`); allows self-kill or callers holding `CapType::Spawn`.
pub fn sys_task_kill(target_task_id: usize) -> Result<usize, Errno> {
    let caller = curr_task().ok_or(Errno::ENoEnt)?;
    let target_id = TaskId::new(target_task_id as u64);
    if target_id == caller.id {
        terminate_current_task_and_yield();
    }
    caller.cap_table.lock().authorize_spawn(CAP_NIL)?;
    let target = get_task(target_id).ok_or(Errno::ENoEnt)?;
    target.mark_killed();
    terminate_task_threads(target.id);
    if wait_task_off_cpu(target.id) {
        target.cleanup();
    } else {
        target.cleanup_resources_nonblocking();
    }
    reap_dead_threads();
    Ok(0)
}

/// Enumerates published capabilities of caller into `[CapDesc]` (`SyscallId::CapList`).
pub fn sys_cap_list(out_ptr: usize, max_count: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let descs = task.cap_table.lock().describe_all();
    let total = descs.len();
    if out_ptr != 0 && max_count > 0 {
        let count = total.min(max_count);
        let byte_len = count.checked_mul(core::mem::size_of::<CapDesc>()).ok_or(Errno::EInval)?;
        validate_user_buffer_flags(out_ptr, byte_len, quark_abi::mm::AreaFlags::WRITE)?;
        // SAFETY: `[CapDesc]` is `#[repr(C)]` POD slice of `byte_len` initialized bytes.
        let bytes = unsafe {
            core::slice::from_raw_parts(descs.as_ptr() as *const u8, byte_len)
        };
        copy_to_curr_user(out_ptr, bytes)?;
    }
    Ok(total)
}

/// Delegates `src_handle` from `caller_caps` to `child_caps`, allocating a dedicated IOMMU domain
/// whenever delegating `CapObject::Dma` so each spawned driver receives an isolated DMA domain.
pub fn delegate_grant_for_child(
    caller_caps: &CapTable,
    child_caps: &mut CapTable,
    src_handle: CapHandle,
    rights: CapRights,
    child_id: TaskId,
) -> Result<CapHandle, Errno> {
    let (obj, granted) = caller_caps.authorize_grant_clone(src_handle, rights)?;
    let child_obj = match obj {
        CapObject::Dma(dma) => match CurrentIommu::create_domain(child_id.as_u64() as u32) {
            Ok(dom_id) => CapObject::Dma(DmaCap::new(dma.max_bytes, dom_id)),
            Err(_) => CapObject::Dma(DmaCap::from_handle(dma.max_bytes, Arc::clone(&dma.domain))),
        },
        other => other,
    };
    child_caps.publish_new(child_obj, granted)
}

/// Spawns a new isolated ELF64 user task; supports structured `TaskSpawnReq` (from initrd + delegated caps)
/// or raw user-space ELF bytes. Strictly requires `CapType::Spawn` with `CapRights::SPAWN`.
pub fn sys_task_spawn(a0: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> Result<usize, Errno> {
    let caller = curr_task().ok_or(Errno::ENoEnt)?;

    if a0 >= PAGE_SIZE && a1 == 0 && a2 == 0 && a3 == 0 && a4 == 0 {
        let mut req = TaskSpawnReq::default();
        // SAFETY: `TaskSpawnReq` is `#[repr(C)]` POD.
        let req_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                (&mut req as *mut TaskSpawnReq) as *mut u8,
                core::mem::size_of::<TaskSpawnReq>(),
            )
        };
        copy_from_curr_user(req_bytes, a0)?;
        caller.cap_table.lock().authorize_spawn(req.spawn_cap)?;

        if req.name_len == 0 || req.name_len > 64 || req.grants_count > 128 {
            return Err(Errno::EInval);
        }
        validate_user_buffer(req.name_ptr, req.name_len)?;
        let mut name_buf = [0u8; 64];
        copy_from_curr_user(&mut name_buf[..req.name_len], req.name_ptr)?;
        let name_str = core::str::from_utf8(&name_buf[..req.name_len]).map_err(|_| Errno::EInval)?;

        let mut transfers: Vec<CapTransfer> = Vec::new();
        if req.grants_count > 0 {
            let bytes_len = req
                .grants_count
                .checked_mul(core::mem::size_of::<CapTransfer>())
                .ok_or(Errno::EInval)?;
            validate_user_buffer(req.grants_ptr, bytes_len)?;
            transfers
                .try_reserve_exact(req.grants_count)
                .map_err(|_| Errno::ENoMem)?;
            transfers.resize(req.grants_count, CapTransfer::default());
            // SAFETY: `[CapTransfer]` is `#[repr(C)]` POD of `bytes_len` bytes.
            let tbytes = unsafe {
                core::slice::from_raw_parts_mut(transfers.as_mut_ptr() as *mut u8, bytes_len)
            };
            copy_from_curr_user(tbytes, req.grants_ptr)?;
        }

        let (static_name, elf_bytes) =
            crate::generic::initrd::find_module_entry(name_str).ok_or(Errno::ENoEnt)?;
        let elf = ElfBinary::parse(elf_bytes)?;
        let mut task_as = AddressSpace::new_user()?;
        let alloc_id = Task::alloc_id();
        kprintln!("[kernel] Loading '{}' (ELF) into user space...", static_name);
        let (entry, user_sp) = elf.load_elf(&mut task_as, alloc_id)?;

        let child = Task::spawn_arc_with(
            alloc_id,
            static_name,
            task_as,
            Some(Arc::clone(&caller.answerbox)),
        );
        {
            let caller_caps = caller.cap_table.lock();
            let mut child_caps = child.cap_table.lock();
            for tr in &transfers {
                if let Err(e) =
                    delegate_grant_for_child(&caller_caps, &mut child_caps, tr.src_handle, tr.rights, alloc_id)
                {
                    drop(child_caps);
                    drop(caller_caps);
                    child.cleanup();
                    return Err(e);
                }
            }
        }

        let child_id = child.id.as_u64() as usize;
        kprintln!(
            "[kernel] Transitioned to User Mode for task '{}' (entry: {:#x})",
            static_name,
            entry.as_usize()
        );
        if let Err(e) = try_spawn_user_thread(static_name, entry, user_sp, Arc::clone(&child)) {
            child.cleanup();
            return Err(e);
        }
        return Ok(child_id);
    }

    caller.cap_table.lock().authorize_spawn(CapHandle(a4 as u32))?;
    if a1 == 0 || a1 > 64 || a3 < 64 || a3 > 16 * 1024 * 1024 {
        return Err(Errno::EInval);
    }
    validate_user_buffer(a0, a1)?;
    validate_user_buffer(a2, a3)?;

    let mut name_buf = [0u8; 64];
    copy_from_curr_user(&mut name_buf[..a1], a0)?;
    let name_str = core::str::from_utf8(&name_buf[..a1]).map_err(|_| Errno::EInval)?;

    let mut elf_bytes = Vec::new();
    elf_bytes.try_reserve_exact(a3).map_err(|_| Errno::ENoMem)?;
    elf_bytes.resize(a3, 0);
    copy_from_curr_user(&mut elf_bytes, a2)?;

    let elf = ElfBinary::parse(&elf_bytes)?;
    let mut task_as = AddressSpace::new_user()?;
    let alloc_id = Task::alloc_id();
    let (entry, user_sp) = elf.load_elf(&mut task_as, alloc_id)?;

    let child = Task::spawn_arc_with(
        alloc_id,
        "spawned-task",
        task_as,
        Some(Arc::clone(&caller.answerbox)),
    );
    child.set_display_name(name_str);
    let child_id = child.id.as_u64() as usize;
    if let Err(e) = try_spawn_user_thread("spawned-main", entry, user_sp, Arc::clone(&child)) {
        child.cleanup();
        return Err(e);
    }
    Ok(child_id)
}
