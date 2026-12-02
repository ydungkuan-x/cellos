//! Memory Management System Call Handlers (`AsAreaCreate`, `AsAreaDestroy`).

use quark_abi::mm::AreaFlags;
use quark_abi::{Errno, VirtAddr};
use crate::generic::mm::PAGE_SIZE;
use crate::generic::proc::sys::curr_task;
use crate::generic::syscall::copy::{copy_to_curr_user, validate_user_buffer_flags};

pub fn sys_as_area_create(start: usize, size: usize, flags: usize, out_bound: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    if size == 0 {
        return Err(Errno::EInval);
    }
    if out_bound != 0 {
        validate_user_buffer_flags(out_bound, core::mem::size_of::<usize>(), AreaFlags::WRITE)?;
    }
    let allowed = AreaFlags::READ
        | AreaFlags::WRITE
        | AreaFlags::EXEC
        | AreaFlags::LATE_RESERVE
        | AreaFlags::USER;
    let raw = u32::try_from(flags).map_err(|_| Errno::EInval)?;
    let area_flags = AreaFlags::from_bits_truncate(raw);
    if (raw & !allowed.bits()) != 0
        || area_flags.contains(AreaFlags::WRITE | AreaFlags::EXEC)
    {
        return Err(Errno::EInval);
    }
    let target_va = {
        let mut space = task.as_space.lock();
        let va = if start == 0 {
            space
                .find_free_region_aslr(size, PAGE_SIZE)
                .ok_or(Errno::ENoMem)?
        } else {
            VirtAddr::new(start)
        };
        space.create_area(va, size, area_flags)?;
        va
    };
    let aligned = target_va.align_down(PAGE_SIZE).as_usize();
    if out_bound != 0 {
        copy_to_curr_user(out_bound, &aligned.to_ne_bytes())?;
    }
    Ok(aligned)
}

pub fn sys_as_area_destroy(start: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    task.as_space.lock().unmap_area(VirtAddr::new(start))?;
    Ok(0)
}

/// Updates `READ | WRITE | EXEC` permissions on an existing `AsArea` (`AsAreaChangeFlags`).
pub fn sys_as_area_change_flags(start: usize, new_flags: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let raw = u32::try_from(new_flags).map_err(|_| Errno::EInval)?;
    let flags = AreaFlags::from_bits_truncate(raw);
    task.as_space.lock().change_area_flags(VirtAddr::new(start), flags)?;
    Ok(0)
}
