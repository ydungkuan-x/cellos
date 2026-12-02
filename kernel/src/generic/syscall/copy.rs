//! User-space memory validation and copy primitives.

use quark_abi::mm::AreaFlags;
use quark_abi::{Errno, VirtAddr};
use crate::generic::mm::as_space::{is_valid_user_range, AddressSpace};
use crate::generic::mm::PAGE_SIZE;
use crate::generic::proc::sys::curr_task;
use crate::hal::{CurrentMmu, MmuHal};

/// Validates that `[ptr, ptr + size)` is within user address bounds and a valid `AsArea` of current task.
pub fn validate_user_buffer(ptr: usize, size: usize) -> Result<(), Errno> {
    validate_user_buffer_flags(ptr, size, AreaFlags::READ)
}

pub fn validate_user_buffer_flags(ptr: usize, size: usize, required: AreaFlags) -> Result<(), Errno> {
    if size == 0 {
        return Ok(());
    }
    if !is_valid_user_range(ptr, size) {
        return Err(Errno::EInval);
    }
    let task = curr_task().ok_or(Errno::EPerm)?;
    let mut as_space = task.as_space.lock();
    as_space.ensure_range_mapped(ptr, size, required)
}

pub fn validate_as_buffer(as_space: &AddressSpace, ptr: usize, size: usize, required: AreaFlags) -> Result<(), Errno> {
    as_space.validate_range(ptr, size, required)
}

fn validate_non_mmio_as_buffer(
    as_space: &AddressSpace,
    ptr: usize,
    size: usize,
    required: AreaFlags,
) -> Result<(), Errno> {
    if size == 0 {
        return Ok(());
    }
    as_space.validate_range(ptr, size, required)?;
    let end = ptr.checked_add(size).ok_or(Errno::EInval)?;
    let mut cursor = ptr;
    while cursor < end {
        let area = as_space.find_area(VirtAddr::new(cursor)).ok_or(Errno::EPerm)?;
        if area.flags.contains(AreaFlags::DEVICE) || area.vmo.lock().is_mmio {
            return Err(Errno::EPerm);
        }
        let area_end = area.start.as_usize().checked_add(area.size).ok_or(Errno::EInval)?;
        if area_end <= cursor {
            return Err(Errno::EPerm);
        }
        cursor = end.min(area_end);
    }
    Ok(())
}

pub fn copy_from_user(as_space: &AddressSpace, dst: &mut [u8], src: VirtAddr) -> Result<(), Errno> {
    validate_non_mmio_as_buffer(as_space, src.as_usize(), dst.len(), AreaFlags::READ)?;
    let _pan = crate::hal::PanGuard::new();
    let mut off = 0usize;
    while off < dst.len() {
        let cur_va = src.as_usize() + off;
        let chunk = (dst.len() - off).min(PAGE_SIZE - (cur_va & (PAGE_SIZE - 1)));
        let pa = CurrentMmu::translate_user_page(as_space.root_pt, VirtAddr::new(cur_va))
            .ok_or(Errno::EBadMem)?;
        // SAFETY: `cur_va` is validated within non-MMIO `as_space` (READ) and RAM is direct-mapped.
        unsafe {
            core::ptr::copy_nonoverlapping(
                crate::hal::phys_to_virt(pa.as_u64()) as *const u8,
                dst.as_mut_ptr().add(off),
                chunk,
            );
        }
        off += chunk;
    }
    Ok(())
}

pub fn copy_to_user(as_space: &AddressSpace, dst: VirtAddr, src: &[u8]) -> Result<(), Errno> {
    validate_non_mmio_as_buffer(as_space, dst.as_usize(), src.len(), AreaFlags::WRITE)?;
    let _pan = crate::hal::PanGuard::new();
    let mut off = 0usize;
    while off < src.len() {
        let cur_va = dst.as_usize() + off;
        let chunk = (src.len() - off).min(PAGE_SIZE - (cur_va & (PAGE_SIZE - 1)));
        let pa = CurrentMmu::translate_user_page(as_space.root_pt, VirtAddr::new(cur_va))
            .ok_or(Errno::EBadMem)?;
        // SAFETY: `cur_va` is validated within non-MMIO `as_space` (WRITE) and RAM is direct-mapped.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr().add(off),
                crate::hal::phys_to_virt(pa.as_u64()) as *mut u8,
                chunk,
            );
        }
        off += chunk;
    }
    Ok(())
}

pub fn copy_from_curr_user(dst: &mut [u8], src: usize) -> Result<(), Errno> {
    if dst.is_empty() {
        return Ok(());
    }
    if !is_valid_user_range(src, dst.len()) {
        return Err(Errno::EInval);
    }
    let task = curr_task().ok_or(Errno::EPerm)?;
    let mut as_space = task.as_space.lock();
    as_space.ensure_range_mapped(src, dst.len(), AreaFlags::READ)?;
    copy_from_user(&as_space, dst, VirtAddr::new(src))
}

pub fn copy_to_curr_user(dst: usize, src: &[u8]) -> Result<(), Errno> {
    if src.is_empty() {
        return Ok(());
    }
    if !is_valid_user_range(dst, src.len()) {
        return Err(Errno::EInval);
    }
    let task = curr_task().ok_or(Errno::EPerm)?;
    let mut as_space = task.as_space.lock();
    as_space.ensure_range_mapped(dst, src.len(), AreaFlags::WRITE)?;
    copy_to_user(&as_space, VirtAddr::new(dst), src)
}
