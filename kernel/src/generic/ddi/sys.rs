//! DDI System Call Handlers with Strict Typed Capability Enforcement.

extern crate alloc;

use alloc::sync::Arc;
use quark_abi::ddi::{DmaAllocReq, DmaAllocResp, DmaPinReq, DmaSgEntry, IrqRegisterReq, PhysMapReq};
use quark_abi::mm::AreaFlags;
use quark_abi::{CapHandle, CapRights, CapType, Errno, PhysAddr, VirtAddr, CAP_NIL};
use crate::generic::cap::{CapObject, DmaPinObject};
use crate::generic::ddi::{ack_irq, register_irq, unregister_irq, IrqRegistration};
use crate::generic::mm::{FRAME_ALLOCATOR, PAGE_SIZE};
use crate::generic::proc::sys::curr_task;
use crate::generic::syscall::copy::{copy_from_curr_user, copy_to_curr_user, validate_user_buffer_flags};
use crate::hal::{
    phys_to_virt, CurrentInterrupt, CurrentIommu, CurrentMmu, InterruptHal, IommuHal, MmuHal,
    PageSize,
};

/// Maps physical MMIO registers; requires `CapType::Mmio` + `CapRights::MAP` covering requested range.
pub fn sys_mmio_map(a0: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let is_structured = a2 == 0 && a3 == 0 && a4 == 0 && a0 >= PAGE_SIZE;

    let (pa, explicit_va, size, flags, cap) = if is_structured {
        let mut req = PhysMapReq::default();
        // SAFETY: `PhysMapReq` is `#[repr(C)]` POD of exact `size_of::<PhysMapReq>()`.
        let req_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                (&mut req as *mut PhysMapReq) as *mut u8,
                core::mem::size_of::<PhysMapReq>(),
            )
        };
        copy_from_curr_user(req_bytes, a0)?;
        (
            PhysAddr::new(req.phys_addr),
            if a1 != 0 { Some(VirtAddr::new(a1)) } else { None },
            req.size.max(PAGE_SIZE),
            AreaFlags::from_bits_truncate(req.flags & !AreaFlags::EXEC.bits())
                | AreaFlags::DEVICE
                | AreaFlags::USER,
            req.cap_handle,
        )
    } else {
        let pa = PhysAddr::new(((a1 as u64) << 32) | (a0 as u32 as u64));
        let size = a3.max(1).checked_mul(PAGE_SIZE).ok_or(Errno::EInval)?;
        (
            pa,
            Some(VirtAddr::new(a2)),
            size,
            AreaFlags::from_bits_truncate((a4 as u32) & !AreaFlags::EXEC.bits())
                | AreaFlags::DEVICE
                | AreaFlags::USER,
            CAP_NIL,
        )
    };

    if ((pa.as_u64() as usize) & (PAGE_SIZE - 1)) != 0 {
        return Err(Errno::EInval);
    }
    task.cap_table.lock().authorize_mmio(cap, pa, size)?;
    let va = match explicit_va {
        Some(v) => v,
        None => task
            .as_space
            .lock()
            .find_free_region_aslr(size, PAGE_SIZE)
            .ok_or(Errno::ENoMem)?,
    };
    task.as_space.lock().map_backing_area(va, pa, size, flags)?;
    Ok(va.align_down(PAGE_SIZE).as_usize())
}

/// Unmaps a previously mapped physical MMIO `AsArea` (`MmioUnmap`).
pub fn sys_mmio_unmap(vaddr: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let va = VirtAddr::new(vaddr);
    let mut as_space = task.as_space.lock();
    let area = as_space.find_area(va).ok_or(Errno::ENoEnt)?;
    if !area.vmo.lock().is_mmio && !area.flags.contains(AreaFlags::DEVICE) {
        return Err(Errno::EInval);
    }
    as_space.unmap_area(va)?;
    Ok(0)
}

/// Allocates contiguous physical DMA frames; requires `CapType::Dma` + `CapRights::MAP`.
pub fn sys_dma_alloc(a0: usize, a1: usize, a2: usize, a3: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let is_structured = a3 == 0
        && a0 >= PAGE_SIZE
        && a1 >= PAGE_SIZE
        && (a2 & !(AreaFlags::WRITE_COMBINE.bits() as usize)) == 0;

    let (target_va, pages, align, mut flags, cap, out_resp_or_pa, structured) = if is_structured {
        let mut req = DmaAllocReq::default();
        // SAFETY: `DmaAllocReq` is `#[repr(C)]` POD.
        let req_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                (&mut req as *mut DmaAllocReq) as *mut u8,
                core::mem::size_of::<DmaAllocReq>(),
            )
        };
        copy_from_curr_user(req_bytes, a0)?;
        validate_user_buffer_flags(a1, core::mem::size_of::<DmaAllocResp>(), AreaFlags::WRITE)?;
        if req.size == 0 || (req.align != 0 && !req.align.is_power_of_two()) {
            return Err(Errno::EInval);
        }
        let raw_pages = req
            .size
            .checked_add(PAGE_SIZE - 1)
            .ok_or(Errno::EInval)?
            / PAGE_SIZE;
        let want_huge_2m = req.align >= PageSize::Size2M.bytes()
            || (req.size >= PageSize::Size2M.bytes() && req.align > PAGE_SIZE);
        let (pgs, eff_align, extra_flags) = if want_huge_2m {
            let aligned_pgs = (raw_pages
                .checked_add(511)
                .ok_or(Errno::EInval)?
                / 512)
                .checked_mul(512)
                .ok_or(Errno::EInval)?;
            (aligned_pgs, PageSize::Size2M.bytes(), AreaFlags::HUGE_2M)
        } else {
            (raw_pages, req.align.max(PAGE_SIZE), AreaFlags::empty())
        };
        let extra_wc = AreaFlags::from_bits_truncate(a2 as u32) & AreaFlags::WRITE_COMBINE;
        (
            None,
            pgs,
            eff_align,
            AreaFlags::READ
                | AreaFlags::WRITE
                | AreaFlags::USER
                | AreaFlags::DMA_CONTIGUOUS
                | extra_flags
                | extra_wc,
            req.cap_handle,
            a1,
            true,
        )
    } else {
        if a1 == 0 {
            return Err(Errno::EInval);
        }
        if a3 != 0 {
            validate_user_buffer_flags(a3, 8, AreaFlags::WRITE)?;
        }
        let legacy_raw = u32::try_from(a2).map_err(|_| Errno::EInval)?;
        let legacy_flags = AreaFlags::from_bits_truncate(legacy_raw);
        if legacy_flags.contains(AreaFlags::EXEC) {
            return Err(Errno::EInval);
        }
        (
            if a0 != 0 { Some(VirtAddr::new(a0)) } else { None },
            a1,
            PAGE_SIZE,
            AreaFlags::from_bits_truncate(legacy_raw & !(AreaFlags::DEVICE | AreaFlags::EXEC).bits())
                | AreaFlags::USER,
            CAP_NIL,
            a3,
            false,
        )
    };

    let size = pages.checked_mul(PAGE_SIZE).ok_or(Errno::EInval)?;
    let cur_dma = task
        .dma_allocated_bytes
        .load(core::sync::atomic::Ordering::Acquire);
    let dma_cap = task.cap_table.lock().authorize_dma(cap, size, cur_dma)?;
    task.try_charge_dma(size, dma_cap.max_bytes)?;

    let pa = if flags.contains(AreaFlags::HUGE_2M) {
        if let Some(aligned_pa) = FRAME_ALLOCATOR.lock().alloc_user_contiguous_aligned(pages, 512) {
            aligned_pa
        } else {
            flags = AreaFlags::from_bits_truncate(flags.bits() & !AreaFlags::HUGE_2M.bits());
            match FRAME_ALLOCATOR.lock().alloc_user_contiguous(pages) {
                Some(p) => p,
                None => {
                    task.uncharge_dma(size);
                    return Err(Errno::ENoMem);
                }
            }
        }
    } else {
        match FRAME_ALLOCATOR.lock().alloc_user_contiguous(pages) {
            Some(p) => p,
            None => {
                task.uncharge_dma(size);
                return Err(Errno::ENoMem);
            }
        }
    };
    let va = match target_va {
        Some(v) => v,
        None => match task.as_space.lock().find_free_region_aslr(size, align) {
            Some(v) => v,
            None => {
                task.uncharge_dma(size);
                let mut fa = FRAME_ALLOCATOR.lock();
                for i in 0..pages {
                    fa.release_frame(pa.offset((i * PAGE_SIZE) as u64));
                }
                return Err(Errno::ENoMem);
            }
        },
    };

    {
        let mut space = task.as_space.lock();
        if let Err(e) = space.map_backing_area(va, pa, size, flags) {
            drop(space);
            task.uncharge_dma(size);
            let mut fa = FRAME_ALLOCATOR.lock();
            for i in 0..pages {
                fa.release_frame(pa.offset((i * PAGE_SIZE) as u64));
            }
            return Err(e);
        }
        if let Some(area) = space.find_area(va) {
            area.vmo.lock().dma_charge = Some((task.id, size));
        }
    }

    // SAFETY: Newly allocated contiguous RAM frames accessed through kernel direct map.
    unsafe { core::ptr::write_bytes(phys_to_virt(pa.as_u64()) as *mut u8, 0, size); }
    CurrentMmu::clean_dcache_range(pa, size);

    if structured {
        let resp = DmaAllocResp {
            virt_addr: va.as_usize(),
            phys_addr: pa.as_u64(),
            size,
        };
        // SAFETY: `DmaAllocResp` is `#[repr(C)]` POD.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&resp as *const DmaAllocResp) as *const u8,
                core::mem::size_of::<DmaAllocResp>(),
            )
        };
        if let Err(e) = copy_to_curr_user(out_resp_or_pa, bytes) {
            let _ = task.as_space.lock().unmap_area(va);
            return Err(e);
        }
    } else if out_resp_or_pa != 0 {
        if let Err(e) = copy_to_curr_user(out_resp_or_pa, &pa.as_u64().to_ne_bytes()) {
            let _ = task.as_space.lock().unmap_area(va);
            return Err(e);
        }
    }

    Ok(0)
}

/// Frees a previously allocated DMA memory area (`DmaFree`).
pub fn sys_dma_free(vaddr: usize) -> Result<usize, Errno> {
    crate::generic::mm::sys::sys_as_area_destroy(vaddr)
}

/// Registers an IRQ route to caller's `Answerbox`; requires pre-granted `CapType::Irq` matching `irq`.
pub fn sys_irq_subscribe(a0: usize, a1: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let (irq, badge, req_cap) = if a0 >= PAGE_SIZE {
        let mut req = IrqRegisterReq::default();
        // SAFETY: `IrqRegisterReq` is `#[repr(C)]` POD.
        let req_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                (&mut req as *mut IrqRegisterReq) as *mut u8,
                core::mem::size_of::<IrqRegisterReq>(),
            )
        };
        copy_from_curr_user(req_bytes, a0)?;
        (req.irq, req.badge, req.cap_handle)
    } else {
        (a0 as u32, a1, CAP_NIL)
    };

    let handle: CapHandle = task.cap_table.lock().authorize_irq(req_cap, irq)?;
    let reg = IrqRegistration {
        task_id: task.id,
        answerbox: Arc::clone(&task.answerbox),
        badge,
        handle,
        masked: false,
    };
    register_irq(irq, reg)?;
    CurrentInterrupt::enable_irq_line(irq);
    Ok(handle.0 as usize)
}

/// Pins a user virtual memory range (e.g. SHM/LATE_RESERVE buffer), retains physical frame
/// refcounts via a `CapType::DmaPin` capability written to `req.pin_cap`, and returns coalesced
/// scatter-gather segments (`DmaSgEntry`); requires `CapType::Dma` + `CapRights::MAP`.
pub fn sys_dma_pin(req_ptr: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    validate_user_buffer_flags(req_ptr, core::mem::size_of::<DmaPinReq>(), AreaFlags::WRITE)?;
    let mut req = DmaPinReq::default();
    // SAFETY: `DmaPinReq` is `#[repr(C)]` POD.
    let req_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut req as *mut DmaPinReq) as *mut u8,
            core::mem::size_of::<DmaPinReq>(),
        )
    };
    copy_from_curr_user(req_bytes, req_ptr)?;
    if req.size == 0 {
        return Err(Errno::EInval);
    }
    let start_page = req.vaddr & !(PAGE_SIZE - 1);
    let end_va = req.vaddr.checked_add(req.size).ok_or(Errno::EInval)?;
    let end_page = end_va.checked_add(PAGE_SIZE - 1).ok_or(Errno::EInval)? & !(PAGE_SIZE - 1);
    let charge_bytes = end_page - start_page;
    let cur_dma = task
        .dma_allocated_bytes
        .load(core::sync::atomic::Ordering::Acquire);
    let dma_cap = task.cap_table.lock().authorize_dma(req.cap_handle, charge_bytes, cur_dma)?;
    task.try_charge_dma(charge_bytes, dma_cap.max_bytes)?;

    let pinned = match task.as_space.lock().pin_pages(VirtAddr::new(req.vaddr), req.size) {
        Ok(p) => p,
        Err(e) => {
            task.uncharge_dma(charge_bytes);
            return Err(e);
        }
    };
    let owner_charge = if pinned.is_mmio {
        task.uncharge_dma(charge_bytes);
        None
    } else {
        Some((task.id, charge_bytes))
    };
    let mut pin_obj = DmaPinObject {
        frames: pinned.frames,
        domain: Arc::clone(&dma_cap.domain),
        iova_mappings: alloc::vec::Vec::new(),
        owner_charge,
    };
    let mut entries = pinned.entries;
    if !pinned.is_mmio {
        pin_obj
            .iova_mappings
            .try_reserve_exact(entries.len())
            .map_err(|_| Errno::ENoMem)?;
        for seg in &mut entries {
            let phys = PhysAddr::new(seg.phys_addr);
            CurrentMmu::clean_dcache_range(phys, seg.len);
            let seg_pages = (seg.len + PAGE_SIZE - 1) / PAGE_SIZE;
            let iova = CurrentIommu::map_pages(dma_cap.domain_id(), phys, seg_pages, true)?;
            pin_obj.iova_mappings.push((iova, seg_pages));
            // `DmaSgEntry.phys_addr` carries the device IOVA (identity-equal to PA under PassthroughIommu).
            seg.phys_addr = iova.0 as u64;
        }
    }
    let pin_obj = Arc::new(pin_obj);
    let total = entries.len();
    if req.out_entries_ptr != 0 && req.max_entries > 0 {
        let count = total.min(req.max_entries);
        let byte_len = count
            .checked_mul(core::mem::size_of::<DmaSgEntry>())
            .ok_or(Errno::EInval)?;
        validate_user_buffer_flags(req.out_entries_ptr, byte_len, AreaFlags::WRITE)?;
        // SAFETY: `[DmaSgEntry]` is `#[repr(C)]` POD slice of `byte_len` initialized bytes.
        let bytes = unsafe {
            core::slice::from_raw_parts(entries.as_ptr() as *const u8, byte_len)
        };
        copy_to_curr_user(req.out_entries_ptr, bytes)?;
    }
    let pin_cap = task
        .cap_table
        .lock()
        .publish_new(CapObject::DmaPin(pin_obj), CapRights::READ | CapRights::MAP)?;
    req.pin_cap = pin_cap;
    // SAFETY: `DmaPinReq` is `#[repr(C)]` POD initialized above.
    let out_bytes = unsafe {
        core::slice::from_raw_parts(
            (&req as *const DmaPinReq) as *const u8,
            core::mem::size_of::<DmaPinReq>(),
        )
    };
    if let Err(e) = copy_to_curr_user(req_ptr, out_bytes) {
        let _ = task.cap_table.lock().revoke(pin_cap);
        return Err(e);
    }
    Ok(total)
}

/// Releases a `CapType::DmaPin` token, decrementing refcounts on all pinned physical frames.
pub fn sys_dma_unpin(pin_cap: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let handle = CapHandle(pin_cap as u32);
    let mut caps = task.cap_table.lock();
    caps.get_typed(handle, CapType::DmaPin, CapRights::empty())?;
    if caps.revoke(handle) {
        Ok(0)
    } else {
        Err(Errno::EBadF)
    }
}

pub fn sys_irq_ack(irq: u32) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let _ = task.cap_table.lock().authorize_irq(CAP_NIL, irq)?;
    ack_irq(irq, task.id)?;
    CurrentInterrupt::enable_irq_line(irq);
    Ok(0)
}

pub fn sys_irq_unsubscribe(irq: u32) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let _ = task.cap_table.lock().authorize_irq(CAP_NIL, irq)?;
    unregister_irq(irq, task.id)?;
    CurrentInterrupt::disable_irq_line(irq);
    Ok(0)
}
