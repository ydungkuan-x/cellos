//! IPC & Capability Delegation System Call Handlers.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use quark_abi::ipc::{
    IpcAnswer, IpcCall, IpcData, DATA_XFER_LIMIT, IPC_CALL_ANSWERED, IPC_CALL_ATTACH_CAP,
    IPC_CALL_DISCARD_ANSWER, IPC_CALL_FORWARDED, IPC_CALL_NOTIF, IPC_M_CONNECT_ME_TO,
    IPC_M_CONNECT_TO_ME, IPC_M_DATA_READ, IPC_M_DATA_WRITE, IPC_M_SHARE_IN, IPC_M_SHARE_OUT,
};
use quark_abi::mm::AreaFlags;
use quark_abi::{CapHandle, CapRights, Errno, TaskId, VirtAddr, CAP_NIL, PHONE_NS};
use crate::generic::cap::CapObject;
use crate::generic::ddi::{consume_shm, lookup_shm, register_shm_mint, ShmOffer};
use crate::generic::ipc::{Answerbox, Phone};
use crate::generic::mm::PAGE_SIZE;
use crate::generic::proc::sys::curr_task;
use crate::generic::proc::task::{get_task, Task};
use crate::generic::synch::IrqSpinLock;
use crate::generic::syscall::copy::{copy_from_curr_user, copy_to_curr_user, copy_to_user, validate_user_buffer_flags};
use crate::hal::{CurrentMmu, MmuHal, PageSize};

fn try_alloc_zeroed_buf(len: usize) -> Result<Vec<u8>, Errno> {
    let mut buf = Vec::new();
    if len > 0 {
        buf.try_reserve_exact(len).map_err(|_| Errno::ENoMem)?;
        buf.resize(len, 0);
    }
    Ok(buf)
}

fn build_shm_offer(
    task: &Task,
    allowed_task: Option<TaskId>,
    va_raw: usize,
    req_size: usize,
) -> Result<ShmOffer, Errno> {
    let space = task.as_space.lock();
    let area = space.find_area(VirtAddr::new(va_raw)).ok_or(Errno::EBadMem)?;
    if area.flags.contains(AreaFlags::DEVICE) || area.vmo.lock().is_mmio {
        return Err(Errno::EPerm);
    }
    let aligned_req_va = VirtAddr::new(va_raw).align_down(PAGE_SIZE).as_usize();
    let off_in_area = aligned_req_va.saturating_sub(area.start.as_usize());
    let max_avail = area.size.saturating_sub(off_in_area);
    if max_avail == 0 {
        return Err(Errno::EInval);
    }
    let eff_size = if req_size == 0 {
        max_avail
    } else {
        let aligned_req = req_size
            .checked_add(PAGE_SIZE - 1)
            .ok_or(Errno::EInval)?
            & !(PAGE_SIZE - 1);
        if aligned_req > max_avail {
            return Err(Errno::EInval);
        }
        aligned_req
    };
    let vmo_offset = area.vmo_offset.checked_add(off_in_area).ok_or(Errno::EInval)?;
    let paddr = CurrentMmu::translate_user_page(space.root_pt, VirtAddr::new(aligned_req_va))
        .unwrap_or_else(|| area.paddr());
    Ok(ShmOffer {
        owner_task: task.id,
        allowed_task,
        vmo: Arc::downgrade(&area.vmo),
        vmo_offset,
        src_vaddr: VirtAddr::new(aligned_req_va),
        paddr,
        size: eff_size,
        area_flags: area.flags,
    })
}

fn share_offer_into_task(
    offer: &ShmOffer,
    task: &Task,
    dst_va: VirtAddr,
    req_flags: AreaFlags,
) -> Result<(), Errno> {
    let vmo = offer.vmo.upgrade().ok_or(Errno::ENoEnt)?;
    let mut allowed_rw = offer.area_flags & (AreaFlags::READ | AreaFlags::WRITE);
    if offer.area_flags.contains(AreaFlags::EXEC) {
        allowed_rw |= AreaFlags::READ;
    }
    if allowed_rw.bits() == 0 {
        return Err(Errno::EPerm);
    }
    let flags = allowed_rw
        | AreaFlags::USER
        | (offer.area_flags & (AreaFlags::HUGE_2M | AreaFlags::LATE_RESERVE | AreaFlags::WRITE_COMBINE))
        | (req_flags & AreaFlags::WRITE_COMBINE);
    task.as_space
        .lock()
        .attach_shared_vmo_range(vmo, offer.vmo_offset, offer.size, dst_va, flags)?;
    Ok(())
}

pub fn sys_ipc_call(ph: usize, method: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::EBadF)?;
    let req_handle = CapHandle(ph as u32);
    let call_flags = (ph >> 32) as u32;
    let discard_answer = (call_flags & IPC_CALL_DISCARD_ANSWER) != 0;
    let attach_cap = (call_flags & IPC_CALL_ATTACH_CAP) != 0;

    // Server answering a client request with a scoped SHM grant passes `ph == 0, a2 == call_id`.
    if method == IPC_M_SHARE_OUT && req_handle.0 == 0 {
        let allowed_task = task
            .answerbox
            .lock()
            .pending_call_caller_task(a2)
            .ok_or(Errno::ENoEnt)?;
        let offer = build_shm_offer(&task, Some(allowed_task), a1, a3)?;
        let tok = register_shm_mint(offer)?;
        return Ok(tok);
    }

    let phone = {
        let caps = task.cap_table.lock();
        match caps.get_phone(req_handle) {
            Ok(p) => p,
            Err(_) if req_handle.0 == 0 && method != IPC_M_SHARE_IN => caps.get_phone(PHONE_NS)?,
            Err(e) => return Err(e),
        }
    };

    let mut call = IpcCall::new(method);
    call.args[0] = a1;
    call.args[1] = a2;
    call.args[2] = a3;
    call.args[3] = a4;
    let mut payload = None;
    let mut attached_cap: Option<(CapObject, CapRights)> = None;

    if method == IPC_M_SHARE_OUT {
        let peer_id = phone
            .lock()
            .callee_box
            .as_ref()
            .map(|b| b.lock().task_id)
            .ok_or(Errno::EHangup)?;
        let offer = build_shm_offer(&task, Some(peer_id), a1, a3)?;
        let offer_size = offer.size;
        let tok = register_shm_mint(offer)?;
        call.args[1] = tok;
        call.args[2] = offer_size;
    } else if method == IPC_M_SHARE_IN {
        let peer_id = phone
            .lock()
            .callee_box
            .as_ref()
            .map(|b| b.lock().task_id)
            .ok_or(Errno::EHangup)?;
        let offer = lookup_shm(a2).ok_or(Errno::ENoEnt)?;
        if offer.owner_task != peer_id {
            return Err(Errno::EPerm);
        }
        if offer.allowed_task != Some(task.id) && offer.owner_task != task.id {
            return Err(Errno::EPerm);
        }
        if a3 != 0 {
            validate_user_buffer_flags(a3, core::mem::size_of::<usize>(), AreaFlags::WRITE)?;
        }
        let req_align = if (offer.area_flags.contains(AreaFlags::HUGE_2M)
            && (offer.vmo_offset & PageSize::Size2M.align_mask()) == 0
            && (offer.size % PageSize::Size2M.bytes()) == 0)
            || offer.size >= PageSize::Size2M.bytes()
        {
            PageSize::Size2M.bytes()
        } else {
            PAGE_SIZE
        };
        let target_va = if a1 == 0 {
            task.as_space
                .lock()
                .find_free_region_aslr(offer.size, req_align)
                .ok_or(Errno::ENoMem)?
        } else {
            VirtAddr::new(a1).align_down(PAGE_SIZE)
        };
        let req_flags = AreaFlags::from_bits_truncate(a4 as u32) & AreaFlags::WRITE_COMBINE;
        share_offer_into_task(&offer, &task, target_va, req_flags)?;
        if a3 != 0 {
            if let Err(e) = copy_to_curr_user(a3, &target_va.as_usize().to_ne_bytes()) {
                let _ = task.as_space.lock().unmap_area(target_va);
                return Err(e);
            }
        }
        if offer.allowed_task == Some(task.id) {
            let _ = consume_shm(a2);
        }
        if discard_answer {
            return Ok(target_va.as_usize());
        }
        call.args[0] = target_va.as_usize();
        call.args[1] = 0;
        call.args[2] = offer.size;
    } else if method == IPC_M_CONNECT_TO_ME {
        if discard_answer {
            return Err(Errno::EInval);
        }
        let callee_box = phone.lock().callee_box.clone().ok_or(Errno::EHangup)?;
        let callee_id = {
            let g = callee_box.lock();
            if g.closed {
                return Err(Errno::EHangup);
            }
            if g.is_full() {
                return Err(Errno::EAgain);
            }
            g.task_id
        };
        let cb_phone = Arc::new(IrqSpinLock::new(Phone::new_connected(
            callee_id,
            Arc::clone(&task.answerbox),
        )));
        attached_cap = Some((CapObject::Phone(cb_phone), CapRights::ALL));
    } else if method == IPC_M_DATA_WRITE {
        if a2 > DATA_XFER_LIMIT {
            return Err(Errno::EInval);
        }
        let mut buf = try_alloc_zeroed_buf(a2)?;
        if a2 > 0 {
            copy_from_curr_user(&mut buf, a1)?;
        }
        payload = Some(buf);
    } else if method == IPC_M_DATA_READ {
        if a2 > DATA_XFER_LIMIT {
            return Err(Errno::EInval);
        }
        if a2 > 0 {
            validate_user_buffer_flags(a1, a2, AreaFlags::WRITE)?;
        }
    }

    if attach_cap && method != IPC_M_CONNECT_TO_ME {
        const EXPLICIT_RIGHTS_BIT: usize = 1usize << 48;
        let src_handle = CapHandle(a4 as u32);
        let req_rights = if (a4 & EXPLICIT_RIGHTS_BIT) != 0 {
            CapRights::from_bits_truncate(((a4 >> 32) & 0xFFFF) as u32)
        } else if (a4 >> 32) != 0 {
            CapRights::from_bits_truncate((a4 >> 32) as u32)
        } else {
            CapRights::ALL
        };
        let (obj, granted_rights) = task
            .cap_table
            .lock()
            .authorize_grant_clone(src_handle, req_rights)?;
        attached_cap = Some((obj, granted_rights));
    }

    let caller_box = if discard_answer { None } else { Some(Arc::clone(&task.answerbox)) };
    let flags = if discard_answer { IPC_CALL_DISCARD_ANSWER } else { 0 };
    let res = phone
        .lock()
        .send_call_with_data_and_cap(call, caller_box, flags, payload, attached_cap);
    res
}

pub fn sys_ipc_answer(call_id: usize, retval: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let mut item = task
        .answerbox
        .lock()
        .take_pending_call(call_id)
        .ok_or(Errno::ENoEnt)?;

    let mut final_retval = Errno::from_i32(retval as i32);
    let mut ans_args = [a1, a2, a3, a4, 0];

    if retval == 0 {
        if item.call.method == IPC_M_CONNECT_ME_TO {
            if let Some(ref caller_box) = item.caller_box {
                let caller_id = caller_box.lock().task_id;
                let target_box = if a1 != 0 {
                    task.cap_table
                        .lock()
                        .get_phone(CapHandle(a1 as u32))
                        .ok()
                        .and_then(|p| p.lock().callee_box.clone())
                } else {
                    None
                }
                .unwrap_or_else(|| Arc::clone(&task.answerbox));

                if let Some(caller_task) = get_task(caller_id) {
                    let mut caps = caller_task.cap_table.lock();
                    match caps.alloc_handle_checked() {
                        Ok(handle) => {
                            let client_phone = Arc::new(IrqSpinLock::new(Phone::new_connected(caller_id, target_box)));
                            if caps.publish(handle, CapObject::Phone(client_phone), CapRights::ALL).is_ok() {
                                ans_args[0] = handle.0 as usize;
                            } else {
                                final_retval = Errno::EInval;
                            }
                        }
                        Err(_) => {
                            final_retval = Errno::ENoMem;
                        }
                    }
                }
            }
        } else if item.call.method == IPC_M_DATA_READ {
            if let Some(ref caller_box) = item.caller_box {
                let max_len = item.call.args[1].min(DATA_XFER_LIMIT);
                let copy_len = a2.min(max_len);
                let mut err_ret: Option<Errno> = None;
                if copy_len > 0 {
                    if a1 == 0 {
                        err_ret = Some(Errno::EInval);
                    } else {
                        match try_alloc_zeroed_buf(copy_len) {
                            Err(e) => err_ret = Some(e),
                            Ok(mut buf) => {
                                if copy_from_curr_user(&mut buf, a1).is_err() {
                                    err_ret = Some(Errno::EInval);
                                } else {
                                    let caller_id = caller_box.lock().task_id;
                                    if let Some(caller_task) = get_task(caller_id) {
                                        let caller_as = caller_task.as_space.lock();
                                        if copy_to_user(&caller_as, VirtAddr::new(item.call.args[0]), &buf).is_err() {
                                            err_ret = Some(Errno::EInval);
                                        }
                                    } else {
                                        err_ret = Some(Errno::EInval);
                                    }
                                }
                            }
                        }
                    }
                }
                match err_ret {
                    None => ans_args[1] = copy_len,
                    Some(e) => {
                        final_retval = e;
                        ans_args = [0; 5];
                    }
                }
            }
        }
    } else if item.call.method == IPC_M_CONNECT_TO_ME {
        if let Some(h) = item.received_cap_handle.take() {
            let _ = task.cap_table.lock().revoke(h);
        } else if item.call.args[4] != 0 {
            let _ = task.cap_table.lock().revoke(CapHandle(item.call.args[4] as u32));
        }
    }

    item.data = None;
    item.attached_cap = None;
    item.answer = IpcAnswer { retval: final_retval, _pad0: 0, args: ans_args };
    item.flags |= IPC_CALL_ANSWERED;
    if let Some(cb) = item.caller_box.clone() {
        cb.lock().enqueue_answer(item);
    }
    if final_retval == Errno::EOk {
        Ok(0)
    } else {
        Err(final_retval)
    }
}

/// Atomically forwards a pending incoming IPC call to another endpoint (`SyscallId::IpcForward`).
/// Rolls back cleanly to caller `pending_answers` if the destination queue rejects the call.
pub fn sys_ipc_forward(call_id: usize, phone_handle: usize, _flags: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let phone = task.cap_table.lock().get_phone(CapHandle(phone_handle as u32))?;
    let target_box = phone.lock().callee_box.clone().ok_or(Errno::EHangup)?;
    let target_id = target_box.lock().task_id;
    let mut item = task
        .answerbox
        .lock()
        .take_pending_call(call_id)
        .ok_or(Errno::ENoEnt)?;
    let old_cap_handle = item.received_cap_handle.take();
    let orig_flags = item.flags;
    item.flags |= IPC_CALL_FORWARDED;
    if item.call.method == IPC_M_CONNECT_TO_ME {
        if let Some((CapObject::Phone(ref cb_phone), _)) = item.attached_cap {
            cb_phone.lock().caller_task_id = target_id;
        }
    }
    if let Err((e, mut returned)) = target_box.lock().try_enqueue_call(item, None) {
        returned.flags = orig_flags;
        returned.received_cap_handle = old_cap_handle;
        if returned.call.method == IPC_M_CONNECT_TO_ME {
            if let Some((CapObject::Phone(ref cb_phone), _)) = returned.attached_cap {
                cb_phone.lock().caller_task_id = task.id;
            }
        }
        if let Some(mut unqueued) = task.answerbox.lock().restore_pending_call(returned) {
            if let Some(h) = old_cap_handle {
                let _ = task.cap_table.lock().revoke(h);
            }
            if (unqueued.flags & IPC_CALL_DISCARD_ANSWER) == 0 {
                if let Some(cb) = unqueued.caller_box.take() {
                    unqueued.answer = IpcAnswer {
                        retval: Errno::EHangup,
                        _pad0: 0,
                        args: [0; 5],
                    };
                    unqueued.flags |= IPC_CALL_ANSWERED;
                    cb.lock().enqueue_answer(unqueued);
                }
            }
        }
        return Err(e);
    }
    if let Some(h) = old_cap_handle {
        let _ = task.cap_table.lock().revoke(h);
    }
    Ok(0)
}

pub fn sys_ipc_wait(out_ptr: usize, wait_mode: usize, wait_call_id: usize, max_len: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    if wait_mode == 3 {
        let data = task
            .answerbox
            .lock()
            .peek_pending_data(wait_call_id)
            .ok_or(Errno::ENoEnt)?;
        let copy_len = data.len().min(max_len);
        if copy_len > 0 {
            validate_user_buffer_flags(out_ptr, copy_len, AreaFlags::WRITE)?;
            copy_to_curr_user(out_ptr, &data[..copy_len])?;
        }
        return Ok(copy_len);
    }

    if out_ptr != 0 {
        validate_user_buffer_flags(out_ptr, core::mem::size_of::<IpcData>(), AreaFlags::WRITE)?;
    }
    let mut item = match wait_mode {
        1 => Answerbox::wait_for_call(&task.answerbox)?,
        2 => Answerbox::wait_for_answer(&task.answerbox, wait_call_id)?,
        _ => Answerbox::wait_any_blocking(&task.answerbox)?,
    };
    if out_ptr == 0 {
        // Drop any unreceived attached cap instead of publishing a silent leaked CapHandle.
        item.attached_cap = None;
        return Ok(0);
    }
    let mut published_cap = CAP_NIL;
    if (item.flags & IPC_CALL_ANSWERED) == 0 {
        if let Some((obj, rights)) = item.attached_cap.take() {
            if let Ok(h) = task.cap_table.lock().publish_new(obj, rights) {
                published_cap = h;
                if item.caller_box.is_some() && (item.flags & IPC_CALL_NOTIF) == 0 {
                    task.answerbox.lock().set_pending_received_cap(item.call_id, h);
                }
            }
        }
    }
    let mut d = IpcData::new();
    d.flags = item.flags;
    d.request_label = item.call_id;
    d.task_id = item
        .caller_box
        .as_ref()
        .map(|b| b.lock().task_id)
        .unwrap_or(item.sender_task_id);
    if (item.flags & IPC_CALL_ANSWERED) != 0 {
        d.set_retval(item.answer.retval);
        d.args[1..6].copy_from_slice(&item.answer.args);
    } else {
        d.set_imethod(item.call.method);
        d.args[1..6].copy_from_slice(&item.call.args);
        d.cap_handle = published_cap;
        if item.call.method == IPC_M_CONNECT_TO_ME && published_cap != CAP_NIL {
            d.args[5] = published_cap.0 as usize;
        }
    }
    // SAFETY: `IpcData` is plain `#[repr(C)]` POD initialized above.
    let bytes = unsafe {
        core::slice::from_raw_parts((&d as *const IpcData) as *const u8, core::mem::size_of::<IpcData>())
    };
    if let Err(e) = copy_to_curr_user(out_ptr, bytes) {
        if published_cap != CAP_NIL {
            let _ = task.cap_table.lock().revoke(published_cap);
            if item.caller_box.is_some() && (item.flags & IPC_CALL_NOTIF) == 0 {
                task.answerbox.lock().clear_pending_received_cap(item.call_id);
            }
        }
        if item.caller_box.is_some()
            && (item.flags & IPC_CALL_NOTIF) == 0
            && (item.flags & IPC_CALL_ANSWERED) == 0
        {
            Answerbox::abort_pending_call(&task.answerbox, item.call_id, Errno::EParty);
        }
        return Err(e);
    }
    Ok(0)
}

pub fn sys_ipc_hangup(ph: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::EBadF)?;
    let phone = task.cap_table.lock().get_phone(CapHandle(ph as u32))?;
    let _ = phone.lock().hangup(Some(Arc::clone(&task.answerbox)));
    Ok(0)
}

/// Delegates a narrowed capability from caller's `CapTable` to destination task (`Task(GRANT)` or `Spawn(SPAWN)`).
pub fn sys_cap_grant(dst_task_id: u64, src_handle: u32, rights_bits: u32) -> Result<usize, Errno> {
    let caller = curr_task().ok_or(Errno::ENoEnt)?;
    let dst_tid = TaskId::new(dst_task_id);
    let dst = get_task(dst_tid).ok_or(Errno::ENoEnt)?;
    let req_rights = CapRights::from_bits_truncate(rights_bits);
    let (obj, granted_rights) = {
        let caps = caller.cap_table.lock();
        caps.authorize_grant_to_task(dst_tid)?;
        caps.authorize_grant_clone(CapHandle(src_handle), req_rights)?
    };
    let granted = dst.cap_table.lock().publish_new(obj, granted_rights)?;
    Ok(granted.0 as usize)
}

/// Revokes a capability handle from caller's `CapTable` (`CapRevoke`), hanging up phones first.
pub fn sys_cap_revoke(cap_handle: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let raw = u32::try_from(cap_handle).map_err(|_| Errno::EInval)?;
    let handle = CapHandle(raw);
    if handle == CAP_NIL {
        return Err(Errno::EInval);
    }
    let obj = task.cap_table.lock().get(handle, CapRights::empty())?;
    if let CapObject::Phone(p) = obj {
        let _ = p.lock().hangup(Some(Arc::clone(&task.answerbox)));
    }
    if task.cap_table.lock().revoke(handle) {
        Ok(0)
    } else {
        Err(Errno::EBadF)
    }
}
