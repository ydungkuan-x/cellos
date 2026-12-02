//! Cross-Process Fast Userspace Mutex (Futex) keyed by Physical RAM Address (`PhysAddr`).
//!
//! Translates validated user addresses (populating `LATE_RESERVE` pages on demand) to physical
//! frame byte offsets so Futex locks, Condition Variables, Release Fences, and SHM SPSC Rings
//! synchronize across distinct processes sharing physical pages.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU32;
use quark_abi::mm::AreaFlags;
use quark_abi::{Errno, PhysAddr, TaskId, VirtAddr};
use crate::generic::mm::FRAME_ALLOCATOR;
use crate::generic::proc::sys::curr_task;
use crate::generic::synch::{IrqSpinLock, WaitQueue};
use crate::hal::phys_to_virt;

struct PinnedFrame(PhysAddr);

impl Drop for PinnedFrame {
    fn drop(&mut self) {
        FRAME_ALLOCATOR.lock().release_frame(self.0);
    }
}

static FUTEX_TABLE: IrqSpinLock<BTreeMap<u64, Arc<WaitQueue>>> = IrqSpinLock::new(BTreeMap::new());

fn lookup_or_create_wq(pa: PhysAddr) -> Arc<WaitQueue> {
    let key = pa.as_u64();
    let mut tbl = FUTEX_TABLE.lock();
    if let Some(wq) = tbl.get(&key) {
        return Arc::clone(wq);
    }
    let wq = Arc::new(WaitQueue::new());
    tbl.insert(key, Arc::clone(&wq));
    wq
}

fn cleanup_empty_wq(pa: PhysAddr, wq: &Arc<WaitQueue>) {
    let key = pa.as_u64();
    let mut tbl = FUTEX_TABLE.lock();
    let remove = tbl
        .get(&key)
        .map(|entry| {
            Arc::ptr_eq(entry, wq)
                && Arc::strong_count(entry) <= 2
                && entry.waiter_count() == 0
        })
        .unwrap_or(false);
    if remove {
        tbl.remove(&key);
    }
}

/// Wakes waiters belonging to `task_id`, plus any surviving peer threads sleeping on
/// shared memory physical pages still mapped into `task_id`'s `as_space` so dead peers never hang.
pub fn remove_task_futexes_in_as(
    task_id: TaskId,
    as_space: Option<&crate::generic::synch::Mutex<crate::generic::mm::AddressSpace>>,
) {
    let entries: Vec<(u64, Arc<WaitQueue>)> = {
        let tbl = FUTEX_TABLE.lock();
        tbl.iter().map(|(&k, v)| (k, Arc::clone(v))).collect()
    };
    if entries.is_empty() {
        return;
    }

    let mut remaining_shared_check: Vec<(u64, Arc<WaitQueue>)> = Vec::new();
    for (pa_key, wq) in entries {
        let _ = wq.wake_task(task_id);
        if wq.waiter_count() == 0 {
            cleanup_empty_wq(PhysAddr::new(pa_key), &wq);
        } else if as_space.is_some() {
            remaining_shared_check.push((pa_key, wq));
        }
    }

    if remaining_shared_check.is_empty() {
        return;
    }
    if let Some(space_lock) = as_space {
        let space = space_lock.lock();
        for (pa_key, wq) in remaining_shared_check {
            let page_pa = PhysAddr::new(pa_key & !((crate::generic::mm::PAGE_SIZE as u64) - 1));
            let holds_page = space.areas.values().any(|area| {
                let vg = area.vmo.lock();
                vg.frames.contains(&page_pa) || vg.lazy_frames.values().any(|&p| p == page_pa)
            });
            if holds_page {
                let _ = wq.wake_all();
            }
            cleanup_empty_wq(PhysAddr::new(pa_key), &wq);
        }
    }
}

/// Wakes waiters belonging to `task_id` and any surviving SHM peers if `task_id` is still registered.
pub fn remove_task_futexes(task_id: TaskId) {
    let task_opt = crate::generic::proc::task::get_task(task_id);
    remove_task_futexes_in_as(task_id, task_opt.as_ref().map(|t| &*t.as_space));
}

#[inline]
fn resolve_futex_paddr(uaddr: usize) -> Result<(PhysAddr, PinnedFrame), Errno> {
    if (uaddr & 0x3) != 0 {
        return Err(Errno::EInval);
    }
    let task = curr_task().ok_or(Errno::ENoEnt)?;
    let mut as_space = task.as_space.lock();
    let va = VirtAddr::new(uaddr);
    {
        let area = as_space.find_area(va).ok_or(Errno::EBadMem)?;
        if area.flags.contains(AreaFlags::DEVICE) || area.vmo.lock().is_mmio {
            return Err(Errno::EPerm);
        }
    }
    let pa = as_space.ensure_page_mapped(va, AreaFlags::READ)?;
    FRAME_ALLOCATOR.lock().retain_frame(pa);
    Ok((pa, PinnedFrame(pa)))
}

/// Blocks calling thread if `*(uaddr as *const u32) == expected`, optionally timing out after `timeout_ns`.
pub fn sys_futex_wait(uaddr: usize, expected: u32, timeout_ns: usize) -> Result<usize, Errno> {
    let (pa, pin) = resolve_futex_paddr(uaddr)?;
    // SAFETY: `uaddr` is pinned via `PinnedFrame` within non-MMIO user RAM mapped to `pa`.
    let word_ref = unsafe { &*(phys_to_virt(pa.as_u64()) as *const AtomicU32) };
    let wq = lookup_or_create_wq(pa);
    let res = wq.sleep_if_eq_pinned(word_ref, expected, timeout_ns as u64, pin);
    cleanup_empty_wq(pa, &wq);
    res.map(|()| 0)
}

/// Wakes up to `max_count` threads (across any process sharing `pa`) waiting on `uaddr`.
pub fn sys_futex_wake(uaddr: usize, max_count: usize) -> Result<usize, Errno> {
    if max_count == 0 {
        if (uaddr & 0x3) != 0 {
            return Err(Errno::EInval);
        }
        return Ok(0);
    }
    let (pa, _pin) = resolve_futex_paddr(uaddr)?;
    let wq_opt = FUTEX_TABLE.lock().get(&pa.as_u64()).cloned();
    let Some(wq) = wq_opt else {
        return Ok(0);
    };
    let woken = wq.wake_n(max_count);
    cleanup_empty_wq(pa, &wq);
    Ok(woken)
}
