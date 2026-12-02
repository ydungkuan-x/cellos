//! User-space dynamic memory allocator backed by a contiguous `LATE_RESERVE` region
//! from `SYS_AS_AREA_CREATE`. Uses `core::ptr::NonNull<FreeNode>` with raw `ptr::read`
//! and `ptr::write` operations to avoid Stacked Borrows aliasing UB.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use quark_abi::types::VirtAddr;
use quark_abi::AreaFlags;

use crate::sync::FutexLock;
use crate::syscall::{sys_as_area_create, sys_as_area_destroy};

const USER_HEAP_BASE: usize = 0x2000_0000;
const HEAP_RESERVE_BYTES: usize = 256 * 1024 * 1024;
const INITIAL_HEAP_BYTES: usize = 512 * 1024;
const GROW_MIN_BYTES: usize = 512 * 1024;
const PAGE_SIZE: usize = 4096;
const MIN_ALIGN: usize = 16;
const NODE_SIZE: usize = size_of::<FreeNode>();
const MAX_EXTRA_AREAS: usize = 16;

#[repr(C)]
#[derive(Clone, Copy)]
struct FreeNode {
    size: usize,
    next: Option<NonNull<FreeNode>>,
}

#[inline]
const fn checked_align_up(val: usize, align: usize) -> Option<usize> {
    if !align.is_power_of_two() {
        return None;
    }
    match val.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

struct AllocLockGuard<'a>(&'a FutexLock);

impl<'a> AllocLockGuard<'a> {
    #[inline]
    fn acquire(lock: &'a FutexLock) -> Self {
        lock.lock();
        Self(lock)
    }
}

impl Drop for AllocLockGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.unlock();
    }
}

pub struct UserAllocator {
    head: UnsafeCell<Option<NonNull<FreeNode>>>,
    cursor: UnsafeCell<usize>,
    region_end: UnsafeCell<usize>,
    extra_areas: UnsafeCell<[Option<(usize, usize)>; MAX_EXTRA_AREAS]>,
    extra_area_count: UnsafeCell<usize>,
    lock: FutexLock,
}

impl UserAllocator {
    pub const fn new() -> Self {
        Self {
            head: UnsafeCell::new(None),
            cursor: UnsafeCell::new(0),
            region_end: UnsafeCell::new(0),
            extra_areas: UnsafeCell::new([None; MAX_EXTRA_AREAS]),
            extra_area_count: UnsafeCell::new(0),
            lock: FutexLock::new(),
        }
    }

    #[inline]
    unsafe fn read_node(ptr: NonNull<FreeNode>) -> FreeNode {
        // SAFETY: Caller holds `self.lock` and `ptr` points to an initialized `FreeNode` in free storage.
        unsafe { ptr::read(ptr.as_ptr()) }
    }

    #[inline]
    unsafe fn write_node(ptr: NonNull<FreeNode>, node: FreeNode) {
        // SAFETY: Caller holds `self.lock` and `ptr` points to writable `NODE_SIZE`-aligned free storage.
        unsafe { ptr::write(ptr.as_ptr(), node) }
    }

    /// Inserts `[addr, addr + size)` into the address-sorted free list and coalesces adjacent blocks.
    fn insert_free_block(&self, addr: usize, size: usize) {
        if size < NODE_SIZE || addr == 0 {
            return;
        }
        let mut prev: Option<NonNull<FreeNode>> = None;
        // SAFETY: Protected by `self.lock`.
        let mut curr = unsafe { *self.head.get() };

        while let Some(c_ptr) = curr {
            if (c_ptr.as_ptr() as usize) >= addr {
                break;
            }
            // SAFETY: Protected by `self.lock`; `c_ptr` is a valid free-list node.
            let c_node = unsafe { Self::read_node(c_ptr) };
            prev = Some(c_ptr);
            curr = c_node.next;
        }

        let mut merged_size = size;
        let mut new_next = curr;
        if let Some(next_ptr) = curr {
            let next_addr = next_ptr.as_ptr() as usize;
            if addr.checked_add(size) == Some(next_addr) {
                // SAFETY: Protected by `self.lock`; `next_ptr` is a valid free-list node being absorbed.
                let next_node = unsafe { Self::read_node(next_ptr) };
                merged_size += next_node.size;
                new_next = next_node.next;
            }
        }

        if let Some(prev_ptr) = prev {
            let prev_addr = prev_ptr.as_ptr() as usize;
            // SAFETY: Protected by `self.lock`; `prev_ptr` is a valid free-list node.
            let mut prev_node = unsafe { Self::read_node(prev_ptr) };
            if prev_addr.checked_add(prev_node.size) == Some(addr) {
                prev_node.size += merged_size;
                prev_node.next = new_next;
                // SAFETY: `prev_ptr` stays at the same address with updated size and next link.
                unsafe { Self::write_node(prev_ptr, prev_node) };
                return;
            }
            let Some(new_ptr) = NonNull::new(addr as *mut FreeNode) else {
                return;
            };
            // SAFETY: `[addr, addr + NODE_SIZE)` is free user memory protected by `self.lock`.
            unsafe {
                Self::write_node(
                    new_ptr,
                    FreeNode {
                        size: merged_size,
                        next: new_next,
                    },
                );
                prev_node.next = Some(new_ptr);
                Self::write_node(prev_ptr, prev_node);
            }
        } else {
            let Some(new_ptr) = NonNull::new(addr as *mut FreeNode) else {
                return;
            };
            // SAFETY: `[addr, addr + NODE_SIZE)` is free user memory protected by `self.lock`.
            unsafe {
                Self::write_node(
                    new_ptr,
                    FreeNode {
                        size: merged_size,
                        next: new_next,
                    },
                );
                *self.head.get() = Some(new_ptr);
            }
        }
    }

    fn init_locked(&self) {
        // SAFETY: Protected by `self.lock`.
        if unsafe { *self.cursor.get() } != 0 {
            return;
        }
        let flags = AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::LATE_RESERVE;
        let va = match sys_as_area_create(VirtAddr(USER_HEAP_BASE), HEAP_RESERVE_BYTES, flags) {
            Ok(v) => v,
            Err(_) => match sys_as_area_create(VirtAddr(0), HEAP_RESERVE_BYTES, flags) {
                Ok(v) => v,
                Err(_) => return,
            },
        };
        let base = va.as_usize();
        // SAFETY: Protected by `self.lock`; `[base, base + HEAP_RESERVE_BYTES)` is newly reserved.
        unsafe {
            *self.cursor.get() = base + INITIAL_HEAP_BYTES;
            *self.region_end.get() = base + HEAP_RESERVE_BYTES;
        }
        self.insert_free_block(base, INITIAL_HEAP_BYTES);
        HEAP_MAPPED_BYTES.fetch_add(INITIAL_HEAP_BYTES, Ordering::Relaxed);
    }

    /// Commits more pages from the pre-reserved `LATE_RESERVE` heap window (or falls back to an extra `AsArea`).
    fn grow_locked(&self, min_bytes: usize) -> bool {
        // SAFETY: Protected by `self.lock`.
        if unsafe { *self.cursor.get() } == 0 {
            self.init_locked();
        }
        let Some(chunk) = checked_align_up(min_bytes.max(GROW_MIN_BYTES), PAGE_SIZE) else {
            return false;
        };
        // SAFETY: Protected by `self.lock`.
        let cur = unsafe { *self.cursor.get() };
        // SAFETY: Protected by `self.lock`.
        let end = unsafe { *self.region_end.get() };

        if cur != 0 && cur.checked_add(chunk).map_or(false, |next| next <= end) {
            // SAFETY: Protected by `self.lock`.
            unsafe {
                *self.cursor.get() = cur + chunk;
            }
            self.insert_free_block(cur, chunk);
            HEAP_MAPPED_BYTES.fetch_add(chunk, Ordering::Relaxed);
            return true;
        }

        let flags = AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::LATE_RESERVE;
        let Ok(va) = sys_as_area_create(VirtAddr(0), chunk, flags) else {
            return false;
        };
        // SAFETY: Protected by `self.lock`; record overflow `AsArea` for future reclaim on full free.
        unsafe {
            let areas = &mut *self.extra_areas.get();
            for slot in areas.iter_mut() {
                if slot.is_none() {
                    *slot = Some((va.as_usize(), chunk));
                    *self.extra_area_count.get() += 1;
                    break;
                }
            }
        }
        self.insert_free_block(va.as_usize(), chunk);
        HEAP_MAPPED_BYTES.fetch_add(chunk, Ordering::Relaxed);
        true
    }

    /// Scans coalesced free blocks and returns any completely empty extra `AsArea` to the kernel.
    fn try_reclaim_extra_areas_locked(&self) {
        // SAFETY: Protected by `self.lock`.
        if unsafe { *self.extra_area_count.get() } == 0 {
            return;
        }
        // SAFETY: Protected by `self.lock`.
        let areas = unsafe { &mut *self.extra_areas.get() };
        for slot in areas.iter_mut() {
            let Some((area_va, area_sz)) = *slot else {
                continue;
            };
            let Some(area_end) = area_va.checked_add(area_sz) else {
                continue;
            };
            let mut prev: Option<NonNull<FreeNode>> = None;
            // SAFETY: Protected by `self.lock`.
            let mut curr = unsafe { *self.head.get() };
            while let Some(c_ptr) = curr {
                let c_addr = c_ptr.as_ptr() as usize;
                // SAFETY: Protected by `self.lock`; `c_ptr` is a valid free-list node.
                let c_node = unsafe { Self::read_node(c_ptr) };
                let Some(block_end) = c_addr.checked_add(c_node.size) else {
                    break;
                };
                if c_addr <= area_va && block_end >= area_end {
                    let prefix = area_va - c_addr;
                    let suffix = block_end - area_end;
                    if (prefix == 0 || prefix >= NODE_SIZE) && (suffix == 0 || suffix >= NODE_SIZE) {
                        let after_prefix = if suffix >= NODE_SIZE {
                            let Some(suf_ptr) = NonNull::new(area_end as *mut FreeNode) else {
                                break;
                            };
                            // SAFETY: `[area_end, block_end)` remains valid free heap outside `area_va..area_end`.
                            unsafe {
                                Self::write_node(
                                    suf_ptr,
                                    FreeNode {
                                        size: suffix,
                                        next: c_node.next,
                                    },
                                );
                            }
                            Some(suf_ptr)
                        } else {
                            c_node.next
                        };
                        if prefix >= NODE_SIZE {
                            // SAFETY: `[c_addr, area_va)` stays in place as reduced prefix node.
                            unsafe {
                                Self::write_node(
                                    c_ptr,
                                    FreeNode {
                                        size: prefix,
                                        next: after_prefix,
                                    },
                                );
                            }
                        } else if let Some(prev_ptr) = prev {
                            // SAFETY: Protected by `self.lock`; unlink `c_ptr` from `prev_ptr`.
                            unsafe {
                                let mut p_node = Self::read_node(prev_ptr);
                                p_node.next = after_prefix;
                                Self::write_node(prev_ptr, p_node);
                            }
                        } else {
                            // SAFETY: Protected by `self.lock`; unlink `c_ptr` from free-list head.
                            unsafe {
                                *self.head.get() = after_prefix;
                            }
                        }
                        *slot = None;
                        // SAFETY: Protected by `self.lock`; balance increment from `grow_locked`.
                        unsafe {
                            let cnt = &mut *self.extra_area_count.get();
                            *cnt = cnt.saturating_sub(1);
                        }
                        let _ = sys_as_area_destroy(VirtAddr(area_va));
                        HEAP_MAPPED_BYTES.fetch_sub(area_sz, Ordering::Relaxed);
                        break;
                    }
                }
                prev = Some(c_ptr);
                curr = c_node.next;
            }
        }
    }

    fn alloc_locked(&self, alloc_size: usize, alloc_align: usize) -> *mut u8 {
        let mut prev: Option<NonNull<FreeNode>> = None;
        // SAFETY: Protected by `self.lock`.
        let mut curr = unsafe { *self.head.get() };

        while let Some(c_ptr) = curr {
            let c_addr = c_ptr.as_ptr() as usize;
            // SAFETY: Protected by `self.lock`; `c_ptr` is a valid free-list node.
            let c_node = unsafe { Self::read_node(c_ptr) };
            let block_end = c_addr.saturating_add(c_node.size);

            let Some(mut aligned) = checked_align_up(c_addr, alloc_align) else {
                prev = Some(c_ptr);
                curr = c_node.next;
                continue;
            };
            if aligned > c_addr && aligned - c_addr < NODE_SIZE {
                let Some(next_start) = c_addr.checked_add(NODE_SIZE) else {
                    prev = Some(c_ptr);
                    curr = c_node.next;
                    continue;
                };
                let Some(next_aligned) = checked_align_up(next_start, alloc_align) else {
                    prev = Some(c_ptr);
                    curr = c_node.next;
                    continue;
                };
                aligned = next_aligned;
            }

            if let Some(alloc_end) = aligned.checked_add(alloc_size) {
                if alloc_end <= block_end {
                    let prefix = aligned - c_addr;
                    let suffix = block_end - alloc_end;
                    if suffix == 0 || suffix >= NODE_SIZE {
                        let after_prefix = if suffix >= NODE_SIZE {
                            let Some(suf_ptr) = NonNull::new(alloc_end as *mut FreeNode) else {
                                return ptr::null_mut();
                            };
                            // SAFETY: `[alloc_end, block_end)` is unused tail within this free block.
                            unsafe {
                                Self::write_node(
                                    suf_ptr,
                                    FreeNode {
                                        size: suffix,
                                        next: c_node.next,
                                    },
                                );
                            }
                            Some(suf_ptr)
                        } else {
                            c_node.next
                        };

                        if prefix >= NODE_SIZE {
                            // SAFETY: `[c_addr, aligned)` keeps `c_ptr` valid with reduced size.
                            unsafe {
                                Self::write_node(
                                    c_ptr,
                                    FreeNode {
                                        size: prefix,
                                        next: after_prefix,
                                    },
                                );
                            }
                        } else if let Some(prev_ptr) = prev {
                            // SAFETY: Protected by `self.lock`; unlink `c_ptr` from `prev_ptr`.
                            unsafe {
                                let mut prev_node = Self::read_node(prev_ptr);
                                prev_node.next = after_prefix;
                                Self::write_node(prev_ptr, prev_node);
                            }
                        } else {
                            // SAFETY: Protected by `self.lock`; unlink head `c_ptr`.
                            unsafe {
                                *self.head.get() = after_prefix;
                            }
                        }
                        return aligned as *mut u8;
                    }
                }
            }

            prev = Some(c_ptr);
            curr = c_node.next;
        }
        ptr::null_mut()
    }

    pub fn init(&self) {
        let _guard = AllocLockGuard::acquire(&self.lock);
        self.init_locked();
    }
}

// SAFETY: Internal state of `UserAllocator` is synchronized by `self.lock`.
unsafe impl Send for UserAllocator {}
// SAFETY: Internal state of `UserAllocator` is synchronized by `self.lock`.
unsafe impl Sync for UserAllocator {}

// SAFETY: `UserAllocator` upholds `GlobalAlloc` layout, alignment, and non-aliasing guarantees.
unsafe impl GlobalAlloc for UserAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let alloc_align = layout.align().max(MIN_ALIGN);
        if layout.size() == 0 {
            return alloc_align as *mut u8;
        }
        let Some(alloc_size) = checked_align_up(layout.size().max(NODE_SIZE), MIN_ALIGN) else {
            return ptr::null_mut();
        };
        let Some(need) = alloc_size.checked_add(alloc_align) else {
            return ptr::null_mut();
        };
        let _guard = AllocLockGuard::acquire(&self.lock);

        // SAFETY: Protected by `self.lock`.
        if unsafe { *self.cursor.get() } == 0 {
            self.init_locked();
        }
        let p = self.alloc_locked(alloc_size, alloc_align);
        if !p.is_null() {
            return p;
        }
        if !self.grow_locked(need) {
            return ptr::null_mut();
        }
        self.alloc_locked(alloc_size, alloc_align)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let Some(alloc_size) = checked_align_up(layout.size().max(NODE_SIZE), MIN_ALIGN) else {
            return;
        };
        let _guard = AllocLockGuard::acquire(&self.lock);
        self.insert_free_block(ptr as usize, alloc_size);
        self.try_reclaim_extra_areas_locked();
    }
}

#[global_allocator]
static GLOBAL_USER_ALLOCATOR: UserAllocator = UserAllocator::new();

static HEAP_INITIALIZED: AtomicBool = AtomicBool::new(false);
static HEAP_MAPPED_BYTES: AtomicUsize = AtomicUsize::new(0);

pub fn init_user_heap() {
    if !HEAP_INITIALIZED.swap(true, Ordering::SeqCst) {
        GLOBAL_USER_ALLOCATOR.init();
    }
}

pub fn heap_mapped_bytes() -> usize {
    HEAP_MAPPED_BYTES.load(Ordering::Relaxed)
}
