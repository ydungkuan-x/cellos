//! Lock-Free Cross-Process SPSC Ring Buffer over Shared Memory (`SHM`).
//!
//! Uses cache-line-separated `AtomicU32` `head`/`tail` indices for zero-syscall
//! fast-path throughput, falling back to `SYS_FUTEX_WAIT`/`SYS_FUTEX_WAKE` (keyed
//! by physical address in kernel) only when full or empty.

use core::ptr::{copy_nonoverlapping, NonNull};
use core::sync::atomic::{fence, AtomicU32, Ordering};
use quark_rt::{sys_clock_monotonic_ns, sys_futex_wait, sys_futex_wake};

pub const SHM_RING_MAGIC: u32 = 0x5249_4E47; // "RING"
pub const SHM_RING_FLAG_CLOSED: u32 = 1 << 0;
const SHM_WAIT_POLL_NS: u64 = 200_000_000;

/// 192-byte cache-line-isolated header placed at offset 0 of a Shared Memory region.
#[repr(C, align(64))]
pub struct ShmRingHeader {
    pub magic: u32,
    pub capacity: u32,
    pub elem_size: u32,
    pub flags: AtomicU32,
    pub producer_waiting: AtomicU32,
    pub consumer_waiting: AtomicU32,
    pub fence_word: AtomicU32,
    pub last_errno: AtomicU32,
    pub _pad0: [u32; 8],

    pub head: AtomicU32,
    pub _pad1: [u32; 15],

    pub tail: AtomicU32,
    pub _pad2: [u32; 15],
}

pub const SHM_RING_HEADER_SIZE: usize = core::mem::size_of::<ShmRingHeader>();

/// Lock-free Single-Producer Single-Consumer ring view over mapped SHM.
#[derive(Clone, Copy)]
pub struct SpscShmRing {
    base: NonNull<u8>,
    capacity: u32,
    elem_size: usize,
}

// SAFETY: Concurrent access is synchronized between 1 producer and 1 consumer via `head`/`tail` atomics.
unsafe impl Send for SpscShmRing {}
unsafe impl Sync for SpscShmRing {}

impl SpscShmRing {
    /// Initializes a new SPSC ring inside `[base, base + total_bytes)` for elements of `elem_size` bytes.
    ///
    /// # Safety
    /// `base` must be mapped, 64-byte aligned, writable, and span at least `total_bytes`.
    pub unsafe fn init_in_place(base: *mut u8, total_bytes: usize, elem_size: usize) -> Option<Self> {
        if base.is_null() || elem_size == 0 || total_bytes < SHM_RING_HEADER_SIZE + elem_size * 2 {
            return None;
        }
        let raw_cap = (total_bytes - SHM_RING_HEADER_SIZE) / elem_size;
        let mut cap = 1usize;
        while cap * 2 <= raw_cap && cap < (1usize << 20) {
            cap *= 2;
        }
        if cap < 2 {
            return None;
        }
        core::ptr::write_bytes(base, 0, SHM_RING_HEADER_SIZE);
        let hdr = &mut *(base as *mut ShmRingHeader);
        hdr.magic = SHM_RING_MAGIC;
        hdr.capacity = cap as u32;
        hdr.elem_size = elem_size as u32;
        hdr.head = AtomicU32::new(0);
        hdr.tail = AtomicU32::new(0);
        hdr.flags.store(0, Ordering::Release);
        fence(Ordering::Release);
        Some(Self {
            base: NonNull::new_unchecked(base),
            capacity: cap as u32,
            elem_size,
        })
    }

    /// Attaches to an already initialized `SpscShmRing` inside mapped SHM.
    ///
    /// # Safety
    /// `base` must point to valid shared memory of size `total_bytes`.
    pub unsafe fn attach(base: *mut u8, total_bytes: usize) -> Option<Self> {
        if base.is_null() || total_bytes < SHM_RING_HEADER_SIZE {
            return None;
        }
        fence(Ordering::Acquire);
        let hdr = &*(base as *const ShmRingHeader);
        if hdr.magic != SHM_RING_MAGIC || !hdr.capacity.is_power_of_two() || hdr.capacity < 2 || hdr.elem_size == 0 {
            return None;
        }
        let needed = SHM_RING_HEADER_SIZE.checked_add((hdr.capacity as usize).checked_mul(hdr.elem_size as usize)?)?;
        if needed > total_bytes {
            return None;
        }
        Some(Self {
            base: NonNull::new_unchecked(base),
            capacity: hdr.capacity,
            elem_size: hdr.elem_size as usize,
        })
    }

    #[inline]
    pub fn header(&self) -> &ShmRingHeader {
        // SAFETY: Valid initialized `ShmRingHeader` at `self.base`.
        unsafe { &*(self.base.as_ptr() as *const ShmRingHeader) }
    }

    #[inline]
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    #[inline]
    pub fn elem_size(&self) -> usize {
        self.elem_size
    }

    #[inline]
    fn slot_ptr(&self, idx: u32) -> *mut u8 {
        let masked = (idx & (self.capacity - 1)) as usize;
        // SAFETY: Index masked within `[0, capacity)` verified on construction/attach.
        unsafe { self.base.as_ptr().add(SHM_RING_HEADER_SIZE + masked * self.elem_size) }
    }

    #[inline]
    pub fn len(&self) -> u32 {
        let hdr = self.header();
        hdr.head.load(Ordering::Acquire).wrapping_sub(hdr.tail.load(Ordering::Acquire))
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        (self.header().flags.load(Ordering::Acquire) & SHM_RING_FLAG_CLOSED) != 0
    }

    /// Marks this shared ring closed and wakes any blocked producer/consumer waiters.
    pub fn close_and_wake(&self) {
        let hdr = self.header();
        hdr.flags.fetch_or(SHM_RING_FLAG_CLOSED, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        let _ = sys_futex_wake(&hdr.head, usize::MAX);
        let _ = sys_futex_wake(&hdr.tail, usize::MAX);
    }

    /// Attempts to push one raw slot without blocking; wakes sleeping consumer if flagged.
    #[inline]
    pub fn try_push_bytes(&self, data: &[u8]) -> bool {
        if data.len() > self.elem_size {
            return false;
        }
        let hdr = self.header();
        let h = hdr.head.load(Ordering::Relaxed);
        let t = hdr.tail.load(Ordering::Acquire);
        if h.wrapping_sub(t) >= self.capacity {
            return false;
        }
        // SAFETY: Producer owns slot `h` exclusively while `h - t < capacity`.
        unsafe {
            let slot = self.slot_ptr(h);
            copy_nonoverlapping(data.as_ptr(), slot, data.len());
            if data.len() < self.elem_size {
                core::ptr::write_bytes(slot.add(data.len()), 0, self.elem_size - data.len());
            }
        }
        hdr.head.store(h.wrapping_add(1), Ordering::Release);
        fence(Ordering::SeqCst);
        if hdr.consumer_waiting.load(Ordering::Relaxed) != 0
            && hdr.consumer_waiting.swap(0, Ordering::AcqRel) != 0
        {
            let _ = sys_futex_wake(&hdr.head, 1);
        }
        true
    }

    /// Attempts to pop one raw slot without blocking; wakes sleeping producer if flagged.
    #[inline]
    pub fn try_pop_bytes(&self, out: &mut [u8]) -> bool {
        let hdr = self.header();
        let t = hdr.tail.load(Ordering::Relaxed);
        let h = hdr.head.load(Ordering::Acquire);
        if h == t {
            return false;
        }
        let copy_len = out.len().min(self.elem_size);
        // SAFETY: Consumer owns slot `t` exclusively while `h != t`.
        unsafe {
            copy_nonoverlapping(self.slot_ptr(t), out.as_mut_ptr(), copy_len);
        }
        hdr.tail.store(t.wrapping_add(1), Ordering::Release);
        fence(Ordering::SeqCst);
        if hdr.producer_waiting.load(Ordering::Relaxed) != 0
            && hdr.producer_waiting.swap(0, Ordering::AcqRel) != 0
        {
            let _ = sys_futex_wake(&hdr.tail, 1);
        }
        true
    }

    /// Pushes one slot with dead-peer/closed detection (`timeout_ns == 0` checks closed periodically via 200ms slices).
    pub fn push_blocking_checked(&self, data: &[u8], timeout_ns: u64) -> Result<(), quark_abi::Errno> {
        if self.is_closed() {
            return Err(quark_abi::Errno::EHangup);
        }
        if data.len() > self.elem_size {
            return Err(quark_abi::Errno::EInval);
        }
        if self.try_push_bytes(data) {
            return Ok(());
        }
        let hdr = self.header();
        let deadline = if timeout_ns > 0 {
            sys_clock_monotonic_ns().saturating_add(timeout_ns)
        } else {
            0
        };
        loop {
            if self.is_closed() {
                return Err(quark_abi::Errno::EHangup);
            }
            let h = hdr.head.load(Ordering::Relaxed);
            let t = hdr.tail.load(Ordering::Acquire);
            if h.wrapping_sub(t) < self.capacity && self.try_push_bytes(data) {
                return Ok(());
            }
            hdr.producer_waiting.store(1, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            if self.is_closed() {
                hdr.producer_waiting.store(0, Ordering::Release);
                return Err(quark_abi::Errno::EHangup);
            }
            let h_now = hdr.head.load(Ordering::Relaxed);
            let t_now = hdr.tail.load(Ordering::Acquire);
            if h_now.wrapping_sub(t_now) < self.capacity {
                hdr.producer_waiting.store(0, Ordering::Release);
                continue;
            }
            let wait_slice = if timeout_ns == 0 {
                SHM_WAIT_POLL_NS
            } else {
                let rem = deadline.saturating_sub(sys_clock_monotonic_ns());
                if rem == 0 {
                    hdr.producer_waiting.store(0, Ordering::Release);
                    return Err(quark_abi::Errno::ETimeout);
                }
                rem
            };
            let wait_res = sys_futex_wait(&hdr.tail, t_now, wait_slice);
            hdr.producer_waiting.store(0, Ordering::Release);
            if self.is_closed() {
                return Err(quark_abi::Errno::EHangup);
            }
            if self.try_push_bytes(data) {
                return Ok(());
            }
            if timeout_ns != 0 && wait_res == Err(quark_abi::Errno::ETimeout) {
                return Err(quark_abi::Errno::ETimeout);
            }
        }
    }

    /// Pushes one slot, sleeping via cross-process `SYS_FUTEX_WAIT` if full (`false` on timeout or closed ring).
    pub fn push_blocking(&self, data: &[u8], timeout_ns: u64) -> bool {
        self.push_blocking_checked(data, timeout_ns).is_ok()
    }

    /// Pops one slot with dead-peer/closed detection (`timeout_ns == 0` checks closed periodically via 200ms slices).
    pub fn pop_blocking_checked(&self, out: &mut [u8], timeout_ns: u64) -> Result<(), quark_abi::Errno> {
        if self.try_pop_bytes(out) {
            return Ok(());
        }
        if self.is_closed() {
            return Err(quark_abi::Errno::EHangup);
        }
        let hdr = self.header();
        let deadline = if timeout_ns > 0 {
            sys_clock_monotonic_ns().saturating_add(timeout_ns)
        } else {
            0
        };
        loop {
            let t = hdr.tail.load(Ordering::Relaxed);
            let h = hdr.head.load(Ordering::Acquire);
            if h != t && self.try_pop_bytes(out) {
                return Ok(());
            }
            if self.is_closed() {
                return Err(quark_abi::Errno::EHangup);
            }
            hdr.consumer_waiting.store(1, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            if self.is_closed() {
                hdr.consumer_waiting.store(0, Ordering::Release);
                return Err(quark_abi::Errno::EHangup);
            }
            let h_now = hdr.head.load(Ordering::Acquire);
            let t_now = hdr.tail.load(Ordering::Relaxed);
            if h_now != t_now {
                hdr.consumer_waiting.store(0, Ordering::Release);
                continue;
            }
            let wait_slice = if timeout_ns == 0 {
                SHM_WAIT_POLL_NS
            } else {
                let rem = deadline.saturating_sub(sys_clock_monotonic_ns());
                if rem == 0 {
                    hdr.consumer_waiting.store(0, Ordering::Release);
                    return Err(quark_abi::Errno::ETimeout);
                }
                rem
            };
            let wait_res = sys_futex_wait(&hdr.head, h_now, wait_slice);
            hdr.consumer_waiting.store(0, Ordering::Release);
            if self.try_pop_bytes(out) {
                return Ok(());
            }
            if self.is_closed() {
                return Err(quark_abi::Errno::EHangup);
            }
            if timeout_ns != 0 && wait_res == Err(quark_abi::Errno::ETimeout) {
                return Err(quark_abi::Errno::ETimeout);
            }
        }
    }

    /// Pops one slot, sleeping via cross-process `SYS_FUTEX_WAIT` if empty (`false` on timeout or closed ring).
    pub fn pop_blocking(&self, out: &mut [u8], timeout_ns: u64) -> bool {
        self.pop_blocking_checked(out, timeout_ns).is_ok()
    }

    #[inline]
    pub fn try_push<T: Copy>(&self, item: &T) -> bool {
        if core::mem::size_of::<T>() > self.elem_size {
            return false;
        }
        // SAFETY: `T: Copy` read as raw initialized bytes of exact `size_of::<T>()`.
        let bytes = unsafe {
            core::slice::from_raw_parts((item as *const T) as *const u8, core::mem::size_of::<T>())
        };
        self.try_push_bytes(bytes)
    }

    #[inline]
    pub fn try_pop<T: Copy>(&self) -> Option<T> {
        if core::mem::size_of::<T>() > self.elem_size {
            return None;
        }
        let mut out = core::mem::MaybeUninit::<T>::uninit();
        // SAFETY: Writable uninitialized slice of exact `size_of::<T>()`.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(out.as_mut_ptr() as *mut u8, core::mem::size_of::<T>())
        };
        if self.try_pop_bytes(bytes) {
            // SAFETY: Fully initialized by `try_pop_bytes`.
            Some(unsafe { out.assume_init() })
        } else {
            None
        }
    }

    pub fn push_blocking_val<T: Copy>(&self, item: &T, timeout_ns: u64) -> bool {
        if core::mem::size_of::<T>() > self.elem_size {
            return false;
        }
        // SAFETY: `T: Copy` read as raw initialized bytes of exact `size_of::<T>()`.
        let bytes = unsafe {
            core::slice::from_raw_parts((item as *const T) as *const u8, core::mem::size_of::<T>())
        };
        self.push_blocking(bytes, timeout_ns)
    }

    pub fn pop_blocking_val<T: Copy>(&self, timeout_ns: u64) -> Option<T> {
        if core::mem::size_of::<T>() > self.elem_size {
            return None;
        }
        let mut out = core::mem::MaybeUninit::<T>::uninit();
        // SAFETY: Writable uninitialized slice of exact `size_of::<T>()`.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(out.as_mut_ptr() as *mut u8, core::mem::size_of::<T>())
        };
        if self.pop_blocking(bytes, timeout_ns) {
            // SAFETY: Fully initialized by `pop_blocking`.
            Some(unsafe { out.assume_init() })
        } else {
            None
        }
    }
}
