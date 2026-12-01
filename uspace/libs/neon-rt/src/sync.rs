//! Userspace Synchronization Primitives powered by kernel Futex (`SYS_FUTEX_WAIT`/`WAKE`).

use core::sync::atomic::{AtomicU32, Ordering};
use crate::syscall::{sys_futex_wait, sys_futex_wake};

/// Blocking 3-state Futex Lock (`0 = unlocked`, `1 = locked`, `2 = contended`) with zero busy-wait.
pub struct FutexLock {
    state: AtomicU32,
}

impl FutexLock {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn lock(&self) {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        self.lock_slow();
    }

    #[cold]
    fn lock_slow(&self) {
        loop {
            if self.state.load(Ordering::Relaxed) == 2
                || self
                    .state
                    .compare_exchange(1, 2, Ordering::Acquire, Ordering::Relaxed)
                    .is_err()
            {
                if self.state.load(Ordering::Relaxed) != 0 {
                    let _ = sys_futex_wait(&self.state, 2, 0);
                }
            }
            if self
                .state
                .compare_exchange(0, 2, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        }
    }

    #[inline]
    pub fn unlock(&self) {
        if self.state.swap(0, Ordering::Release) == 2 {
            let _ = sys_futex_wake(&self.state, 1);
        }
    }
}

/// Lightweight cross-process Event/Release Fence backed by an `AtomicU32` sequence word + Futex.
pub struct FutexFence {
    seq: AtomicU32,
}

impl FutexFence {
    pub const fn new(initial: u32) -> Self {
        Self {
            seq: AtomicU32::new(initial),
        }
    }

    #[inline]
    pub fn value(&self) -> u32 {
        self.seq.load(Ordering::Acquire)
    }

    #[inline]
    pub fn signal(&self, new_val: u32) {
        self.seq.store(new_val, Ordering::Release);
        let _ = sys_futex_wake(&self.seq, usize::MAX);
    }

    #[inline]
    pub fn reset(&self, new_val: u32) {
        self.seq.store(new_val, Ordering::Release);
    }

    #[inline]
    pub fn wait_while(&self, expected: u32, timeout_ns: u64) {
        while self.seq.load(Ordering::Acquire) == expected {
            if sys_futex_wait(&self.seq, expected, timeout_ns).is_err() && timeout_ns > 0 {
                break;
            }
        }
    }
}

/// Cross-process condition variable pairing `FutexLock` with sequence-numbered `SYS_FUTEX_WAIT/WAKE`.
pub struct FutexCondvar {
    seq: AtomicU32,
}

impl FutexCondvar {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn notify_one(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        let _ = sys_futex_wake(&self.seq, 1);
    }

    #[inline]
    pub fn notify_all(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        let _ = sys_futex_wake(&self.seq, usize::MAX);
    }

    #[inline]
    pub fn wait(&self, lock: &FutexLock, timeout_ns: u64) {
        let cur = self.seq.load(Ordering::Acquire);
        lock.unlock();
        let _ = sys_futex_wait(&self.seq, cur, timeout_ns);
        lock.lock();
    }
}
