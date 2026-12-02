//! Sleeping Mutex backed by WaitQueue with Priority Inheritance and deadlock checks.

extern crate alloc;

use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use quark_abi::ThreadId;
use crate::generic::proc::thread::{Thread, ThreadPriority};
use crate::generic::proc::SCHEDULER;
use crate::hal::{CpuHal, CurrentCpu};
use super::{in_irq_context, IrqSpinLock, WaitQueue};

struct MutexInner {
    locked: bool,
    owner_thread: Option<Arc<IrqSpinLock<Thread>>>,
    owner_tid: Option<ThreadId>,
    boosted_owner: bool,
}

/// Sleeping Mutual Exclusion Lock: blocks contending threads in `WaitQueue` with Priority Inheritance.
pub struct Mutex<T> {
    state: IrqSpinLock<MutexInner>,
    waitq: WaitQueue,
    data: UnsafeCell<T>,
}

// SAFETY: Access to `T` is mutually excluded by `state` + `waitq`.
unsafe impl<T: Send> Sync for Mutex<T> {}
// SAFETY: `Mutex<T>` can move across threads whenever `T` can.
unsafe impl<T: Send> Send for Mutex<T> {}

pub struct MutexGuard<'a, T> {
    mutex: &'a Mutex<T>,
}

#[inline]
fn current_thread_info() -> (Option<Arc<IrqSpinLock<Thread>>>, Option<ThreadId>, ThreadPriority) {
    let th = SCHEDULER.try_lock().and_then(|s| s.current_thread());
    let (tid, prio) = th
        .as_ref()
        .and_then(|t| t.try_lock().map(|g| (Some(g.id), g.priority)))
        .unwrap_or((None, ThreadPriority::Normal));
    (th, tid, prio)
}

impl<T> Mutex<T> {
    pub const fn new(data: T) -> Self {
        Self {
            state: IrqSpinLock::new(MutexInner {
                locked: false,
                owner_thread: None,
                owner_tid: None,
                boosted_owner: false,
            }),
            waitq: WaitQueue::new(),
            data: UnsafeCell::new(data),
        }
    }

    /// Acquires the mutex without blocking; returns `None` if already locked.
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        let (curr_th, curr_tid, _) = current_thread_info();
        let mut g = self.state.lock();
        if !g.locked {
            g.locked = true;
            g.owner_thread = curr_th;
            g.owner_tid = curr_tid;
            g.boosted_owner = false;
            Some(MutexGuard { mutex: self })
        } else {
            None
        }
    }

    /// Acquires the mutex, sleeping (`ThreadState::Blocked`) on `WaitQueue` with Priority Inheritance if held.
    pub fn lock(&self) -> MutexGuard<'_, T> {
        if in_irq_context() {
            panic!("Mutex::lock() called inside hardware IRQ context");
        }

        loop {
            let (curr_th, curr_tid, curr_prio) = current_thread_info();
            let saved_irq = CurrentCpu::is_irq_enabled();
            CurrentCpu::disable_irq();
            let mut g = self.state.lock();
            if !g.locked {
                g.locked = true;
                g.owner_thread = curr_th;
                g.owner_tid = curr_tid;
                g.boosted_owner = false;
                drop(g);
                if saved_irq {
                    CurrentCpu::enable_irq();
                }
                return MutexGuard { mutex: self };
            }

            if curr_tid.is_some() && g.owner_tid == curr_tid {
                drop(g);
                if saved_irq {
                    CurrentCpu::enable_irq();
                }
                panic!("Mutex deadlock: thread attempted to recursively lock owned Mutex");
            }

            // Priority Inheritance: boost lower-priority lock holder using bounded `try_lock` to avoid AB-BA deadlocks.
            let owner_opt = g.owner_thread.as_ref().map(Arc::clone);
            let mut promoted_prio: Option<ThreadPriority> = None;
            if let Some(ref owner_th) = owner_opt {
                for _ in 0..64 {
                    if let Some(mut og) = owner_th.try_lock() {
                        if curr_prio < og.priority {
                            let donated = match og.donated_priority {
                                Some(dp) if dp <= curr_prio => dp,
                                _ => curr_prio,
                            };
                            og.donated_priority = Some(donated);
                            if !g.boosted_owner {
                                og.pi_boost_depth = og.pi_boost_depth.saturating_add(1);
                                g.boosted_owner = true;
                            }
                            og.recalc_priority();
                            promoted_prio = Some(og.priority);
                        }
                        break;
                    }
                    core::hint::spin_loop();
                }
            }

            // Enqueue current thread onto `waitq`, release `state` lock, promote runqueue if needed, and yield.
            self.waitq.sleep_with_guard_then(g, move || {
                if let (Some(th), Some(p)) = (owner_opt.as_ref(), promoted_prio) {
                    crate::generic::proc::scheduler::promote_ready_thread(th, p);
                }
            });
            if saved_irq {
                CurrentCpu::enable_irq();
            }
        }
    }

    pub fn is_locked(&self) -> bool {
        self.state.lock().locked
    }

    pub fn waiter_count(&self) -> usize {
        self.waitq.waiter_count()
    }
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: `MutexGuard` guarantees exclusive ownership of `self.mutex.data`.
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `MutexGuard` guarantees exclusive mutable ownership of `self.mutex.data`.
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        let restore_owner = {
            let mut g = self.mutex.state.lock();
            let prev = if g.boosted_owner {
                g.owner_thread.take()
            } else {
                g.owner_thread = None;
                None
            };
            g.locked = false;
            g.owner_tid = None;
            g.boosted_owner = false;
            prev
        };
        if let Some(owner_th) = restore_owner {
            let mut og = owner_th.lock();
            og.pi_boost_depth = og.pi_boost_depth.saturating_sub(1);
            if og.pi_boost_depth == 0 {
                og.donated_priority = None;
            }
            og.recalc_priority();
        }
        self.mutex.waitq.wake_highest_prio();
    }
}
