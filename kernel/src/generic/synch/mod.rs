//! Synchronization primitives for QuarkOS microkernel.

use core::sync::atomic::Ordering;
use crate::generic::proc::percpu::PerCpu;

pub mod futex;
pub mod irq_spinlock;
pub mod mutex;
pub mod waitq;

pub use futex::{remove_task_futexes, remove_task_futexes_in_as, sys_futex_wait, sys_futex_wake};
pub use irq_spinlock::{IrqSpinLock, IrqSpinLockGuard};
pub use mutex::{Mutex, MutexGuard};
pub use waitq::WaitQueue;

/// RAII guard marking active non-preemptive hardware IRQ dispatch on the current CPU.
pub struct IrqContextGuard;

impl Drop for IrqContextGuard {
    #[inline]
    fn drop(&mut self) {
        PerCpu::current().irq_depth.fetch_sub(1, Ordering::Release);
    }
}

#[inline]
pub fn enter_irq_context() -> IrqContextGuard {
    PerCpu::current().irq_depth.fetch_add(1, Ordering::Acquire);
    IrqContextGuard
}

#[inline]
pub fn in_irq_context() -> bool {
    PerCpu::current().irq_depth.load(Ordering::Acquire) > 0
}
