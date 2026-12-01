//! Thread-safe early and runtime kernel logging via ConsoleHal + IrqSpinLock.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};
use crate::generic::synch::IrqSpinLock;
use crate::hal::{ConsoleHal, CurrentConsole};

pub struct Spinlock<T> {
    lock: AtomicBool,
    data: core::cell::UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Spinlock<T> {}
unsafe impl<T: Send> Send for Spinlock<T> {}

impl<T> Spinlock<T> {
    pub const fn new(data: T) -> Self {
        Self { lock: AtomicBool::new(false), data: core::cell::UnsafeCell::new(data) }
    }

    pub fn lock(&self) -> SpinlockGuard<'_, T> {
        while self.lock.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        SpinlockGuard { lock: self }
    }
}

pub struct SpinlockGuard<'a, T> {
    lock: &'a Spinlock<T>,
}

impl<T> core::ops::Deref for SpinlockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        // SAFETY: Mutual exclusion guaranteed while guard is held.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> core::ops::DerefMut for SpinlockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Mutual exclusion guaranteed while guard is held.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinlockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.lock.store(false, Ordering::Release);
    }
}

pub struct KernelLogger;

impl Write for KernelLogger {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        CurrentConsole::early_puts(s);
        Ok(())
    }
}

/// IRQ-safe kernel logger preventing deadlocks if timer/device interrupts preempt callers.
pub static LOGGER: IrqSpinLock<KernelLogger> = IrqSpinLock::new(KernelLogger);

#[doc(hidden)]
pub fn _klog(args: fmt::Arguments) {
    let _ = LOGGER.lock().write_fmt(args);
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::generic::klog::_klog(core::format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! kprintln {
    () => { $crate::kprint!("\n") };
    ($($arg:tt)*) => { $crate::generic::klog::_klog(core::format_args!($($arg)*)); $crate::kprint!("\n"); };
}
