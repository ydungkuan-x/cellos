//! Generic Memory Management subsystem.

pub mod as_space;
pub mod asid;
pub mod frame;
pub mod heap;
pub mod kstack;
pub mod sys;
pub mod vmo;

pub use as_space::{AddressSpace, AsArea, PinnedPages};
pub use asid::{alloc_asid_epoch, current_asid_generation, max_user_asid, resolve_asid};
pub use frame::{FrameAllocator, FRAME_ALLOCATOR, PAGE_SIZE};
pub use heap::init_kernel_heap;
pub use kstack::{KernelStack, KERNEL_STACK_SIZE};
pub use vmo::VmoObject;

use quark_abi::{Errno, VirtAddr};
use crate::generic::proc::sys::curr_task;
use crate::hal::{CpuHal, CurrentCpu};

/// Attempts on-demand physical allocation for a user fault inside a `LATE_RESERVE` area.
pub fn handle_user_page_fault(fault_va: usize, is_write: bool, is_exec: bool) -> Result<(), Errno> {
    let saved_irq = CurrentCpu::is_irq_enabled();
    CurrentCpu::enable_irq();
    let res = (|| {
        let task = curr_task().ok_or(Errno::EBadMem)?;
        let mut space = task.as_space.lock();
        space.handle_page_fault_access(VirtAddr::new(fault_va), is_write, is_exec)
    })();
    if !saved_irq {
        CurrentCpu::disable_irq();
    }
    res
}
