//! Kernel Object wrapper for Capability system.
//!

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use quark_abi::{CapType, PhysAddr, TaskId};
use crate::generic::ipc::Phone;
use crate::generic::mm::FRAME_ALLOCATOR;
use crate::generic::proc::task::Task;
use crate::generic::proc::thread::{Thread, ThreadPriority};
use crate::generic::synch::IrqSpinLock;
use crate::hal::{CurrentIommu, IommuDomainId, IommuHal, Iova};

#[derive(Clone, Debug)]
pub struct IrqObject {
    pub irq: u32,
    pub task_id: TaskId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioCap {
    pub paddr: PhysAddr,
    pub size: usize,
}

/// RAII owner for an isolated IOMMU domain; automatically destroys non-zero domains on final drop.
#[derive(Debug)]
pub struct DmaDomainHandle {
    pub id: IommuDomainId,
}

impl DmaDomainHandle {
    #[inline]
    pub const fn new(id: IommuDomainId) -> Self {
        Self { id }
    }
}

impl Drop for DmaDomainHandle {
    fn drop(&mut self) {
        if self.id.0 != 0 {
            CurrentIommu::destroy_domain(self.id);
        }
    }
}

#[derive(Clone, Debug)]
pub struct DmaCap {
    pub max_bytes: usize,
    pub domain: Arc<DmaDomainHandle>,
}

impl DmaCap {
    #[inline]
    pub fn new(max_bytes: usize, domain_id: IommuDomainId) -> Self {
        Self {
            max_bytes,
            domain: Arc::new(DmaDomainHandle::new(domain_id)),
        }
    }

    #[inline]
    pub fn from_handle(max_bytes: usize, domain: Arc<DmaDomainHandle>) -> Self {
        Self { max_bytes, domain }
    }

    #[inline]
    pub fn domain_id(&self) -> IommuDomainId {
        self.domain.id
    }
}

/// Capability-backed DMA pin token holding IOMMU `(Iova, pages)` mappings and refcounts on
/// pinned physical RAM frames until unpinned/dropped.
#[derive(Debug)]
pub struct DmaPinObject {
    pub frames: Vec<PhysAddr>,
    pub domain: Arc<DmaDomainHandle>,
    pub iova_mappings: Vec<(Iova, usize)>,
    pub owner_charge: Option<(TaskId, usize)>,
}

impl Drop for DmaPinObject {
    fn drop(&mut self) {
        for (iova, pages) in self.iova_mappings.drain(..) {
            CurrentIommu::unmap_pages(self.domain.id, iova, pages);
        }
        if let Some((tid, bytes)) = self.owner_charge.take() {
            if let Some(owner) = crate::generic::proc::task::get_task(tid) {
                owner.uncharge_dma(bytes);
            }
        }
        if self.frames.is_empty() {
            return;
        }
        let mut fa = FRAME_ALLOCATOR.lock();
        for &pa in &self.frames {
            fa.release_frame(pa);
        }
    }
}

#[derive(Clone)]
pub enum CapObject {
    Phone(Arc<IrqSpinLock<Phone>>),
    Irq(Arc<IrqSpinLock<IrqObject>>),
    Mmio(MmioCap),
    Dma(DmaCap),
    DmaPin(Arc<DmaPinObject>),
    Spawn,
    Sysinfo,
    Task(Arc<Task>),
    Thread(Arc<IrqSpinLock<Thread>>),
    Frame(PhysAddr),
    Profile(ThreadPriority),
}

impl CapObject {
    #[inline]
    pub fn cap_type(&self) -> CapType {
        match self {
            Self::Phone(_) => CapType::Phone,
            Self::Irq(_) => CapType::Irq,
            Self::Mmio(_) => CapType::Mmio,
            Self::Dma(_) => CapType::Dma,
            Self::DmaPin(_) => CapType::DmaPin,
            Self::Spawn => CapType::Spawn,
            Self::Sysinfo => CapType::Sysinfo,
            Self::Task(_) => CapType::Task,
            Self::Thread(_) => CapType::Thread,
            Self::Frame(_) => CapType::Frame,
            Self::Profile(_) => CapType::Profile,
        }
    }
}
