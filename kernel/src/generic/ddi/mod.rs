//! Device Driver Interface (DDI), IRQ Routing, and Shared Memory.

extern crate alloc;

pub mod iommu;
pub mod sys;

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use quark_abi::{CapHandle, Errno, PhysAddr, TaskId, VirtAddr};
use crate::generic::ipc::Answerbox;
use crate::generic::mm::VmoObject;
use crate::generic::synch::{IrqSpinLock, Mutex};

#[derive(Clone)]
pub struct IrqRegistration {
    pub task_id: TaskId,
    pub answerbox: Arc<IrqSpinLock<Answerbox>>,
    pub badge: usize,
    pub handle: CapHandle,
    pub masked: bool,
}

pub struct IrqTable {
    routes: BTreeMap<u32, IrqRegistration>,
}

impl IrqTable {
    pub const fn new() -> Self {
        Self { routes: BTreeMap::new() }
    }

    pub fn register(&mut self, irq: u32, reg: IrqRegistration) -> Result<(), Errno> {
        if let Some(existing) = self.routes.get(&irq) {
            if existing.task_id != reg.task_id {
                return Err(Errno::EBusy);
            }
        }
        self.routes.insert(irq, reg);
        Ok(())
    }

    pub fn unregister(&mut self, irq: u32, task_id: TaskId) -> Result<(), Errno> {
        let Some(existing) = self.routes.get(&irq) else { return Err(Errno::ENoEnt); };
        if existing.task_id != task_id {
            return Err(Errno::EPerm);
        }
        self.routes.remove(&irq);
        Ok(())
    }

    pub fn unregister_task(&mut self, task_id: TaskId) -> Vec<u32> {
        let irqs: Vec<u32> = self
            .routes
            .iter()
            .filter_map(|(&irq, reg)| (reg.task_id == task_id).then_some(irq))
            .collect();
        for irq in &irqs {
            self.routes.remove(irq);
        }
        irqs
    }

    pub fn ack(&mut self, irq: u32, task_id: TaskId) -> Result<(), Errno> {
        let reg = self.routes.get_mut(&irq).ok_or(Errno::ENoEnt)?;
        if reg.task_id != task_id {
            return Err(Errno::EPerm);
        }
        reg.masked = false;
        Ok(())
    }
}

pub static IRQ_TABLE: IrqSpinLock<IrqTable> = IrqSpinLock::new(IrqTable::new());

/// Registers an IRQ route from hardware `irq` to a driver task's `Answerbox`.
pub fn register_irq(irq: u32, reg: IrqRegistration) -> Result<(), Errno> {
    IRQ_TABLE.lock().register(irq, reg)
}

/// Unregisters an IRQ route owned by `task_id`.
pub fn unregister_irq(irq: u32, task_id: TaskId) -> Result<(), Errno> {
    IRQ_TABLE.lock().unregister(irq, task_id)
}

/// Unregisters all IRQ lines owned by `task_id` on task teardown.
pub fn unregister_task_irqs(task_id: TaskId) -> Vec<u32> {
    IRQ_TABLE.lock().unregister_task(task_id)
}

/// Marks `irq` unmasked after driver verification; returns `EPerm` if caller is not the owner.
pub fn ack_irq(irq: u32, task_id: TaskId) -> Result<(), Errno> {
    IRQ_TABLE.lock().ack(irq, task_id)
}

/// Routes a masked hardware IRQ notification (zero heap alloc) to the registered driver Answerbox.
pub fn dispatch_hardware_irq(irq: u32) -> bool {
    let target = {
        let mut table = IRQ_TABLE.lock();
        let Some(reg) = table.routes.get_mut(&irq) else { return false; };
        reg.masked = true;
        (Arc::clone(&reg.answerbox), reg.badge, reg.handle)
    };
    let delivered = target.0.lock().enqueue_irq_notif(irq, target.1, target.2);
    delivered
}

pub const MAX_SHM_OFFERS_PER_TASK: usize = 64;

#[derive(Clone)]
pub struct ShmOffer {
    pub owner_task: TaskId,
    pub allowed_task: Option<TaskId>,
    pub vmo: Weak<Mutex<VmoObject>>,
    pub vmo_offset: usize,
    pub src_vaddr: VirtAddr,
    pub paddr: PhysAddr,
    pub size: usize,
    pub area_flags: quark_abi::mm::AreaFlags,
}

pub static SHM_REGISTRY: Mutex<BTreeMap<usize, ShmOffer>> = Mutex::new(BTreeMap::new());
static NEXT_SHM_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn mix_shm_token(seq: u64, owner: TaskId) -> usize {
    let mut x = seq
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ owner.as_u64().wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ crate::generic::proc::current_ticks().wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    ((x & 0x3FFF_FFFF_FFFF_FFFF) | 0x4000_0000_0000_0000) as usize
}

/// Registers a task-scoped SHM offer and returns an unpredictable kernel-minted capability token.
pub fn register_shm_mint(offer: ShmOffer) -> Result<usize, Errno> {
    let mut reg = SHM_REGISTRY.lock();
    let count = reg
        .values()
        .filter(|o| o.owner_task == offer.owner_task)
        .count();
    if count >= MAX_SHM_OFFERS_PER_TASK {
        return Err(Errno::ENoMem);
    }
    loop {
        let seq = NEXT_SHM_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let tok = mix_shm_token(seq, offer.owner_task);
        if !reg.contains_key(&tok) {
            reg.insert(tok, offer);
            return Ok(tok);
        }
    }
}

pub fn lookup_shm(token: usize) -> Option<ShmOffer> {
    SHM_REGISTRY.lock().get(&token).cloned()
}

pub fn consume_shm(token: usize) -> Option<ShmOffer> {
    SHM_REGISTRY.lock().remove(&token)
}

pub fn remove_task_shm(task_id: TaskId) {
    SHM_REGISTRY.lock().retain(|_, offer| offer.owner_task != task_id);
}
