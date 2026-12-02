//! Task structure representing a QuarkOS process with weak registry lookup.
//!

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use quark_abi::{Asid, CapRights, Errno, TaskId, PHONE_NS};
use crate::generic::cap::{CapObject, CapTable};
use crate::generic::ipc::{get_ipc_box_0, Answerbox, Phone};
use crate::generic::mm::AddressSpace;
use crate::generic::synch::{IrqSpinLock, Mutex};

static NEXT_TASK_ID: AtomicU64 = AtomicU64::new(1);
static TASK_REGISTRY: IrqSpinLock<BTreeMap<u64, Weak<Task>>> = IrqSpinLock::new(BTreeMap::new());

pub struct Task {
    pub id: TaskId,
    pub name: &'static str,
    custom_name: IrqSpinLock<([u8; 32], usize)>,
    pub root_pt: quark_abi::PhysAddr,
    asid_epoch: Option<Arc<AtomicU64>>,
    pub as_space: Arc<Mutex<AddressSpace>>,
    pub cap_table: Arc<IrqSpinLock<CapTable>>,
    pub answerbox: Arc<IrqSpinLock<Answerbox>>,
    pub exception_box: Option<Arc<IrqSpinLock<Answerbox>>>,
    pub dma_allocated_bytes: AtomicUsize,
    kio_window: IrqSpinLock<(u64, usize)>,
    resources_cleaned: AtomicBool,
    cleaned: AtomicBool,
    killed: AtomicBool,
}

impl Task {
    #[inline]
    pub fn alloc_id() -> TaskId {
        TaskId::new(NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed))
    }

    pub fn new(name: &'static str, as_space: AddressSpace) -> Self {
        Self::new_with_id_and_exception(Self::alloc_id(), name, as_space, None)
    }

    pub fn new_with_id_and_exception(
        task_id: TaskId,
        name: &'static str,
        as_space: AddressSpace,
        exception_box: Option<Arc<IrqSpinLock<Answerbox>>>,
    ) -> Self {
        let answerbox = Arc::new(IrqSpinLock::new(Answerbox::new(task_id)));
        let cap_table = Arc::new(IrqSpinLock::new(CapTable::new()));
        let root_pt = as_space.root_pt;
        let asid_epoch = as_space.asid_epoch.clone();

        if let Some(ns_box) = get_ipc_box_0() {
            let phone = Arc::new(IrqSpinLock::new(Phone::new_connected(task_id, ns_box)));
            let _ = cap_table.lock().publish(PHONE_NS, CapObject::Phone(phone), CapRights::ALL);
        }

        Self {
            id: task_id,
            name,
            custom_name: IrqSpinLock::new(([0u8; 32], 0)),
            root_pt,
            asid_epoch,
            as_space: Arc::new(Mutex::new(as_space)),
            cap_table,
            answerbox,
            exception_box,
            dma_allocated_bytes: AtomicUsize::new(0),
            kio_window: IrqSpinLock::new((0, 0)),
            resources_cleaned: AtomicBool::new(false),
            cleaned: AtomicBool::new(false),
            killed: AtomicBool::new(false),
        }
    }

    /// Sends non-blocking `IPC_M_TASK_CRASHED` notification to parent supervisor `exception_box`.
    pub fn notify_crash(&self, pc: usize, fault_addr: usize, cause: usize) {
        let Some(exc_box) = self.exception_box.as_ref() else {
            return;
        };
        let mut call = quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_M_TASK_CRASHED);
        call.args[0] = self.id.as_u64() as usize;
        call.args[1] = pc;
        call.args[2] = fault_addr;
        call.args[3] = cause;
        let mut item = crate::generic::ipc::IpcCallItem::new(
            call,
            None,
            quark_abi::ipc::IPC_CALL_NOTIF | quark_abi::ipc::IPC_CALL_DISCARD_ANSWER,
        );
        item.sender_task_id = self.id;
        let _ = exc_box.lock().try_enqueue_call(item, None);
    }

    pub fn set_display_name(&self, name: &str) {
        let mut g = self.custom_name.lock();
        let bytes = name.as_bytes();
        let mut valid_len = bytes.len().min(32);
        while valid_len > 0 && core::str::from_utf8(&bytes[..valid_len]).is_err() {
            valid_len -= 1;
        }
        g.0[..valid_len].copy_from_slice(&bytes[..valid_len]);
        g.1 = valid_len;
    }

    pub fn try_display_name<'a>(&self, buf: &'a mut [u8; 32]) -> &'a str {
        if let Some(g) = self.custom_name.try_lock() {
            if g.1 > 0 {
                let len = g.1.min(32);
                buf[..len].copy_from_slice(&g.0[..len]);
                if let Ok(s) = core::str::from_utf8(&buf[..len]) {
                    return s;
                }
            }
        }
        self.name
    }

    #[inline]
    pub fn hardware_asid(&self) -> Asid {
        self.asid_epoch
            .as_ref()
            .map(|c| crate::generic::mm::resolve_asid(c))
            .unwrap_or(Asid(0))
    }

    #[inline]
    pub fn mark_killed(&self) {
        self.killed.store(true, Ordering::SeqCst);
    }

    #[inline]
    pub fn is_killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }

    /// Atomically reserves `size` bytes against `max_bytes` (0 = unlimited) in `dma_allocated_bytes`.
    pub fn try_charge_dma(&self, size: usize, max_bytes: usize) -> Result<(), Errno> {
        let mut cur = self.dma_allocated_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(size).ok_or(Errno::EInval)?;
            if max_bytes != 0 && next > max_bytes {
                return Err(Errno::EPerm);
            }
            match self.dma_allocated_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases previously reserved DMA allocation bytes cleanly on free/drop.
    #[inline]
    pub fn uncharge_dma(&self, size: usize) {
        let mut cur = self.dma_allocated_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(size);
            match self.dma_allocated_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Enforces a 4096 B / 100 ms per-task `sys_kio` console write rate limit (exempting bootstrap tasks `ns`/`init`).
    pub fn check_kio_rate_limit(&self, bytes: usize, now_ns: u64) -> Result<(), Errno> {
        if self.id.as_u64() <= 2 {
            return Ok(());
        }
        const KIO_WINDOW_NS: u64 = 100_000_000;
        const KIO_MAX_BYTES_PER_WINDOW: usize = 4096;
        let charge = bytes.max(1);
        let mut g = self.kio_window.lock();
        if g.0 == 0 || now_ns.saturating_sub(g.0) >= KIO_WINDOW_NS {
            g.0 = now_ns;
            g.1 = 0;
        }
        if g.1.saturating_add(charge) > KIO_MAX_BYTES_PER_WINDOW {
            return Err(Errno::EAgain);
        }
        g.1 = g.1.saturating_add(charge);
        Ok(())
    }

    pub fn spawn_arc(name: &'static str, as_space: AddressSpace) -> Arc<Self> {
        let task = Arc::new(Self::new(name, as_space));
        TASK_REGISTRY.lock().insert(task.id.as_u64(), Arc::downgrade(&task));
        task
    }

    pub fn spawn_arc_with(
        task_id: TaskId,
        name: &'static str,
        as_space: AddressSpace,
        exception_box: Option<Arc<IrqSpinLock<Answerbox>>>,
    ) -> Arc<Self> {
        let task = Arc::new(Self::new_with_id_and_exception(
            task_id,
            name,
            as_space,
            exception_box,
        ));
        TASK_REGISTRY.lock().insert(task.id.as_u64(), Arc::downgrade(&task));
        task
    }

    /// Connects `PHONE_NS` on an already created task once Naming Service is online.
    pub fn connect_ns(&self, ns_box: Arc<IrqSpinLock<Answerbox>>) {
        let phone = Arc::new(IrqSpinLock::new(Phone::new_connected(self.id, ns_box)));
        let _ = self.cap_table.lock().publish(PHONE_NS, CapObject::Phone(phone), CapRights::ALL);
    }

    fn cleanup_resources_inner(&self, check_futex_as: bool) {
        use crate::hal::{CurrentInterrupt, InterruptHal};
        if self.resources_cleaned.swap(true, Ordering::SeqCst) {
            return;
        }
        TASK_REGISTRY.lock().remove(&self.id.as_u64());
        crate::generic::synch::remove_task_futexes_in_as(
            self.id,
            if check_futex_as { Some(&self.as_space) } else { None },
        );
        crate::generic::ddi::remove_task_shm(self.id);
        self.cap_table.lock().cleanup(None);
        Answerbox::close_box(&self.answerbox);
        for irq in crate::generic::ddi::unregister_task_irqs(self.id) {
            CurrentInterrupt::disable_irq_line(irq);
        }
    }

    /// Reclaims non-MMU handles/registrations (registry, futexes, SHM, caps, IRQs) idempotently.
    pub fn cleanup_resources(&self) {
        self.cleanup_resources_inner(true);
    }

    /// Non-blocking variant for timed-out SMP kills where a remote core may hold `as_space.lock()`.
    pub fn cleanup_resources_nonblocking(&self) {
        self.cleanup_resources_inner(false);
    }

    /// Reclaims all task resources (phones, IRQs, SHM offers, memory areas, page tables) idempotently.
    pub fn cleanup(&self) {
        use crate::hal::{CurrentMmu, MmuHal};
        self.cleanup_resources();
        if self.cleaned.swap(true, Ordering::SeqCst) {
            return;
        }
        // Switch away from this task's page table before freeing its PGD frames if active.
        let is_active_curr = crate::generic::proc::SCHEDULER
            .try_lock()
            .and_then(|s| s.current_thread())
            .and_then(|th| th.try_lock().and_then(|g| g.task.as_ref().map(|t| t.id == self.id)))
            .unwrap_or(false);
        if is_active_curr {
            CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), Asid(0));
        }
        self.as_space.lock().release_all();
    }
}

pub fn get_task(id: TaskId) -> Option<Arc<Task>> {
    TASK_REGISTRY.lock().get(&id.as_u64()).and_then(|w| w.upgrade())
}

impl Drop for Task {
    fn drop(&mut self) {
        self.cleanup();
    }
}
