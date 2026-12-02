//! Per-CPU State (`TPIDR_EL1` on ARM64, `tp` on RISC-V 64), Per-CPU Runqueues, and SMP Coordinator.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use crate::generic::mm::KernelStack;
use crate::generic::proc::thread::Thread;
use crate::generic::synch::IrqSpinLock;
use crate::hal::{CpuHal, CurrentCpu};

pub const MAX_CPUS: usize = 8;
pub const AP_STACK_SIZE: usize = crate::generic::mm::KERNEL_STACK_SIZE;

/// Core-local 4-level Priority + EDF ready queue to eliminate global scheduler contention.
pub struct CpuRunQueue {
    pub queues: [VecDeque<Arc<IrqSpinLock<Thread>>>; 4],
}

impl CpuRunQueue {
    pub const fn new() -> Self {
        Self {
            queues: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
        }
    }

    #[inline]
    pub fn highest_ready_prio(&self) -> Option<usize> {
        self.queues.iter().position(|q| !q.is_empty())
    }

    #[inline]
    pub fn contains(&self, th: &Arc<IrqSpinLock<Thread>>) -> bool {
        self.queues.iter().any(|q| q.iter().any(|x| Arc::ptr_eq(x, th)))
    }

    pub fn push(&mut self, prio_idx: usize, th: Arc<IrqSpinLock<Thread>>, front: bool) -> bool {
        let lvl = prio_idx.min(3);
        if self.contains(&th) {
            return false;
        }
        if front {
            self.queues[lvl].push_front(th);
        } else {
            self.queues[lvl].push_back(th);
        }
        true
    }

    pub fn pop_highest_ready(&mut self) -> Option<Arc<IrqSpinLock<Thread>>> {
        for (lvl, q) in self.queues.iter_mut().enumerate() {
            if q.is_empty() {
                continue;
            }
            if lvl <= 1 && q.len() > 1 {
                let mut best_pos = 0usize;
                let mut best_dl = u64::MAX;
                for (i, item) in q.iter().enumerate() {
                    let dl = item.lock().deadline_ns;
                    if dl < best_dl {
                        best_dl = dl;
                        best_pos = i;
                    }
                }
                return q.remove(best_pos);
            }
            return q.pop_front();
        }
        None
    }

    /// Steals one ready thread from a peer core using non-blocking `try_lock()` for EDF checks.
    pub fn steal_one(&mut self) -> Option<Arc<IrqSpinLock<Thread>>> {
        for (lvl, q) in self.queues.iter_mut().enumerate() {
            if q.is_empty() {
                continue;
            }
            if lvl <= 1 && q.len() > 1 {
                let mut best_pos = 0usize;
                let mut best_dl = u64::MAX;
                for (i, item) in q.iter().enumerate() {
                    if let Some(g) = item.try_lock() {
                        if g.id.as_u64() != 0 && g.deadline_ns < best_dl {
                            best_dl = g.deadline_ns;
                            best_pos = i;
                        }
                    }
                }
                if best_dl != u64::MAX {
                    return q.remove(best_pos);
                }
            }
            if let Some(pos) = q.iter().rposition(|item| {
                item.try_lock().map(|g| g.id.as_u64() != 0).unwrap_or(false)
            }) {
                return q.remove(pos);
            }
        }
        None
    }
}

#[repr(C, align(64))]
pub struct PerCpu {
    pub cpu_index: usize,
    pub hw_id: AtomicUsize,
    pub online: AtomicBool,
    pub last_asid_gen: AtomicU64,
    pub active_asid: AtomicU16,
    pub irq_depth: AtomicUsize,
    pub queued_count: AtomicUsize,
    pub prev_requeue: IrqSpinLock<Option<Arc<IrqSpinLock<Thread>>>>,
    pub current: IrqSpinLock<Option<Arc<IrqSpinLock<Thread>>>>,
    pub idle: IrqSpinLock<Option<Arc<IrqSpinLock<Thread>>>>,
    pub runq: IrqSpinLock<CpuRunQueue>,
}

impl PerCpu {
    pub const fn new(cpu_index: usize) -> Self {
        Self {
            cpu_index,
            hw_id: AtomicUsize::new(0),
            online: AtomicBool::new(false),
            last_asid_gen: AtomicU64::new(1),
            active_asid: AtomicU16::new(0),
            irq_depth: AtomicUsize::new(0),
            queued_count: AtomicUsize::new(0),
            prev_requeue: IrqSpinLock::new(None),
            current: IrqSpinLock::new(None),
            idle: IrqSpinLock::new(None),
            runq: IrqSpinLock::new(CpuRunQueue::new()),
        }
    }

    #[inline]
    pub fn current() -> &'static PerCpu {
        let ptr = CurrentCpu::percpu_ptr();
        if (ptr as u64) < crate::hal::KERNEL_VIRT_OFFSET {
            &PER_CPU[0]
        } else {
            // SAFETY: Valid `'static` reference to an element inside `PER_CPU`.
            unsafe { &*(ptr as *const PerCpu) }
        }
    }
}

pub static PER_CPU: [PerCpu; MAX_CPUS] = [
    PerCpu::new(0),
    PerCpu::new(1),
    PerCpu::new(2),
    PerCpu::new(3),
    PerCpu::new(4),
    PerCpu::new(5),
    PerCpu::new(6),
    PerCpu::new(7),
];

#[no_mangle]
pub static mut SMP_AP_STACKS: [u64; MAX_CPUS] = [0; MAX_CPUS];

static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static IDLE_CPU_MASK: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn current_cpu_index() -> usize {
    PerCpu::current().cpu_index.min(MAX_CPUS - 1)
}

#[inline]
pub fn online_cpu_count() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

/// Returns bitmask of online hardware CPU IDs excluding the calling core.
#[inline]
pub fn other_online_hart_mask() -> u64 {
    let self_cpu = current_cpu_index();
    let mut mask = 0u64;
    for (idx, cpu) in PER_CPU.iter().enumerate() {
        if idx != self_cpu && cpu.online.load(Ordering::Acquire) {
            let hw = cpu.hw_id.load(Ordering::Acquire);
            if hw < 64 {
                mask |= 1u64 << hw;
            }
        }
    }
    mask
}

#[inline]
pub fn mark_cpu_idle(cpu: usize, idle: bool) {
    if cpu < MAX_CPUS {
        let bit = 1usize << cpu;
        if idle {
            IDLE_CPU_MASK.fetch_or(bit, Ordering::Release);
        } else {
            IDLE_CPU_MASK.fetch_and(!bit, Ordering::Release);
        }
    }
}

#[inline]
pub fn has_any_ready_threads() -> bool {
    PER_CPU
        .iter()
        .any(|p| p.online.load(Ordering::Acquire) && p.queued_count.load(Ordering::Acquire) > 0)
}

/// Chooses target core index for runnable thread placement:
/// - `prefer_local`: picks local core for direct IPC handoff, unless an idle peer needs work.
/// - otherwise: prefers an idle online peer, else lowest `queued_count` core.
#[inline]
pub fn select_target_cpu(prefer_local: bool) -> usize {
    let self_cpu = current_cpu_index();
    let total = ONLINE_CPUS.load(Ordering::Acquire);
    if total <= 1 {
        return 0;
    }
    if prefer_local {
        return self_cpu;
    }
    let idle_other = IDLE_CPU_MASK.load(Ordering::Acquire) & !(1usize << self_cpu);
    if idle_other != 0 {
        let idx = idle_other.trailing_zeros() as usize;
        if idx < MAX_CPUS && PER_CPU[idx].online.load(Ordering::Acquire) {
            return idx;
        }
    }
    let mut best_cpu = self_cpu;
    let mut best_load = PER_CPU[self_cpu].queued_count.load(Ordering::Acquire);
    for (idx, p) in PER_CPU.iter().enumerate() {
        if p.online.load(Ordering::Acquire) {
            let load = p.queued_count.load(Ordering::Acquire);
            if load < best_load {
                best_load = load;
                best_cpu = idx;
            }
        }
    }
    best_cpu
}

/// Sends a reschedule IPI if `target_cpu` is another online core that is currently halted idle.
#[inline]
pub fn kick_cpu_if_idle(target_cpu: usize) {
    if ONLINE_CPUS.load(Ordering::Acquire) <= 1 || target_cpu >= MAX_CPUS {
        return;
    }
    if target_cpu == current_cpu_index() {
        return;
    }
    let bit = 1usize << target_cpu;
    if (IDLE_CPU_MASK.load(Ordering::Acquire) & bit) != 0
        && PER_CPU[target_cpu].online.load(Ordering::Acquire)
    {
        CurrentCpu::send_resched_ipi(PER_CPU[target_cpu].hw_id.load(Ordering::Acquire));
    }
}

/// Wakes one sleeping secondary/other CPU via IPI if it is halted in its WFI idle loop.
#[inline]
pub fn kick_idle_cpu_if_needed() {
    if ONLINE_CPUS.load(Ordering::Acquire) <= 1 {
        return;
    }
    let self_cpu = current_cpu_index();
    let other_idle = IDLE_CPU_MASK.load(Ordering::Acquire) & !(1usize << self_cpu);
    if other_idle != 0 {
        let target_idx = other_idle.trailing_zeros() as usize;
        if target_idx < MAX_CPUS && PER_CPU[target_idx].online.load(Ordering::Acquire) {
            CurrentCpu::send_resched_ipi(PER_CPU[target_idx].hw_id.load(Ordering::Acquire));
        }
    }
}

#[inline]
pub fn set_active_asid(asid: quark_abi::Asid) {
    PerCpu::current().active_asid.store(asid.0, Ordering::Release);
}

#[inline]
pub fn is_stale_asid_active_on_other_cpu(cand: u16, cur_gen: u64) -> bool {
    let self_cpu = current_cpu_index();
    for (idx, cpu) in PER_CPU.iter().enumerate() {
        if idx != self_cpu
            && cpu.online.load(Ordering::Acquire)
            && cpu.last_asid_gen.load(Ordering::Acquire) < cur_gen
            && cpu.active_asid.load(Ordering::Acquire) == cand
        {
            return true;
        }
    }
    false
}

/// Broadcasts a reschedule IPI to every other online CPU so peer cores resynchronize ASIDs/tasks.
#[inline]
pub fn broadcast_resched_ipi_others() {
    if ONLINE_CPUS.load(Ordering::Acquire) <= 1 {
        return;
    }
    let self_cpu = current_cpu_index();
    for (idx, cpu) in PER_CPU.iter().enumerate() {
        if idx != self_cpu && cpu.online.load(Ordering::Acquire) {
            CurrentCpu::send_resched_ipi(cpu.hw_id.load(Ordering::Acquire));
        }
    }
}

/// Initializes CPU 0's `PerCpu` block and programs the core-local register (`TPIDR_EL1`/`tp`).
pub fn init_boot_cpu(hw_id: usize) {
    let p = &PER_CPU[0];
    p.hw_id.store(hw_id, Ordering::Release);
    p.online.store(true, Ordering::Release);
    ONLINE_CPUS.store(1, Ordering::Release);
    CurrentCpu::set_percpu_ptr(p as *const PerCpu as usize);
}

/// Registers an AP CPU's core-local pointer; `online` is published after controller and idle stack init.
pub fn init_secondary_cpu(cpu_idx: usize, hw_id: usize) {
    let p = &PER_CPU[cpu_idx];
    p.hw_id.store(hw_id, Ordering::Release);
    CurrentCpu::set_percpu_ptr(p as *const PerCpu as usize);
}

/// Publishes `cpu_idx` online after interrupt controller and per-CPU idle thread allocation finish.
pub fn publish_secondary_cpu_online(cpu_idx: usize) {
    let p = &PER_CPU[cpu_idx];
    p.online.store(true, Ordering::Release);
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
}

/// Allocates guard-page protected 32KB stack for secondary core `cpu_idx` and stores its 16-byte-aligned top.
pub fn alloc_ap_stack(cpu_idx: usize) -> usize {
    let top = KernelStack::alloc()
        .expect("allocate AP guard-protected stack")
        .leak_and_top();
    // SAFETY: Initialized before releasing secondary core via PSCI / OpenSBI HSM.
    unsafe {
        SMP_AP_STACKS[cpu_idx] = top as u64;
    }
    top
}

/// Brings up all secondary CPUs discovered in FDT `/cpus`.
pub fn boot_secondary_cpus() {
    let hw = crate::generic::sysinfo::hw_summary();
    let boot_hw_id = PER_CPU[0].hw_id.load(Ordering::Acquire) as u64;
    let total = hw.cpu_count.min(MAX_CPUS);
    let mut next_idx = 1usize;

    for i in 0..total {
        let target_hw_id = hw.cpu_hw_ids[i];
        if target_hw_id == boot_hw_id {
            continue;
        }
        if next_idx >= MAX_CPUS {
            break;
        }
        if CurrentCpu::start_secondary_cpu(next_idx, target_hw_id as usize) {
            crate::kprintln!(
                "[smp] Secondary CPU #{} (hw_id={}) online!",
                next_idx,
                target_hw_id
            );
            next_idx += 1;
        }
    }
    crate::kprintln!("[smp] Active CPUs: {}", online_cpu_count());
}
