//! SMP Lock-Free-Contention Per-CPU Runqueue Scheduler with Work Stealing & Earliest-Deadline Tie-Breaking.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use quark_abi::{Asid, PhysAddr, TaskId};
use crate::generic::synch::IrqSpinLock;
use crate::hal::{
    ArchContext, ContextHal, CpuHal, CurrentContext, CurrentCpu, CurrentInterrupt, CurrentMmu,
    InterruptHal, MmuHal,
};
use super::percpu::{
    current_cpu_index, has_any_ready_threads, kick_cpu_if_idle, kick_idle_cpu_if_needed,
    mark_cpu_idle, select_target_cpu, PerCpu, MAX_CPUS, PER_CPU,
};
use super::task::Task;
use super::thread::{Thread, ThreadPriority, ThreadState};

static IDLE_MODE: AtomicBool = AtomicBool::new(false);
static SYSTEM_TICKS: AtomicU64 = AtomicU64::new(0);

/// Global SMP sleep queue protected by its own IRQ-safe lock, allowing any core to wake sleepers.
static SLEEP_QUEUE: IrqSpinLock<VecDeque<Arc<IrqSpinLock<Thread>>>> = IrqSpinLock::new(VecDeque::new());
/// Global zombie thread list reaped strictly when `on_cpu == false`.
static REAP_QUEUE: IrqSpinLock<VecDeque<Arc<IrqSpinLock<Thread>>>> = IrqSpinLock::new(VecDeque::new());
/// Lock-free count of zombies waiting in `REAP_QUEUE` for bounded syscall-exit reaping.
pub static REAP_PENDING: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn push_reap_zombie(th: Arc<IrqSpinLock<Thread>>) {
    let mut rq = REAP_QUEUE.lock();
    rq.push_back(th);
    REAP_PENDING.store(rq.len(), Ordering::Release);
}

#[inline]
pub fn current_ticks() -> u64 {
    SYSTEM_TICKS.load(Ordering::Acquire)
}

pub struct SwitchPlan {
    prev_ptr: *mut ArchContext,
    next_ptr: *const ArchContext,
    next_thread: Arc<IrqSpinLock<Thread>>,
    next_on_cpu: *const AtomicBool,
    target_pt: (PhysAddr, Asid),
}

/// Lock-free facade delegating per-CPU runqueue & current-thread operations to `PER_CPU[cpu]`
/// so syscall paths and context switches avoid a single global scheduler spinlock.
pub struct SchedulerFacade;

#[derive(Copy, Clone)]
pub struct SchedulerView;

pub static SCHEDULER: SchedulerFacade = SchedulerFacade;

impl SchedulerFacade {
    #[inline]
    pub fn lock(&self) -> SchedulerView {
        SchedulerView
    }

    #[inline]
    pub fn try_lock(&self) -> Option<SchedulerView> {
        Some(SchedulerView)
    }
}

fn push_to_cpu_runq(
    target_cpu: usize,
    prio_idx: usize,
    th: Arc<IrqSpinLock<Thread>>,
    front: bool,
) {
    let cpu = target_cpu.min(MAX_CPUS - 1);
    {
        let g = th.lock();
        if g.state != ThreadState::Ready || g.in_runq.swap(true, Ordering::AcqRel) {
            return;
        }
    }
    let pushed = {
        let mut rq = PER_CPU[cpu].runq.lock();
        if rq.push(prio_idx, Arc::clone(&th), front) {
            PER_CPU[cpu].queued_count.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    };
    if pushed {
        kick_cpu_if_idle(cpu);
    } else {
        th.lock().in_runq.store(false, Ordering::Release);
    }
}

#[inline]
fn is_thread_terminated(th: &Arc<IrqSpinLock<Thread>>) -> bool {
    th.lock().state == ThreadState::Terminated
}

fn pop_or_steal_ready(cpu: usize) -> Option<Arc<IrqSpinLock<Thread>>> {
    loop {
        let popped = {
            let mut rq = PER_CPU[cpu].runq.lock();
            if let Some(th) = rq.pop_highest_ready() {
                PER_CPU[cpu].queued_count.fetch_sub(1, Ordering::AcqRel);
                Some(th)
            } else {
                None
            }
        };
        let Some(th) = popped else { break; };
        th.lock().in_runq.store(false, Ordering::Release);
        if is_thread_terminated(&th) {
            push_reap_zombie(th);
            continue;
        }
        return Some(th);
    }
    for offset in 1..MAX_CPUS {
        let other = (cpu + offset) % MAX_CPUS;
        if !PER_CPU[other].online.load(Ordering::Acquire)
            || PER_CPU[other].queued_count.load(Ordering::Acquire) == 0
        {
            continue;
        }
        loop {
            let stolen = PER_CPU[other].runq.try_lock().and_then(|mut rq| {
                let th = rq.steal_one()?;
                PER_CPU[other].queued_count.fetch_sub(1, Ordering::AcqRel);
                Some(th)
            });
            let Some(th) = stolen else { break; };
            th.lock().in_runq.store(false, Ordering::Release);
            if is_thread_terminated(&th) {
                push_reap_zombie(th);
                continue;
            }
            return Some(th);
        }
    }
    None
}

impl SchedulerView {
    pub fn init_for_cpu(&mut self, cpu_idx: usize) {
        let idx = cpu_idx.min(MAX_CPUS - 1);
        let idle = Arc::new(IrqSpinLock::new(Thread::new_idle()));
        *PER_CPU[idx].current.lock() = Some(Arc::clone(&idle));
        *PER_CPU[idx].idle.lock() = Some(idle);
    }

    pub fn init(&mut self) {
        self.init_for_cpu(0);
    }

    fn push_ready_inner(
        &mut self,
        th: Arc<IrqSpinLock<Thread>>,
        front: bool,
        boost_prio: Option<ThreadPriority>,
    ) {
        let now = CurrentCpu::monotonic_ns();
        let target_prio = {
            let mut g = th.lock();
            if g.state != ThreadState::Blocked {
                return;
            }
            g.state = ThreadState::Ready;
            g.wake_ns = None;
            if let Some(bp) = boost_prio {
                if bp < g.priority {
                    g.priority = bp;
                }
            }
            g.deadline_ns = now.saturating_add(g.priority.quantum_ns());
            g.priority
        };

        // Ensure thread isn't duplicated across peer runqueues before pushing to target CPU.
        let idx = (target_prio as usize).min(3);
        let target_cpu = select_target_cpu(front);
        push_to_cpu_runq(target_cpu, idx, th, front);
    }

    pub fn enqueue_ready(&mut self, th: Arc<IrqSpinLock<Thread>>) {
        self.push_ready_inner(th, false, None);
    }

    pub fn enqueue_ready_handoff(
        &mut self,
        th: Arc<IrqSpinLock<Thread>>,
        boost_prio: Option<ThreadPriority>,
    ) {
        self.push_ready_inner(th, true, boost_prio);
    }

    pub fn try_spawn(
        &mut self,
        name: &'static str,
        entry: fn(),
        task: Option<Arc<Task>>,
    ) -> Result<Arc<IrqSpinLock<Thread>>, quark_abi::Errno> {
        let th = Arc::new(IrqSpinLock::new(Thread::try_new(name, entry, task)?));
        let idx = (th.lock().priority as usize).min(3);
        let target_cpu = select_target_cpu(false);
        push_to_cpu_runq(target_cpu, idx, Arc::clone(&th), false);
        Ok(th)
    }

    pub fn spawn(&mut self, name: &'static str, entry: fn(), task: Option<Arc<Task>>) -> Arc<IrqSpinLock<Thread>> {
        let th = Arc::new(IrqSpinLock::new(Thread::new(name, entry, task)));
        #[cfg(feature = "selftest")]
        SELFTEST_TRACKED_THREADS.lock().push((name, Arc::downgrade(&th)));
        let idx = (th.lock().priority as usize).min(3);
        let target_cpu = select_target_cpu(false);
        push_to_cpu_runq(target_cpu, idx, Arc::clone(&th), false);
        th
    }

    pub fn try_spawn_user(
        &mut self,
        name: &'static str,
        entry: quark_abi::VirtAddr,
        user_sp: quark_abi::VirtAddr,
        task: Arc<Task>,
    ) -> Result<Arc<IrqSpinLock<Thread>>, quark_abi::Errno> {
        let th = Arc::new(IrqSpinLock::new(Thread::try_new_user(name, entry, user_sp, task)?));
        let idx = (th.lock().priority as usize).min(3);
        let target_cpu = select_target_cpu(false);
        push_to_cpu_runq(target_cpu, idx, Arc::clone(&th), false);
        Ok(th)
    }

    pub fn spawn_user(
        &mut self,
        name: &'static str,
        entry: quark_abi::VirtAddr,
        user_sp: quark_abi::VirtAddr,
        task: Arc<Task>,
    ) -> Arc<IrqSpinLock<Thread>> {
        let th = Arc::new(IrqSpinLock::new(Thread::new_user(name, entry, user_sp, task)));
        let idx = (th.lock().priority as usize).min(3);
        let target_cpu = select_target_cpu(false);
        push_to_cpu_runq(target_cpu, idx, Arc::clone(&th), false);
        th
    }

    #[inline]
    pub fn has_ready_threads(&self) -> bool {
        has_any_ready_threads()
    }

    #[inline]
    pub fn current_thread(&self) -> Option<Arc<IrqSpinLock<Thread>>> {
        let cpu = current_cpu_index();
        PER_CPU[cpu].current.lock().as_ref().cloned()
    }

    #[inline]
    pub fn try_current_thread(&self) -> Option<Arc<IrqSpinLock<Thread>>> {
        let cpu = current_cpu_index();
        PER_CPU[cpu].current.try_lock()?.as_ref().cloned()
    }
}

pub fn schedule_next_for_cpu(cpu: usize) -> Option<SwitchPlan> {
    let next = loop {
        if let Some(cand) = pop_or_steal_ready(cpu) {
            if is_thread_terminated(&cand) {
                push_reap_zombie(cand);
                continue;
            }
            break cand;
        }
        break PER_CPU[cpu].idle.lock().as_ref().map(Arc::clone)?;
    };
    let curr = PER_CPU[cpu].current.lock().as_ref().map(Arc::clone)?;
    if Arc::ptr_eq(&curr, &next) {
        let mut ng = next.lock();
        if ng.state != ThreadState::Terminated {
            ng.state = ThreadState::Running;
        }
        return None;
    }

    // Defer requeue & `on_cpu=false` until after `CurrentContext::switch` exits `curr`'s stack.
    *PER_CPU[cpu].prev_requeue.lock() = Some(Arc::clone(&curr));

    let (next_ptr, next_on_cpu, target_pt) = {
        let ng = next.lock();
        let ptr = &ng.context as *const ArchContext;
        let on_cpu = &ng.on_cpu as *const AtomicBool;
        let pt = ng
            .task
            .as_ref()
            .map(|t| {
                if t.is_killed() {
                    (CurrentMmu::kernel_pgtable(), Asid(0))
                } else {
                    (t.root_pt, t.hardware_asid())
                }
            })
            .unwrap_or_else(|| (CurrentMmu::kernel_pgtable(), Asid(0)));
        (ptr, on_cpu, pt)
    };

    *PER_CPU[cpu].current.lock() = Some(Arc::clone(&next));
    let prev_ptr = &mut curr.lock().context as *mut ArchContext;
    Some(SwitchPlan {
        prev_ptr,
        next_ptr,
        next_thread: next,
        next_on_cpu,
        target_pt,
    })
}

pub fn init_scheduler() {
    IDLE_MODE.store(false, Ordering::Release);
    SCHEDULER.lock().init();
}

/// Transitions bootstrap threads into dedicated idle fallback mode once initrd startup ends.
pub fn enter_idle_mode() {
    IDLE_MODE.store(true, Ordering::Release);
}

pub fn spawn_thread(name: &'static str, entry: fn()) -> Arc<IrqSpinLock<Thread>> {
    SCHEDULER.lock().spawn(name, entry, None)
}

pub fn spawn_task_thread(name: &'static str, entry: fn(), task: Arc<Task>) -> Arc<IrqSpinLock<Thread>> {
    SCHEDULER.lock().spawn(name, entry, Some(task))
}

pub fn try_spawn_user_thread(
    name: &'static str,
    entry: quark_abi::VirtAddr,
    user_sp: quark_abi::VirtAddr,
    task: Arc<Task>,
) -> Result<Arc<IrqSpinLock<Thread>>, quark_abi::Errno> {
    try_spawn_user_thread_with_stack(name, entry, user_sp, task, None)
}

/// Spawns a user thread tracking an optional kernel-allocated stack base for cleanup on reap.
pub fn try_spawn_user_thread_with_stack(
    name: &'static str,
    entry: quark_abi::VirtAddr,
    user_sp: quark_abi::VirtAddr,
    task: Arc<Task>,
    owned_user_stack: Option<quark_abi::VirtAddr>,
) -> Result<Arc<IrqSpinLock<Thread>>, quark_abi::Errno> {
    let mut thread = Thread::try_new_user(name, entry, user_sp, task)?;
    thread.owned_user_stack = owned_user_stack;
    let th = Arc::new(IrqSpinLock::new(thread));
    let _guard = SCHEDULER.lock();
    let idx = (th.lock().priority as usize).min(3);
    let target_cpu = select_target_cpu(false);
    push_to_cpu_runq(target_cpu, idx, Arc::clone(&th), false);
    Ok(th)
}

pub fn spawn_user_thread(
    name: &'static str,
    entry: quark_abi::VirtAddr,
    user_sp: quark_abi::VirtAddr,
    task: Arc<Task>,
) -> Arc<IrqSpinLock<Thread>> {
    SCHEDULER.lock().spawn_user(name, entry, user_sp, task)
}

/// Completes deferred thread transition after switching off previous kernel stack in SMP.
pub fn finish_context_switch() {
    let cpu = current_cpu_index();
    let prev_opt = PER_CPU[cpu].prev_requeue.lock().take();
    if let Some(prev) = prev_opt {
        let (requeue_idx, is_idle_th, is_term) = {
            let mut pg = prev.lock();
            if pg.state == ThreadState::Running {
                pg.state = ThreadState::Ready;
                pg.recalc_priority();
                pg.deadline_ns = CurrentCpu::monotonic_ns()
                    .saturating_add(pg.priority.quantum_ns());
                let idle_th = pg.id.as_u64() == 0;
                let requeue = !idle_th || !IDLE_MODE.load(Ordering::Acquire);
                let idx = (pg.priority as usize).min(3);
                pg.on_cpu.store(false, Ordering::Release);
                (if requeue { Some(idx) } else { None }, idle_th, false)
            } else if pg.state == ThreadState::Terminated {
                pg.on_cpu.store(false, Ordering::Release);
                (None, false, true)
            } else {
                pg.on_cpu.store(false, Ordering::Release);
                (None, false, false)
            }
        };
        if let Some(idx) = requeue_idx {
            let target = if is_idle_th { cpu } else { select_target_cpu(false) };
            push_to_cpu_runq(target, idx, prev, false);
        } else if is_term {
            push_reap_zombie(prev);
        }
    }
}

/// Promotes a ready queued thread to its newly donated priority bin across per-CPU runqueues without blocking.
pub fn promote_ready_thread(th: &Arc<IrqSpinLock<Thread>>, new_prio: ThreadPriority) {
    let target_lvl = (new_prio as usize).min(3);
    let in_runq = th
        .try_lock()
        .map(|g| g.in_runq.load(Ordering::Acquire))
        .unwrap_or(false);
    if !in_runq {
        return;
    }
    for (cpu_idx, cpu) in PER_CPU.iter().enumerate() {
        if !cpu.online.load(Ordering::Acquire) || cpu.queued_count.load(Ordering::Acquire) == 0 {
            continue;
        }
        let moved = cpu.runq.try_lock().is_some_and(|mut rq| {
            for lvl in (target_lvl + 1)..4 {
                if let Some(pos) = rq.queues[lvl].iter().position(|x| Arc::ptr_eq(x, th)) {
                    if let Some(removed) = rq.queues[lvl].remove(pos) {
                        rq.queues[target_lvl].push_front(removed);
                        return true;
                    }
                }
            }
            false
        });
        if moved {
            kick_cpu_if_idle(cpu_idx);
            return;
        }
    }
}

/// Registers a thread onto the global SMP sleep queue without holding any runqueue lock.
pub fn add_sleeper(th: Arc<IrqSpinLock<Thread>>) {
    let mut sq = SLEEP_QUEUE.lock();
    if !sq.iter().any(|item| Arc::ptr_eq(item, &th)) {
        sq.push_back(th);
    }
}

/// Computes next hardware timer interval in nanoseconds based on earliest queued sleeper.
pub fn next_timer_delta_ns() -> u64 {
    let now = CurrentCpu::monotonic_ns();
    let Some(sq) = SLEEP_QUEUE.try_lock() else {
        return 2_000_000;
    };
    let mut earliest = u64::MAX;
    for th in sq.iter() {
        if let Some(g) = th.try_lock() {
            if let Some(w) = g.wake_ns {
                if w < earliest {
                    earliest = w;
                }
            }
        }
    }
    if earliest == u64::MAX {
        2_000_000
    } else {
        earliest.saturating_sub(now).clamp(250_000, 2_000_000)
    }
}

/// Returns `true` if the active CPU thread is kernel-only (`task.is_none()`), without cloning `Arc<Thread>`.
#[inline]
fn current_thread_is_kernel_only() -> bool {
    let saved = CurrentCpu::is_irq_enabled();
    CurrentCpu::disable_irq();
    let cpu = current_cpu_index();
    let res = PER_CPU[cpu]
        .current
        .try_lock()
        .map(|cg| {
            cg.as_ref()
                .and_then(|th| th.try_lock().map(|tg| tg.task.is_none()))
                .unwrap_or(true)
        })
        .unwrap_or(false);
    if saved {
        CurrentCpu::enable_irq();
    }
    res
}

/// Returns `true` if the current thread or its owning task is marked terminated/killed without holding `Arc`.
#[inline]
pub fn curr_thread_or_task_dying() -> bool {
    let saved = CurrentCpu::is_irq_enabled();
    CurrentCpu::disable_irq();
    let cpu = current_cpu_index();
    let dying = PER_CPU[cpu]
        .current
        .try_lock()
        .map(|cg| {
            cg.as_ref()
                .and_then(|th| {
                    th.try_lock().map(|tg| {
                        tg.state == ThreadState::Terminated
                            || tg.task.as_ref().map(|t| t.is_killed()).unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if saved {
        CurrentCpu::enable_irq();
    }
    dying
}

fn pop_one_reapable_zombie() -> Option<Arc<IrqSpinLock<Thread>>> {
    let mut rq = REAP_QUEUE.try_lock()?;
    let n = rq.len();
    for _ in 0..n {
        let z = rq.pop_front()?;
        let busy = z
            .try_lock()
            .map(|g| g.on_cpu.load(Ordering::Acquire))
            .unwrap_or(true);
        if busy {
            rq.push_back(z);
        } else {
            REAP_PENDING.store(rq.len(), Ordering::Release);
            return Some(z);
        }
    }
    REAP_PENDING.store(rq.len(), Ordering::Release);
    None
}

/// Frees up to `max_reap` zombie threads after execution switched away (`on_cpu == false`).
pub fn reap_dead_threads_bounded(max_reap: usize) {
    if max_reap == 0 || crate::generic::synch::in_irq_context() || !CurrentCpu::is_irq_enabled() {
        return;
    }
    let max_pass = REAP_QUEUE
        .try_lock()
        .map(|rq| rq.len().min(max_reap))
        .unwrap_or(0);
    for _ in 0..max_pass {
        let Some(z) = pop_one_reapable_zombie() else {
            break;
        };
        let (task_opt, stack_opt) = {
            let mut g = z.lock();
            (g.task.clone(), g.owned_user_stack.take())
        };
        if let (Some(task), Some(stack_base)) = (task_opt, stack_opt) {
            if let Some(mut as_g) = task.as_space.try_lock() {
                let _ = as_g.unmap_user_stack(stack_base);
            } else if !task.is_killed() {
                z.lock().owned_user_stack = Some(stack_base);
                push_reap_zombie(z);
                continue;
            }
        }
        drop(z);
    }
}

/// Frees zombie threads only after CPU execution has safely switched away from their stack and `on_cpu == false`.
pub fn reap_dead_threads() {
    reap_dead_threads_bounded(usize::MAX);
}

/// Wakes sleeping threads and notifies running peer cores for `task_id` so killed threads unwind cleanly.
pub fn terminate_task_threads(task_id: TaskId) {
    let matches_task = |th: &Arc<IrqSpinLock<Thread>>| {
        th.lock().task.as_ref().map(|t| t.id == task_id).unwrap_or(false)
    };
    let mut wake_sleepers: Vec<(usize, Arc<IrqSpinLock<Thread>>)> = Vec::new();
    {
        let mut sq = SLEEP_QUEUE.lock();
        let mut keep_sleep = VecDeque::new();
        while let Some(th) = sq.pop_front() {
            if matches_task(&th) {
                let mut g = th.lock();
                if g.state == ThreadState::Blocked {
                    g.state = ThreadState::Ready;
                }
                g.wake_ns = None;
                let prio_idx = (g.priority as usize).min(3);
                drop(g);
                wake_sleepers.push((prio_idx, th));
            } else {
                keep_sleep.push_back(th);
            }
        }
        *sq = keep_sleep;
    }
    for (prio_idx, th) in wake_sleepers {
        let target_cpu = select_target_cpu(false);
        push_to_cpu_runq(target_cpu, prio_idx, th, true);
    }

    let my_cpu = current_cpu_index();
    for (cpu_idx, cpu) in PER_CPU.iter().enumerate() {
        let has_on_cpu = cpu
            .current
            .lock()
            .as_ref()
            .map(&matches_task)
            .unwrap_or(false)
            || cpu
                .prev_requeue
                .lock()
                .as_ref()
                .map(&matches_task)
                .unwrap_or(false);
        if (has_on_cpu || cpu.queued_count.load(Ordering::Acquire) > 0)
            && cpu_idx != my_cpu
            && cpu.online.load(Ordering::Acquire)
        {
            CurrentCpu::send_resched_ipi(cpu.hw_id.load(Ordering::Acquire));
        }
    }
}

/// Returns `true` if any remote online CPU holds a thread of `task_id` in `current` or `prev_requeue`.
pub fn has_task_on_cpu(task_id: TaskId) -> bool {
    let my_cpu = current_cpu_index();
    for (cpu_idx, cpu) in PER_CPU.iter().enumerate() {
        if cpu_idx == my_cpu || !cpu.online.load(Ordering::Acquire) {
            continue;
        }
        if let Some(curr) = cpu.current.lock().as_ref().cloned() {
            let g = curr.lock();
            if g.task.as_ref().map(|t| t.id == task_id).unwrap_or(false) {
                return true;
            }
        }
        if let Some(prev) = cpu.prev_requeue.lock().as_ref().cloned() {
            let g = prev.lock();
            if g.task.as_ref().map(|t| t.id == task_id).unwrap_or(false) {
                return true;
            }
        }
    }
    false
}

/// Waits for remote CPUs executing `task_id` threads to switch away (`on_cpu == false`).
pub fn wait_task_off_cpu(task_id: TaskId) -> bool {
    for iter in 0..500_000usize {
        if !has_task_on_cpu(task_id) {
            return true;
        }
        if (iter & 0x3FFF) == 0x3FFF {
            let my_cpu = current_cpu_index();
            for (cpu_idx, cpu) in PER_CPU.iter().enumerate() {
                if cpu_idx != my_cpu && cpu.online.load(Ordering::Acquire) {
                    CurrentCpu::send_resched_ipi(cpu.hw_id.load(Ordering::Acquire));
                }
            }
        }
        core::hint::spin_loop();
    }
    !has_task_on_cpu(task_id)
}

/// Sleeps the current thread for at least `us` microseconds using nanosecond high-res timers.
pub fn sleep_current_us(us: usize) {
    if us == 0 {
        schedule_yield();
        return;
    }
    let delta_ns = (us as u64).saturating_mul(1_000);
    let target_ns = CurrentCpu::monotonic_ns().saturating_add(delta_ns);
    let saved_irq = CurrentCpu::is_irq_enabled();
    CurrentCpu::disable_irq();
    let sleeper = SCHEDULER.lock().current_thread().and_then(|curr| {
        let mut cg = curr.lock();
        if cg.state != ThreadState::Terminated {
            cg.state = ThreadState::Blocked;
            cg.wake_ns = Some(target_ns);
            drop(cg);
            Some(curr)
        } else {
            None
        }
    });
    if let Some(curr) = sleeper {
        add_sleeper(curr);
    }
    if delta_ns < 2_000_000 {
        CurrentInterrupt::schedule_timer_ns(delta_ns);
    }
    schedule_yield();
    if saved_irq {
        CurrentCpu::enable_irq();
    }
}

/// Ensures the current CPU reloads hardware `TTBR0_EL1`/`satp` if ASID generation rolled over.
#[inline]
pub fn sync_asid_generation_if_needed() {
    let cur_gen = crate::generic::mm::current_asid_generation();
    let pcpu = PerCpu::current();
    if pcpu.last_asid_gen.load(Ordering::Acquire) == cur_gen {
        return;
    }
    let saved_irq = CurrentCpu::is_irq_enabled();
    CurrentCpu::disable_irq();
    let switched = if let Some(cg) = pcpu.current.try_lock() {
        if let Some(curr) = cg.as_ref() {
            if let Some(tg) = curr.try_lock() {
                if let Some(ref task) = tg.task {
                    if !task.is_killed() {
                        let asid = task.hardware_asid();
                        CurrentMmu::switch_address_space(task.root_pt, asid);
                    } else {
                        CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), Asid(0));
                    }
                } else {
                    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), Asid(0));
                }
                true
            } else {
                false
            }
        } else {
            CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), Asid(0));
            true
        }
    } else {
        false
    };
    if switched && crate::generic::mm::current_asid_generation() == cur_gen {
        pcpu.last_asid_gen.store(cur_gen, Ordering::Release);
    }
    if saved_irq {
        CurrentCpu::enable_irq();
    }
}

pub fn schedule_yield() {
    sync_asid_generation_if_needed();
    let saved_irq = CurrentCpu::is_irq_enabled();
    if saved_irq && current_thread_is_kernel_only() {
        reap_dead_threads();
    }
    CurrentCpu::disable_irq();
    let cpu = current_cpu_index();
    if let Some(plan) = schedule_next_for_cpu(cpu) {
        let SwitchPlan {
            prev_ptr,
            next_ptr,
            next_thread,
            next_on_cpu,
            mut target_pt,
        } = plan;
        // Wait until any previous core executing `next` has switched away from `next`'s stack.
        // SAFETY: `next` cannot be freed while `PER_CPU[cpu].current` owns it and `on_cpu == true`.
        unsafe {
            while (*next_on_cpu).load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
            (*next_on_cpu).store(true, Ordering::SeqCst);
        }
        {
            let mut ng = next_thread.lock();
            if ng.task.as_ref().map(|t| t.is_killed()).unwrap_or(false) {
                target_pt = (CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
            }
            if ng.state != ThreadState::Terminated {
                ng.state = ThreadState::Running;
            }
            ng.ticks_left = if ng.priority <= ThreadPriority::Interactive { 2 } else { 3 };
        }
        drop(next_thread);
        CurrentMmu::switch_address_space(target_pt.0, target_pt.1);
        PER_CPU[cpu]
            .last_asid_gen
            .store(crate::generic::mm::current_asid_generation(), Ordering::Release);
        // SAFETY: Valid context pointers for active and next threads; IRQs masked across switch.
        unsafe { CurrentContext::switch(prev_ptr, next_ptr); }
        finish_context_switch();
        sync_asid_generation_if_needed();
    }
    if saved_irq {
        CurrentCpu::enable_irq();
        if current_thread_is_kernel_only() {
            reap_dead_threads();
        }
    }
}

pub fn thread_exit() -> ! {
    CurrentCpu::disable_irq();
    if let Some(curr) = SCHEDULER.lock().current_thread() {
        curr.lock().state = ThreadState::Terminated;
    }
    loop {
        schedule_yield();
    }
}

pub fn timer_interrupt_tick() {
    let _ = SYSTEM_TICKS.fetch_add(1, Ordering::AcqRel);
    if let Some(curr) = SCHEDULER.lock().current_thread() {
        if let Some(mut cg) = curr.try_lock() {
            cg.total_ticks += 1;
            cg.ticks_left = if cg.ticks_left <= 1 { 2 } else { cg.ticks_left - 1 };
        }
    }
}

/// Reschedule handler invoked on IPI reception when an idle core is woken by a peer core.
pub fn on_ipi_reschedule() {
    let cpu = current_cpu_index();
    mark_cpu_idle(cpu, false);
    schedule_yield();
}

/// Timer interrupt entry point: CPU 0 maintains global ticks; any CPU wakes expired sleepers safely.
pub fn on_timer_interrupt() {
    let cpu = current_cpu_index();
    if cpu == 0 {
        let _ = SYSTEM_TICKS.fetch_add(1, Ordering::AcqRel);
    }
    let now = CurrentCpu::monotonic_ns();
    const NONE_SLOT: Option<Arc<IrqSpinLock<Thread>>> = None;
    const EMPTY_READY: (usize, Option<Arc<IrqSpinLock<Thread>>>) = (0, None);

    // Drain expired sleepers from `SLEEP_QUEUE` via `try_lock()` in fixed stack batches (no IRQ heap alloc).
    loop {
        let mut ready_batch: [(usize, Option<Arc<IrqSpinLock<Thread>>>); 16] = [EMPTY_READY; 16];
        let mut ready_cnt = 0usize;
        let mut reap_batch: [Option<Arc<IrqSpinLock<Thread>>>; 8] = [NONE_SLOT; 8];
        let mut reap_cnt = 0usize;
        let mut has_more = false;

        if let Some(mut sq) = SLEEP_QUEUE.try_lock() {
            let mut remaining = sq.len();
            while remaining > 0 {
                remaining -= 1;
                let Some(th) = sq.pop_front() else { break; };
                enum Action { Keep, Drop, Ready(usize), Reap }
                let action = if let Some(mut tg) = th.try_lock() {
                    if tg.state == ThreadState::Terminated {
                        if reap_cnt < reap_batch.len() {
                            Action::Reap
                        } else {
                            has_more = true;
                            Action::Keep
                        }
                    } else if tg.state != ThreadState::Blocked || tg.wake_ns.is_none() {
                        Action::Drop
                    } else if tg.wake_ns.map(|t| now >= t).unwrap_or(false) {
                        if ready_cnt < ready_batch.len() {
                            tg.wake_ns = None;
                            tg.timed_out = true;
                            tg.state = ThreadState::Ready;
                            tg.deadline_ns = now.saturating_add(tg.priority.quantum_ns());
                            Action::Ready((tg.priority as usize).min(3))
                        } else {
                            has_more = true;
                            Action::Keep
                        }
                    } else {
                        Action::Keep
                    }
                } else {
                    Action::Keep
                };

                match action {
                    Action::Keep => sq.push_back(th),
                    Action::Drop => {}
                    Action::Reap => {
                        reap_batch[reap_cnt] = Some(th);
                        reap_cnt += 1;
                    }
                    Action::Ready(idx) => {
                        ready_batch[ready_cnt] = (idx, Some(th));
                        ready_cnt += 1;
                    }
                }
            }
        }

        if reap_cnt > 0 {
            let mut reap = REAP_QUEUE.lock();
            for item in reap_batch.iter_mut().take(reap_cnt) {
                if let Some(th) = item.take() {
                    reap.push_back(th);
                }
            }
            REAP_PENDING.store(reap.len(), Ordering::Release);
        }
        if ready_cnt > 0 {
            for (idx, item) in ready_batch.iter_mut().take(ready_cnt) {
                if let Some(th) = item.take() {
                    let target_cpu = select_target_cpu(false);
                    push_to_cpu_runq(target_cpu, *idx, th, false);
                }
            }
            kick_idle_cpu_if_needed();
        }

        if !has_more {
            break;
        }
    }

    let best_local = PER_CPU[cpu]
        .runq
        .try_lock()
        .and_then(|rq| rq.highest_ready_prio());
    let curr_opt = PER_CPU[cpu]
        .current
        .try_lock()
        .and_then(|g| g.as_ref().cloned());
    let should_yield = if let Some(curr) = curr_opt {
        if let Some(mut cg) = curr.try_lock() {
            cg.total_ticks += 1;
            let curr_prio = cg.priority as usize;
            if let Some(best) = best_local {
                if best < curr_prio {
                    true
                } else if cg.ticks_left <= 1 {
                    cg.ticks_left = if curr_prio <= 1 { 2 } else { 3 };
                    best <= curr_prio
                } else {
                    cg.ticks_left -= 1;
                    false
                }
            } else if cg.id.as_u64() == 0 && has_any_ready_threads() {
                true
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    if should_yield {
        schedule_yield();
    }
}

/// Secondary core idle scheduler entry point after AP bringup.
pub fn secondary_cpu_main(cpu_idx: usize) -> ! {
    SCHEDULER.lock().init_for_cpu(cpu_idx);
    super::percpu::publish_secondary_cpu_online(cpu_idx);
    CurrentCpu::enable_irq();
    loop {
        reap_dead_threads();
        schedule_yield();
        mark_cpu_idle(cpu_idx, true);
        if !has_any_ready_threads() {
            CurrentCpu::wait_for_interrupt();
        }
        mark_cpu_idle(cpu_idx, false);
    }
}

#[cfg(feature = "selftest")]
static SELFTEST_TRACKED_THREADS: IrqSpinLock<Vec<(&'static str, alloc::sync::Weak<IrqSpinLock<Thread>>)>> =
    IrqSpinLock::new(Vec::new());

#[cfg(feature = "selftest")]
pub fn selftest_clear_tracked_threads() {
    SELFTEST_TRACKED_THREADS.lock().clear();
}

#[cfg(feature = "selftest")]
pub fn selftest_sched_diag() {
    let reap = REAP_QUEUE.lock().len();
    let sleep = SLEEP_QUEUE.lock().len();
    let mut runq_sum = 0usize;
    let mut prev_cnt = 0usize;
    for (idx, cpu) in PER_CPU.iter().enumerate() {
        let rq = cpu.runq.lock();
        let c: usize = rq.queues.iter().map(|q| q.len()).sum();
        runq_sum += c;
        if cpu.prev_requeue.lock().is_some() {
            prev_cnt += 1;
        }
        if c > 0 || cpu.online.load(Ordering::Acquire) {
            crate::kprintln!("[diag] cpu {} online={} runq={} queued_cnt={} curr={:?}", idx, cpu.online.load(Ordering::Acquire), c, cpu.queued_count.load(Ordering::Acquire), cpu.current.lock().as_ref().map(|t| t.lock().id.as_u64()));
        }
    }
    for (name, wk) in SELFTEST_TRACKED_THREADS.lock().iter() {
        if let Some(arc) = wk.upgrade() {
            let sc = Arc::strong_count(&arc) - 1;
            let ptr_val = Arc::as_ptr(&arc) as usize;
            let g = arc.lock();
            #[cfg(target_arch = "aarch64")]
            let (pc, sp, fp) = (g.context.pc, g.context.sp, g.context.x29);
            #[cfg(target_arch = "riscv64")]
            let (pc, sp, fp) = (g.context.pc as u64, g.context.sp as u64, 0u64);
            let top = g.kernel_stack_top();
            let mut on_own_stack = 0usize;
            if (sp as usize) < top && (sp as usize) + 8192 >= top {
                let mut cur = (sp as usize) & !7;
                while cur + 8 <= top {
                    let w = unsafe { core::ptr::read_volatile(cur as *const usize) };
                    if w == ptr_val || w + 16 == ptr_val {
                        on_own_stack += 1;
                    }
                    cur += 8;
                }
            }
            crate::kprintln!(
                "[diag] LEAKED thread id={} name={} strong={} state={:?} on_cpu={} in_runq={} task={:?} pc={:#x} sp={:#x} fp={:#x} ptr={:#x} own_stk_refs={}",
                g.id.as_u64(),
                name,
                sc,
                g.state,
                g.on_cpu.load(Ordering::Acquire),
                g.in_runq.load(Ordering::Acquire),
                g.task.as_ref().map(|t| (t.id.as_u64(), t.is_killed())),
                pc,
                sp,
                fp,
                ptr_val,
                on_own_stack
            );
        }
    }
    crate::kprintln!(
        "[diag] reap_len={} sleep_len={} runq_sum={} prev_cnt={} kstack_used={}",
        reap,
        sleep,
        runq_sum,
        prev_cnt,
        crate::generic::mm::kstack::selftest_kstack_used_slots()
    );
}
