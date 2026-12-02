//! Thread structure representing a kernel or user-mode execution flow in QuarkOS.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use quark_abi::{Errno, ThreadId, VirtAddr};
use crate::generic::mm::KernelStack;
use crate::hal::{ArchContext, CpuHal, CurrentCpu};
use super::task::Task;

static NEXT_THREAD_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum ThreadPriority {
    Realtime = 0,
    Interactive = 1,
    Normal = 2,
    Idle = 3,
}

impl ThreadPriority {
    #[inline]
    pub fn from_usize(val: usize) -> Self {
        match val {
            0 => Self::Realtime,
            1 => Self::Interactive,
            2 => Self::Normal,
            _ => Self::Idle,
        }
    }

    #[inline]
    pub fn quantum_ns(self) -> u64 {
        match self {
            Self::Realtime => 4_000_000,
            Self::Interactive => 4_000_000,
            Self::Normal => 6_000_000,
            Self::Idle => 2_000_000,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadState {
    Ready,
    Running,
    Blocked,
    Terminated,
}

pub use crate::generic::mm::KERNEL_STACK_SIZE;

fn thread_trampoline() -> ! {
    crate::generic::proc::finish_context_switch();
    let entry = crate::generic::proc::SCHEDULER
        .lock()
        .current_thread()
        .map(|th| th.lock().entry);
    CurrentCpu::enable_irq();
    if let Some(f) = entry {
        f();
    }
    crate::generic::proc::thread_exit();
}

fn user_thread_trampoline() -> ! {
    crate::generic::proc::finish_context_switch();
    let info = crate::generic::proc::SCHEDULER
        .lock()
        .current_thread()
        .and_then(|th| {
            let g = th.lock();
            let (entry, user_sp) = g.user_ctx?;
            let kernel_sp = g.kernel_stack_top().saturating_sub(16);
            let (root_pt, asid) = g
                .task
                .as_ref()
                .filter(|t| !t.is_killed())
                .map(|t| (t.root_pt, t.hardware_asid()))?;
            Some((entry, user_sp, kernel_sp, root_pt, asid))
        });
    if let Some((entry, user_sp, kernel_sp, root_pt, asid)) = info {
        crate::arch::enter_usermode(entry, user_sp, kernel_sp, root_pt, asid);
    }
    crate::generic::proc::thread_exit();
}

pub struct Thread {
    pub id: ThreadId,
    pub name: &'static str,
    pub state: ThreadState,
    pub entry: fn(),
    pub user_ctx: Option<(VirtAddr, VirtAddr)>,
    pub owned_user_stack: Option<VirtAddr>,
    pub context: ArchContext,
    pub stack: KernelStack,
    pub task: Option<Arc<Task>>,
    pub ticks_left: usize,
    pub total_ticks: usize,
    pub priority: ThreadPriority,
    pub base_priority: ThreadPriority,
    pub donated_priority: Option<ThreadPriority>,
    pub pi_boost_depth: u16,
    pub deadline_ns: u64,
    pub wake_ns: Option<u64>,
    pub timed_out: bool,
    pub on_cpu: AtomicBool,
    pub in_runq: AtomicBool,
}

impl Thread {
    pub fn try_new(name: &'static str, entry: fn(), task: Option<Arc<Task>>) -> Result<Self, Errno> {
        let stack = KernelStack::alloc()?;
        let id = NEXT_THREAD_ID.fetch_add(1, Ordering::Relaxed);
        let stack_top = stack.top();

        let mut context = ArchContext::empty();
        context.init(stack_top, thread_trampoline as *const () as usize);
        let prio = ThreadPriority::Normal;

        Ok(Self {
            id: ThreadId::new(id),
            name,
            state: ThreadState::Ready,
            entry,
            user_ctx: None,
            owned_user_stack: None,
            context,
            stack,
            task,
            ticks_left: 2,
            total_ticks: 0,
            priority: prio,
            base_priority: prio,
            donated_priority: None,
            pi_boost_depth: 0,
            deadline_ns: prio.quantum_ns(),
            wake_ns: None,
            timed_out: false,
            on_cpu: AtomicBool::new(false),
            in_runq: AtomicBool::new(false),
        })
    }

    pub fn new(name: &'static str, entry: fn(), task: Option<Arc<Task>>) -> Self {
        Self::try_new(name, entry, task).expect("allocate kernel thread stack")
    }

    pub fn try_new_user(
        name: &'static str,
        entry: VirtAddr,
        user_sp: VirtAddr,
        task: Arc<Task>,
    ) -> Result<Self, Errno> {
        fn user_noop() {}
        let stack = KernelStack::alloc()?;
        let id = NEXT_THREAD_ID.fetch_add(1, Ordering::Relaxed);
        let stack_top = stack.top();

        let mut context = ArchContext::empty();
        context.init(stack_top, user_thread_trampoline as *const () as usize);
        let prio = ThreadPriority::Normal;

        Ok(Self {
            id: ThreadId::new(id),
            name,
            state: ThreadState::Ready,
            entry: user_noop,
            user_ctx: Some((entry, user_sp)),
            owned_user_stack: None,
            context,
            stack,
            task: Some(task),
            ticks_left: 2,
            total_ticks: 0,
            priority: prio,
            base_priority: prio,
            donated_priority: None,
            pi_boost_depth: 0,
            deadline_ns: prio.quantum_ns(),
            wake_ns: None,
            timed_out: false,
            on_cpu: AtomicBool::new(false),
            in_runq: AtomicBool::new(false),
        })
    }

    pub fn new_user(name: &'static str, entry: VirtAddr, user_sp: VirtAddr, task: Arc<Task>) -> Self {
        Self::try_new_user(name, entry, user_sp, task).expect("allocate user kernel stack")
    }

    pub fn new_idle() -> Self {
        fn idle_noop() {}
        Self {
            id: ThreadId::new(0),
            name: "idle",
            state: ThreadState::Running,
            entry: idle_noop,
            user_ctx: None,
            owned_user_stack: None,
            context: ArchContext::empty(),
            stack: KernelStack::alloc().expect("allocate idle kernel stack"),
            task: None,
            ticks_left: 1,
            total_ticks: 0,
            priority: ThreadPriority::Idle,
            base_priority: ThreadPriority::Idle,
            donated_priority: None,
            pi_boost_depth: 0,
            deadline_ns: u64::MAX,
            wake_ns: None,
            timed_out: false,
            on_cpu: AtomicBool::new(true),
            in_runq: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn recalc_priority(&mut self) {
        self.priority = self
            .base_priority
            .min(self.donated_priority.unwrap_or(ThreadPriority::Idle));
    }

    #[inline]
    pub fn kernel_stack_top(&self) -> usize {
        self.stack.top()
    }
}
