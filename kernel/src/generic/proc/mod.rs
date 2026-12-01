//! Process and Thread Management subsystem.

pub mod percpu;
pub mod scheduler;
pub mod sys;
pub mod task;
pub mod thread;

pub use percpu::{current_cpu_index, init_boot_cpu, online_cpu_count, PerCpu, MAX_CPUS};
pub use task::Task;
pub use thread::{Thread, ThreadPriority, ThreadState};
pub use scheduler::{
    current_ticks, enter_idle_mode, finish_context_switch, init_scheduler, next_timer_delta_ns,
    on_ipi_reschedule, on_timer_interrupt, reap_dead_threads, reap_dead_threads_bounded,
    schedule_yield, secondary_cpu_main, sleep_current_us, spawn_task_thread, spawn_thread,
    spawn_user_thread, try_spawn_user_thread, try_spawn_user_thread_with_stack,
    sync_asid_generation_if_needed, terminate_task_threads, thread_exit, timer_interrupt_tick,
    wait_task_off_cpu, REAP_PENDING, SCHEDULER,
};
