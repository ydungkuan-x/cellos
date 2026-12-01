//! User-space entry point and initialization helpers.

#[macro_export]
macro_rules! entry {
    ($path:path) => {
        #[no_mangle]
        #[link_section = ".text._start"]
        pub extern "C" fn _start() -> ! {
            $crate::entry::user_init();
            let _exit_code = $path();
            $crate::syscall::sys_task_exit();
        }
    };
}

pub fn user_init() {
    crate::allocator::init_user_heap();
}
