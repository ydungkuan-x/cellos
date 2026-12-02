//! Standard QuarkOS Multiserver protocol constants and methods.

pub const SERVICE_NS: usize = 1;
pub const SERVICE_DEVMAN: usize = 2;
pub const SERVICE_VFS: usize = 3;
pub const SERVICE_UART: usize = 4;
pub const SERVICE_INIT: usize = 5;
pub const SERVICE_FB: usize = 6;
pub const SERVICE_DISPLAY: usize = 7;
pub const SERVICE_INPUT: usize = 8;
pub const SERVICE_BLK: usize = 9;

// Naming Service (NS) Methods
pub const NS_PING: usize = 1024;
pub const NS_REGISTER: usize = 1025;
pub const NS_CONNECT: usize = 1026;

// Device Manager Methods
pub const DEVMAN_REGISTER_DRIVER: usize = 1100;
pub const DEVMAN_GET_DEVICE: usize = 1101;

// Virtual File System (VFS) Methods
pub const VFS_OPEN: usize = 1200;
pub const VFS_READ: usize = 1201;
pub const VFS_WRITE: usize = 1202;
pub const VFS_CLOSE: usize = 1203;
pub const VFS_STAT: usize = 1204;
pub const VFS_LIST: usize = 1205;
pub const VFS_RING_BENCH: usize = 1206;
pub const VFS_CREATE: usize = 1207;
pub const VFS_WRITE_BULK: usize = 1208;
pub const VFS_READ_BULK: usize = 1209;
pub const VFS_UNLINK: usize = 1210;

// Console Service Methods
pub const CONSOLE_PUTC: usize = 1300;
pub const CONSOLE_GETC: usize = 1301;
pub const CONSOLE_WRITE: usize = 1302;

// Framebuffer Service Methods
pub const FB_GET_INFO: usize = 1400;
pub const FB_BLIT: usize = 1401;
pub const FB_FILL_RECT: usize = 1402;
pub const FB_FLUSH: usize = 1403;
pub const FB_GET_SHM: usize = 1404;
pub const FB_SETUP_RING: usize = 1405;
pub const FB_SUBMIT_3D: usize = 1406;
pub const FB_GET_3D_CAPS: usize = 1407;
pub const FB_GET_3D_SHM: usize = 1408;

// Display Service Methods
pub const DISPLAY_CREATE_WINDOW: usize = 1500;
pub const DISPLAY_DESTROY_WINDOW: usize = 1501;
pub const DISPLAY_UPDATE_WINDOW: usize = 1502;
pub const DISPLAY_GET_EVENT: usize = 1503;
pub const DISPLAY_GET_SHM: usize = 1504;
pub const DISPLAY_PUSH_INPUT: usize = 1505;
pub const DISPLAY_SET_INPUT_TASK: usize = 1511;

// Input Service Methods & Event Types
pub const INPUT_REGISTER_LISTENER: usize = 1600;
pub const INPUT_POLL_EVENT: usize = 1601;

pub const INPUT_EV_KEY: usize = 1;
pub const INPUT_EV_REL: usize = 2;
pub const INPUT_EV_ABS: usize = 3;
pub const INPUT_EV_BTN: usize = 4;
pub const INPUT_EV_CHAR: usize = 5;

// Block Storage Service Methods (`blk-drv`)
pub const BLK_GET_INFO: usize = 1700;
pub const BLK_READ_SECTOR: usize = 1701;
pub const BLK_GET_SHM: usize = 1702;
pub const BLK_WRITE_SECTOR: usize = 1703;

// Per-Window Swapchain Header placed at offset 0 of each shared window buffer.
pub const SWAPCHAIN_HEADER_BYTES: usize = 4096;
pub const SWAPCHAIN_MAGIC: u32 = 0x5357_4150; // "SWAP"

#[repr(C, align(64))]
pub struct SwapchainShmHeader {
    pub magic: u32,
    pub width: u32,
    pub height: u32,
    pub buf_idx: u32,
    /// 0 = AppOwns (free to draw), 1 = CompositorOwns (submitted / scanning out).
    pub fence: core::sync::atomic::AtomicU32,
    /// 1 when app is blocked waiting on `fence` via `SYS_FUTEX_WAIT`.
    pub waiter: core::sync::atomic::AtomicU32,
}

impl SwapchainShmHeader {
    /// Initializes a 4KB-headered swapchain SHM buffer header.
    ///
    /// # Safety
    /// `base` must point to a mapped RW buffer of at least `SWAPCHAIN_HEADER_BYTES`.
    pub unsafe fn init(base: *mut u32, width: usize, height: usize, buf_idx: usize) {
        let hdr = &mut *(base as *mut Self);
        hdr.magic = SWAPCHAIN_MAGIC;
        hdr.width = width as u32;
        hdr.height = height as u32;
        hdr.buf_idx = buf_idx as u32;
        hdr.fence = core::sync::atomic::AtomicU32::new(0);
        hdr.waiter = core::sync::atomic::AtomicU32::new(0);
    }

    #[inline]
    pub unsafe fn acquire_for_app(base: *mut u32, timeout_ns: u64) {
        let hdr = &*(base as *const Self);
        if hdr.magic != SWAPCHAIN_MAGIC {
            return;
        }
        while hdr.fence.load(core::sync::atomic::Ordering::Acquire) != 0 {
            hdr.waiter.store(1, core::sync::atomic::Ordering::SeqCst);
            if hdr.fence.load(core::sync::atomic::Ordering::Acquire) == 0 {
                hdr.waiter.store(0, core::sync::atomic::Ordering::Release);
                break;
            }
            let res = quark_rt::syscall::sys_futex_wait(&hdr.fence, 1, timeout_ns);
            hdr.waiter.store(0, core::sync::atomic::Ordering::Release);
            if res == Err(quark_abi::Errno::ETimeout) && timeout_ns > 0 {
                break;
            }
        }
    }

    #[inline]
    pub unsafe fn mark_submitted(base: *mut u32) {
        let hdr = &*(base as *const Self);
        if hdr.magic == SWAPCHAIN_MAGIC {
            hdr.fence.store(1, core::sync::atomic::Ordering::Release);
        }
    }

    #[inline]
    pub unsafe fn release_to_app(base: *mut u32) {
        let hdr = &*(base as *const Self);
        if hdr.magic == SWAPCHAIN_MAGIC {
            hdr.fence.store(0, core::sync::atomic::Ordering::Release);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            if hdr.waiter.swap(0, core::sync::atomic::Ordering::AcqRel) != 0 {
                let _ = quark_rt::syscall::sys_futex_wake(&hdr.fence, 1);
            }
        }
    }
}

// High-speed Shared Memory GPU Command Ring protocol (`fb-drv` <-> `display`/clients)
pub const GPU_CMD_NOP: u32 = 0;
pub const GPU_CMD_FLUSH_RECT: u32 = 1;
pub const GPU_CMD_PAGE_FLIP: u32 = 2;
pub const GPU_CMD_SUBMIT_3D_BUF: u32 = 3;
pub const GPU_CMD_SUBMIT_3D: u32 = GPU_CMD_SUBMIT_3D_BUF;
pub const GPU_CMD_CTX_CREATE: u32 = 4;
pub const GPU_CMD_CTX_DESTROY: u32 = 5;
pub const GPU_CMD_CTX_ATTACH_RESOURCE: u32 = 6;
pub const GPU_CMD_RESOURCE_CREATE_3D: u32 = 7;
pub const GPU_CMD_GET_CAPSET_INFO: u32 = 8;

pub const GPU_CMD_FLAG_FENCE: u32 = 1 << 0;

#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct GpuRingCmd {
    pub opcode: u32,
    pub flags: u32,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub arg0: u64,
    pub arg1: u64,
}
