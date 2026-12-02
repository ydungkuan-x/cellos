//! QuarkOS User-space Framebuffer Driver (`fb-drv`).
//!
//! Hardware driver running strictly in User Mode via QuarkOS DDI behind a clean `DisplayBackend`:
//! - `RamFbBackend`: QEMU `fw_cfg` MMIO + 2MB `HUGE_2M | WRITE_COMBINE` DMA VRAM (`etc/ramfb`)
//! - `VirtioGpuBackend`: VirtIO-GPU MMIO 16-slot async VirtQueue + IRQ Fence + Virgl 3D Foundation
//! - Shared Memory Command Ring (`FB_SETUP_RING` + `SpscShmRing` + Cross-process Futex worker)
//!   accepting 2D flush/flip and Magma-style 3D commands (`GPU_CMD_SUBMIT_3D`, etc.).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_unaligned, write_volatile};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicUsize, Ordering};
use quark_abi::ddi::{DeviceKind, DmaSgEntry};
use quark_abi::ipc::{IPC_M_SHARE_IN, IPC_M_SHARE_OUT};
use quark_abi::types::{CapHandle, PhysAddr, VirtAddr};
use quark_abi::{AreaFlags, Errno, CAP_NIL, PAGE_SIZE_2M};
use quark_drv::{
    ack_irq, alloc_dma_2mb_wc, find_device, io_mb, query_sysinfo, subscribe_irq, DmaBuffer, Driver,
    DriverEvent, MmioRegion,
};
use quark_ipc::protocol::{
    FB_BLIT, FB_FILL_RECT, FB_FLUSH, FB_GET_3D_CAPS, FB_GET_3D_SHM, FB_GET_INFO, FB_GET_SHM,
    FB_SETUP_RING, FB_SUBMIT_3D, GPU_CMD_CTX_ATTACH_RESOURCE, GPU_CMD_CTX_CREATE,
    GPU_CMD_CTX_DESTROY, GPU_CMD_FLUSH_RECT, GPU_CMD_GET_CAPSET_INFO, GPU_CMD_PAGE_FLIP,
    GPU_CMD_RESOURCE_CREATE_3D, GPU_CMD_SUBMIT_3D, GpuRingCmd, SERVICE_FB,
};
use quark_ipc::ring::SpscShmRing;
use quark_ipc::server::Answerbox;
use quark_rt::sync::{FutexFence, FutexLock};
use quark_rt::syscall::{
    sys_as_area_create, sys_dma_pin_pinned, sys_dma_unpin, sys_futex_wait, sys_futex_wake,
    sys_ipc_share_out_for_call, sys_thread_create, sys_thread_exit, sys_thread_yield,
};
use quark_rt::uprintln;

const FB_WIDTH: usize = 480;
const FB_HEIGHT: usize = 640;
const FB_STRIDE: usize = FB_WIDTH * 4;
const FB_BYTES: usize = FB_WIDTH * FB_HEIGHT * 4;
const FB_PAGES: usize = (FB_BYTES + 4095) / 4096;
const CMD3D_SHM_BYTES: usize = 64 * 1024;

trait DisplayBackend {
    fn vram_ptr(&self) -> *mut u32;
    fn vram_share_bytes(&self) -> usize;
    fn flush_rect(&mut self, x: usize, y: usize, w: usize, h: usize);
    fn sync_gpu(&mut self) {}
    fn supports_3d(&self) -> bool {
        false
    }
    fn get_capset_info(&mut self, _capset_index: u32) -> Result<(u32, u32, u32), Errno> {
        Err(Errno::ENotSup)
    }
    fn ctx_create(&mut self, _ctx_id: u32, _ctx_init: u32) -> Result<u32, Errno> {
        Err(Errno::ENotSup)
    }
    fn ctx_destroy(&mut self, _ctx_id: u32) -> Result<(), Errno> {
        Err(Errno::ENotSup)
    }
    fn ctx_attach_resource(&mut self, _ctx_id: u32, _resource_id: u32) -> Result<(), Errno> {
        Err(Errno::ENotSup)
    }
    fn resource_create_3d(
        &mut self,
        _resource_id: u32,
        _target: u32,
        _format: u32,
        _bind: u32,
        _width: u32,
        _height: u32,
        _depth: u32,
    ) -> Result<(), Errno> {
        Err(Errno::ENotSup)
    }
    fn submit_3d_cmd(&mut self, _ctx_id: u32, _arg0: u64, _arg1: u64) -> Result<(), Errno> {
        Err(Errno::ENotSup)
    }
    fn fill_rect(&self, x: isize, y: isize, w: usize, h: usize, color: u32) {
        let x0 = x.max(0) as usize;
        let y0 = y.max(0) as usize;
        let x1 = ((x + w as isize).max(0) as usize).min(FB_WIDTH);
        let y1 = ((y + h as isize).max(0) as usize).min(FB_HEIGHT);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let vram = self.vram_ptr();
        // SAFETY: Bounds checked against allocated VRAM dimensions.
        unsafe {
            for cy in y0..y1 {
                for cx in x0..x1 {
                    write_volatile(vram.add(cy * FB_WIDTH + cx), color);
                }
            }
        }
    }
}

const FW_CFG_FILE_DIR: u16 = 0x0019;
const FW_CFG_DMA_CTL_ERROR: u32 = 0x01;
const FW_CFG_DMA_CTL_READ: u32 = 0x02;
const FW_CFG_DMA_CTL_SELECT: u32 = 0x08;
const FW_CFG_DMA_CTL_WRITE: u32 = 0x10;

#[repr(C, align(8))]
struct FwCfgDmaAccess {
    control: u32,
    length: u32,
    address: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwCfgFile {
    size: u32,
    select: u16,
    reserved: u16,
    name: [u8; 56],
}

#[repr(C, packed)]
struct RamFbConfig {
    addr: u64,
    fourcc: u32,
    flags: u32,
    width: u32,
    height: u32,
    stride: u32,
}

#[repr(C, align(4096))]
struct FwCfgDmaScratch {
    access: FwCfgDmaAccess,
    dir_count: u32,
    file_entry: FwCfgFile,
    ramfb_cfg: RamFbConfig,
}

struct RamFbBackend {
    _fw_cfg_mmio: MmioRegion,
    _dma_scratch: DmaBuffer,
    vram_buf: DmaBuffer,
    fw_cfg_ptr: *mut u8,
    dma_va: *mut FwCfgDmaScratch,
    dma_pa: PhysAddr,
    vram_va: *mut u32,
    vram_pa: PhysAddr,
}

impl RamFbBackend {
    unsafe fn dma_transfer(&self, control: u32, length: u32, target_pa: u64) -> bool {
        let access = addr_of_mut!((*self.dma_va).access);
        write_volatile(addr_of_mut!((*access).control), control.to_be());
        write_volatile(addr_of_mut!((*access).length), length.to_be());
        write_volatile(addr_of_mut!((*access).address), target_pa.to_be());

        let access_pa = self.dma_pa.as_u64();
        let reg_hi = self.fw_cfg_ptr.add(0x10) as *mut u32;
        let reg_lo = self.fw_cfg_ptr.add(0x14) as *mut u32;
        io_mb();
        write_volatile(reg_hi, ((access_pa >> 32) as u32).to_be());
        write_volatile(reg_lo, (access_pa as u32).to_be());

        for _ in 0..100_000 {
            let ctrl = u32::from_be(read_volatile(addr_of!((*access).control)));
            if ctrl == 0 {
                return true;
            }
            if (ctrl & FW_CFG_DMA_CTL_ERROR) != 0 {
                return false;
            }
            core::hint::spin_loop();
        }
        false
    }

    unsafe fn configure_ramfb(&self) -> bool {
        let dma_base = self.dma_va as usize;
        let count_off = addr_of!((*self.dma_va).dir_count) as usize - dma_base;
        let file_off = addr_of!((*self.dma_va).file_entry) as usize - dma_base;
        let cfg_off = addr_of!((*self.dma_va).ramfb_cfg) as usize - dma_base;

        let ctrl_dir = ((FW_CFG_FILE_DIR as u32) << 16) | FW_CFG_DMA_CTL_SELECT | FW_CFG_DMA_CTL_READ;
        if !self.dma_transfer(ctrl_dir, 4, self.dma_pa.as_u64() + count_off as u64) {
            return false;
        }

        let count = u32::from_be(read_volatile(addr_of!((*self.dma_va).dir_count)));
        let mut ramfb_sel: Option<u16> = None;
        for _ in 0..count {
            let sz = core::mem::size_of::<FwCfgFile>() as u32;
            if !self.dma_transfer(FW_CFG_DMA_CTL_READ, sz, self.dma_pa.as_u64() + file_off as u64) {
                break;
            }
            let entry = read_volatile(addr_of!((*self.dma_va).file_entry));
            if &entry.name[..9] == b"etc/ramfb" && entry.name[9] == 0 {
                ramfb_sel = Some(u16::from_be(entry.select));
                break;
            }
        }

        let Some(sel) = ramfb_sel else {
            return false;
        };

        let cfg = addr_of_mut!((*self.dma_va).ramfb_cfg);
        write_unaligned(addr_of_mut!((*cfg).addr), self.vram_pa.as_u64().to_be());
        write_unaligned(addr_of_mut!((*cfg).fourcc), 0x3432_5258u32.to_be()); // XRGB8888
        write_unaligned(addr_of_mut!((*cfg).flags), 0u32);
        write_unaligned(addr_of_mut!((*cfg).width), (FB_WIDTH as u32).to_be());
        write_unaligned(addr_of_mut!((*cfg).height), (FB_HEIGHT as u32).to_be());
        write_unaligned(addr_of_mut!((*cfg).stride), (FB_STRIDE as u32).to_be());

        let ctrl_write = ((sel as u32) << 16) | FW_CFG_DMA_CTL_SELECT | FW_CFG_DMA_CTL_WRITE;
        self.dma_transfer(ctrl_write, 28, self.dma_pa.as_u64() + cfg_off as u64)
    }
}

impl DisplayBackend for RamFbBackend {
    #[inline]
    fn vram_ptr(&self) -> *mut u32 {
        self.vram_va
    }

    #[inline]
    fn vram_share_bytes(&self) -> usize {
        self.vram_buf.size()
    }

    #[inline]
    fn flush_rect(&mut self, _x: usize, _y: usize, _w: usize, _h: usize) {}
}

// VirtIO-GPU 2D & 3D Virgl Control Protocol + Multi-Slot Split VirtQueue
const VIRTIO_MAGIC: u32 = 0x7472_6976;
const VIRTIO_ID_GPU: u32 = 16;
const VIRTIO_GPU_F_VIRGL: u32 = 1 << 0;

// 2D Commands
const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const VIRTIO_GPU_CMD_GET_CAPSET_INFO: u32 = 0x0108;
#[allow(dead_code)]
const VIRTIO_GPU_CMD_GET_CAPSET: u32 = 0x0109;

// 3D Virgl Commands
const VIRTIO_GPU_CMD_CTX_CREATE: u32 = 0x0200;
const VIRTIO_GPU_CMD_CTX_DESTROY: u32 = 0x0201;
const VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
const VIRTIO_GPU_CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
const VIRTIO_GPU_CMD_SUBMIT_3D: u32 = 0x0207;

// Responses
const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
const VIRTIO_GPU_RESP_OK_CAPSET_INFO: u32 = 0x1101;
#[allow(dead_code)]
const VIRTIO_GPU_RESP_OK_CAPSET: u32 = 0x1102;

const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;

const GPU_QUEUE_SIZE: usize = 64;
const GPU_SLOTS: usize = 16; // 4 descriptors per slot (0..64)
const GPU_REQ_BUF_SIZE: usize = 512;
const GPU_RESP_BUF_SIZE: usize = 64;
const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuCtrlHdr {
    hdr_type: u32,
    flags: u32,
    fence_id: u64,
    ctx_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuResCreate2D {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuSetScanout {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    scanout_id: u32,
    resource_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuTransfer2D {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    offset: u64,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuFlush {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuMemEntry {
    addr: u64,
    length: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuAttachBackingHeader {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    nr_entries: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuGetCapsetInfo {
    hdr: VirtioGpuCtrlHdr,
    capset_index: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuRespCapsetInfo {
    hdr: VirtioGpuCtrlHdr,
    capset_id: u32,
    capset_max_version: u32,
    capset_max_size: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuGetCapset {
    hdr: VirtioGpuCtrlHdr,
    capset_id: u32,
    capset_version: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioGpuCtxCreate {
    hdr: VirtioGpuCtrlHdr,
    nlen: u32,
    context_init: u32,
    debug_name: [u8; 64],
}

impl Default for VirtioGpuCtxCreate {
    fn default() -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::default(),
            nlen: 0,
            context_init: 0,
            debug_name: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuCtxDestroy {
    hdr: VirtioGpuCtrlHdr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuCtxResource {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuResCreate3D {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    target: u32,
    format: u32,
    bind: u32,
    width: u32,
    height: u32,
    depth: u32,
    array_size: u32,
    last_level: u32,
    nr_samples: u32,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuCmdSubmit {
    hdr: VirtioGpuCtrlHdr,
    size: u32,
    padding: u32,
}

#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
struct GpuDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C, align(2))]
struct GpuAvail {
    flags: u16,
    idx: u16,
    ring: [u16; GPU_QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct GpuUsedElem {
    id: u32,
    len: u32,
}

#[repr(C, align(4))]
struct GpuUsed {
    flags: u16,
    idx: u16,
    ring: [GpuUsedElem; GPU_QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C, align(4096))]
struct VirtioGpuControlPage {
    descs: [GpuDesc; GPU_QUEUE_SIZE],
    avail: GpuAvail,
    _pad: [u8; 4096 - 1024 - 134],
    used: GpuUsed,
    req_bufs: [[u8; GPU_REQ_BUF_SIZE]; GPU_SLOTS],
    resp_bufs: [[u8; GPU_RESP_BUF_SIZE]; GPU_SLOTS],
}

const _: () = assert!(core::mem::offset_of!(VirtioGpuControlPage, avail) == 1024);
const _: () = assert!(core::mem::offset_of!(VirtioGpuControlPage, used) == 4096);
const _: () = assert!(core::mem::size_of::<VirtioGpuControlPage>() <= 4 * 4096);
const _: () = assert!(core::mem::size_of::<VirtioGpuGetCapset>() == 32);

static GPU_MMIO_VA: AtomicUsize = AtomicUsize::new(0);
static GPU_IRQ_SEQ: AtomicU32 = AtomicU32::new(0);
static GPU_IRQ_LOOP_ACTIVE: AtomicBool = AtomicBool::new(false);

struct VirtioGpuBackend {
    mmio: MmioRegion,
    reg_off: usize,
    ctrl_dma: DmaBuffer,
    vram_buf: DmaBuffer,
    vram_va: *mut u32,
    vram_pin_cap: CapHandle,
    irq: Option<u32>,
    has_virgl: bool,
    active_ctx_id: u32,
    avail_idx: u16,
    last_used: u16,
    slot_busy: [bool; GPU_SLOTS],
    slot_resp: [[u8; GPU_RESP_BUF_SIZE]; GPU_SLOTS],
}

impl VirtioGpuBackend {
    #[inline]
    fn reg_ptr(&self) -> *mut u8 {
        // SAFETY: `reg_off` lies inside page-aligned mapped VirtIO-MMIO window.
        unsafe { self.mmio.as_mut_ptr().add(self.reg_off) }
    }

    fn try_init(
        mmio_base: PhysAddr,
        mmio_size: usize,
        irq: Option<u32>,
        mut vram_buf: DmaBuffer,
    ) -> Result<Self, DmaBuffer> {
        let page_base = PhysAddr(mmio_base.0 & !0xFFF);
        let reg_off = (mmio_base.0 & 0xFFF) as usize;
        let map_bytes = (reg_off + mmio_size.max(0x200) + 0xFFF) & !0xFFF;
        let Ok(mmio) = MmioRegion::map(page_base, VirtAddr(0), map_bytes) else {
            return Err(vram_buf);
        };
        // SAFETY: Validated sub-page MMIO register window mapped by DDI.
        let base = unsafe { mmio.as_ptr().add(reg_off) };
        let (magic, dev_id, version) = unsafe {
            (
                read_volatile(base as *const u32),
                read_volatile(base.add(0x008) as *const u32),
                read_volatile(base.add(0x004) as *const u32),
            )
        };
        if magic != VIRTIO_MAGIC || dev_id != VIRTIO_ID_GPU {
            return Err(vram_buf);
        }
        let Ok(ctrl_dma) = DmaBuffer::alloc(4) else {
            return Err(vram_buf);
        };
        let has_virgl;
        // SAFETY: Negotiating VirtIO MMIO v1/v2 controlq (queue 0, size 64) + optional VIRTIO_GPU_F_VIRGL.
        unsafe {
            let m = mmio.as_mut_ptr().add(reg_off);
            write_volatile(m.add(0x070) as *mut u32, 0); // Reset
            io_mb();
            write_volatile(m.add(0x070) as *mut u32, 1); // ACKNOWLEDGE
            write_volatile(m.add(0x070) as *mut u32, 1 | 2); // ACKNOWLEDGE | DRIVER
            if version >= 2 {
                write_volatile(m.add(0x014) as *mut u32, 0); // DeviceFeaturesSel = 0
                let dev_feat0 = read_volatile(m.add(0x010) as *const u32);
                has_virgl = (dev_feat0 & VIRTIO_GPU_F_VIRGL) != 0;
                write_volatile(m.add(0x024) as *mut u32, 0);
                write_volatile(m.add(0x020) as *mut u32, if has_virgl { VIRTIO_GPU_F_VIRGL } else { 0 });
                write_volatile(m.add(0x024) as *mut u32, 1);
                write_volatile(m.add(0x020) as *mut u32, 1); // VIRTIO_F_VERSION_1 (bit 32)
                write_volatile(m.add(0x070) as *mut u32, 1 | 2 | 8); // FEATURES_OK
                let status = read_volatile(m.add(0x070) as *const u32);
                if (status & 8) == 0 {
                    write_volatile(m.add(0x070) as *mut u32, 0);
                    return Err(vram_buf);
                }
            } else {
                let host_feat = read_volatile(m.add(0x010) as *const u32);
                has_virgl = (host_feat & VIRTIO_GPU_F_VIRGL) != 0;
                write_volatile(m.add(0x020) as *mut u32, if has_virgl { VIRTIO_GPU_F_VIRGL } else { 0 });
                write_volatile(m.add(0x028) as *mut u32, 4096); // GUEST_PAGE_SIZE
            }

            write_volatile(m.add(0x030) as *mut u32, 0); // Queue 0
            let qmax = read_volatile(m.add(0x034) as *const u32);
            if qmax < GPU_QUEUE_SIZE as u32 {
                write_volatile(m.add(0x070) as *mut u32, 0);
                return Err(vram_buf);
            }
            write_volatile(m.add(0x038) as *mut u32, GPU_QUEUE_SIZE as u32);
            if version == 1 {
                write_volatile(m.add(0x03c) as *mut u32, 4096);
                write_volatile(m.add(0x040) as *mut u32, (ctrl_dma.paddr().as_u64() >> 12) as u32);
            } else {
                let pa = ctrl_dma.paddr().as_u64();
                let desc_pa = pa;
                let avail_pa = pa + 1024;
                let used_pa = pa + 4096;
                write_volatile(m.add(0x080) as *mut u32, desc_pa as u32);
                write_volatile(m.add(0x084) as *mut u32, (desc_pa >> 32) as u32);
                write_volatile(m.add(0x090) as *mut u32, avail_pa as u32);
                write_volatile(m.add(0x094) as *mut u32, (avail_pa >> 32) as u32);
                write_volatile(m.add(0x0a0) as *mut u32, used_pa as u32);
                write_volatile(m.add(0x0a4) as *mut u32, (used_pa >> 32) as u32);
                write_volatile(m.add(0x044) as *mut u32, 1);
            }
            let drv_ok = if version >= 2 { 1 | 2 | 8 | 4 } else { 1 | 2 | 4 };
            write_volatile(m.add(0x070) as *mut u32, drv_ok);
        }

        GPU_MMIO_VA.store(base as usize, Ordering::Release);

        let vram_va = vram_buf.as_mut_ptr() as *mut u32;
        let vram_pa = vram_buf.paddr().as_u64();
        let mut gpu = Self {
            mmio,
            reg_off,
            ctrl_dma,
            vram_buf,
            vram_va,
            vram_pin_cap: CAP_NIL,
            irq,
            has_virgl,
            active_ctx_id: 0,
            avail_idx: 0,
            last_used: 0,
            slot_busy: [false; GPU_SLOTS],
            slot_resp: [[0; GPU_RESP_BUF_SIZE]; GPU_SLOTS],
        };
        gpu.send_cmd_sync(VirtioGpuResCreate2D {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
                ..Default::default()
            },
            resource_id: 1,
            format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            width: FB_WIDTH as u32,
            height: FB_HEIGHT as u32,
        });

        // Pin VRAM via DmaPin (keeping CapType::DmaPin refcounts alive until Drop).
        let mut sg_entries = [DmaSgEntry::default(); 16];
        let (sg_count, pin_cap) = sys_dma_pin_pinned(
            CAP_NIL,
            vram_va as usize,
            FB_BYTES,
            &mut sg_entries,
        )
        .unwrap_or((0, CAP_NIL));
        gpu.vram_pin_cap = pin_cap;
        if sg_count > 0 && sg_count <= 16 {
            gpu.attach_backing_sg(&sg_entries[..sg_count]);
        } else {
            gpu.attach_backing_sg(&[DmaSgEntry {
                phys_addr: vram_pa,
                len: FB_BYTES,
            }]);
        }

        gpu.send_cmd_sync(VirtioGpuSetScanout {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_SET_SCANOUT,
                ..Default::default()
            },
            r: VirtioGpuRect {
                x: 0,
                y: 0,
                width: FB_WIDTH as u32,
                height: FB_HEIGHT as u32,
            },
            scanout_id: 0,
            resource_id: 1,
        });
        gpu.flush_rect(0, 0, FB_WIDTH, FB_HEIGHT);
        gpu.sync_gpu();
        Ok(gpu)
    }

    fn drain_used(&mut self) {
        let ctrl_va = self.ctrl_dma.as_mut_ptr() as *mut VirtioGpuControlPage;
        // SAFETY: Validated DMA control page for VirtIO-GPU used ring inspection.
        unsafe {
            let cur_used = read_volatile(addr_of!((*ctrl_va).used.idx));
            fence(Ordering::Acquire);
            while self.last_used != cur_used {
                let u_idx = (self.last_used % GPU_QUEUE_SIZE as u16) as usize;
                let head_desc = read_volatile(addr_of!((*ctrl_va).used.ring[u_idx].id)) as usize;
                let slot = head_desc / 4;
                if slot < GPU_SLOTS {
                    core::ptr::copy_nonoverlapping(
                        addr_of!((*ctrl_va).resp_bufs[slot]) as *const u8,
                        self.slot_resp[slot].as_mut_ptr(),
                        GPU_RESP_BUF_SIZE,
                    );
                    self.slot_busy[slot] = false;
                }
                self.last_used = self.last_used.wrapping_add(1);
            }
            if !GPU_IRQ_LOOP_ACTIVE.load(Ordering::Acquire) {
                let m = self.reg_ptr();
                let istat = read_volatile(m.add(0x060) as *const u32);
                if istat != 0 {
                    write_volatile(m.add(0x064) as *mut u32, istat);
                }
            }
        }
    }

    fn wait_for_interrupt_or_yield(&mut self) {
        let ctrl_va = self.ctrl_dma.as_ptr() as *const VirtioGpuControlPage;
        if self.irq.is_some() && GPU_IRQ_LOOP_ACTIVE.load(Ordering::Acquire) {
            let seq = GPU_IRQ_SEQ.load(Ordering::Acquire);
            // SAFETY: Re-checking `used.idx` after reading `GPU_IRQ_SEQ` prevents lost IRQ wakeups.
            let cur_used = unsafe { read_volatile(addr_of!((*ctrl_va).used.idx)) };
            if cur_used != self.last_used {
                return;
            }
            let _ = sys_futex_wait(&GPU_IRQ_SEQ, seq, 5_000_000);
        } else {
            sys_thread_yield();
        }
    }

    fn alloc_slot(&mut self) -> usize {
        for _ in 0..4096 {
            self.drain_used();
            if let Some(slot) = self.slot_busy.iter().position(|&busy| !busy) {
                self.slot_busy[slot] = true;
                return slot;
            }
            self.wait_for_interrupt_or_yield();
        }
        self.drain_used();
        self.slot_busy[0] = true;
        0
    }

    fn wait_slot(&mut self, slot: usize) -> u32 {
        for _ in 0..4096 {
            self.drain_used();
            if !self.slot_busy[slot] {
                break;
            }
            self.wait_for_interrupt_or_yield();
        }
        self.drain_used();
        u32::from_le_bytes([
            self.slot_resp[slot][0],
            self.slot_resp[slot][1],
            self.slot_resp[slot][2],
            self.slot_resp[slot][3],
        ])
    }

    fn wait_all_inflight(&mut self) {
        for _ in 0..4096 {
            self.drain_used();
            if self.slot_busy.iter().all(|&b| !b) {
                break;
            }
            self.wait_for_interrupt_or_yield();
        }
        self.drain_used();
    }

    fn kick_queue(&mut self) {
        // SAFETY: Validated VirtIO MMIO QueueNotify register (offset 0x050).
        unsafe {
            io_mb();
            write_volatile(self.reg_ptr().add(0x050) as *mut u32, 0);
        }
    }

    fn enqueue_slot_len(&mut self, slot: usize, len: usize) {
        let ctrl_pa = self.ctrl_dma.paddr().as_u64();
        let ctrl_va = self.ctrl_dma.as_mut_ptr() as *mut VirtioGpuControlPage;
        let d0 = slot * 4;
        let d1 = d0 + 1;
        // SAFETY: Slot `slot` owns `descs[d0..d0+4]`, `req_bufs[slot]`, and `resp_bufs[slot]`.
        unsafe {
            let req_ptr = addr_of_mut!((*ctrl_va).req_bufs[slot]) as *mut u8;
            let req_pa = ctrl_pa + (req_ptr as usize - ctrl_va as usize) as u64;
            let resp_ptr = addr_of_mut!((*ctrl_va).resp_bufs[slot]) as *mut u8;
            let resp_pa = ctrl_pa + (resp_ptr as usize - ctrl_va as usize) as u64;
            core::ptr::write_bytes(resp_ptr, 0, GPU_RESP_BUF_SIZE);

            (*ctrl_va).descs[d0] = GpuDesc {
                addr: req_pa,
                len: len as u32,
                flags: VRING_DESC_F_NEXT,
                next: d1 as u16,
            };
            (*ctrl_va).descs[d1] = GpuDesc {
                addr: resp_pa,
                len: GPU_RESP_BUF_SIZE as u32,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            };

            let avail_slot = (self.avail_idx % GPU_QUEUE_SIZE as u16) as usize;
            (*ctrl_va).avail.ring[avail_slot] = d0 as u16;
            io_mb();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            write_volatile(addr_of_mut!((*ctrl_va).avail.idx), self.avail_idx);
        }
        self.kick_queue();
    }

    fn enqueue_cmd<T: Copy>(&mut self, req: T) -> usize {
        let slot = self.alloc_slot();
        let len = core::mem::size_of::<T>().min(GPU_REQ_BUF_SIZE);
        let ctrl_va = self.ctrl_dma.as_mut_ptr() as *mut VirtioGpuControlPage;
        // SAFETY: `req_bufs[slot]` is `GPU_REQ_BUF_SIZE` bytes inside mapped DMA control page.
        unsafe {
            let req_ptr = addr_of_mut!((*ctrl_va).req_bufs[slot]) as *mut u8;
            core::ptr::copy_nonoverlapping(&req as *const T as *const u8, req_ptr, len);
        }
        self.enqueue_slot_len(slot, len);
        slot
    }

    fn send_cmd_sync<T: Copy>(&mut self, req: T) -> u32 {
        let slot = self.enqueue_cmd(req);
        self.wait_slot(slot)
    }

    fn attach_backing_sg(&mut self, sg: &[DmaSgEntry]) {
        let slot = self.alloc_slot();
        let hdr = VirtioGpuAttachBackingHeader {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
                ..Default::default()
            },
            resource_id: 1,
            nr_entries: sg.len() as u32,
        };
        let hdr_len = core::mem::size_of::<VirtioGpuAttachBackingHeader>();
        let ent_len = core::mem::size_of::<VirtioGpuMemEntry>();
        let total = (hdr_len + sg.len() * ent_len).min(GPU_REQ_BUF_SIZE);
        let ctrl_va = self.ctrl_dma.as_mut_ptr() as *mut VirtioGpuControlPage;
        // SAFETY: Writing scatter-gather attach-backing command inside `req_bufs[slot]`.
        unsafe {
            let req_ptr = addr_of_mut!((*ctrl_va).req_bufs[slot]) as *mut u8;
            core::ptr::copy_nonoverlapping(&hdr as *const _ as *const u8, req_ptr, hdr_len);
            for (i, e) in sg.iter().enumerate() {
                if hdr_len + (i + 1) * ent_len > GPU_REQ_BUF_SIZE {
                    break;
                }
                let me = VirtioGpuMemEntry {
                    addr: e.phys_addr,
                    length: e.len as u32,
                    padding: 0,
                };
                core::ptr::copy_nonoverlapping(
                    &me as *const _ as *const u8,
                    req_ptr.add(hdr_len + i * ent_len),
                    ent_len,
                );
            }
        }
        self.enqueue_slot_len(slot, total);
        let _ = self.wait_slot(slot);
    }

    fn ensure_3d_ctx(&mut self, req_ctx: u32) -> Result<u32, Errno> {
        if !self.has_virgl {
            return Err(Errno::ENotSup);
        }
        let cid = if req_ctx == 0 {
            if self.active_ctx_id != 0 {
                return Ok(self.active_ctx_id);
            }
            1
        } else if self.active_ctx_id == req_ctx {
            return Ok(req_ctx);
        } else {
            req_ctx
        };
        let created = self.ctx_create(cid, 0)?;
        Ok(created)
    }

    fn submit_pinned_3d_sg(&mut self, ctx_id: u32, cmd_bytes: usize, sg: &[DmaSgEntry]) -> Result<(), Errno> {
        if sg.is_empty() || sg.len() > 2 {
            return Err(Errno::EInval);
        }
        let slot = self.alloc_slot();
        let ctrl_pa = self.ctrl_dma.paddr().as_u64();
        let ctrl_va = self.ctrl_dma.as_mut_ptr() as *mut VirtioGpuControlPage;
        let d0 = slot * 4;
        let hdr = VirtioGpuCmdSubmit {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_SUBMIT_3D,
                ctx_id,
                ..Default::default()
            },
            size: cmd_bytes as u32,
            padding: 0,
        };
        let hdr_len = core::mem::size_of::<VirtioGpuCmdSubmit>();
        // SAFETY: `slot` owns 4 descriptors `d0..d0+4`, `req_bufs[slot]`, and `resp_bufs[slot]`.
        unsafe {
            let req_ptr = addr_of_mut!((*ctrl_va).req_bufs[slot]) as *mut u8;
            let req_pa = ctrl_pa + (req_ptr as usize - ctrl_va as usize) as u64;
            let resp_ptr = addr_of_mut!((*ctrl_va).resp_bufs[slot]) as *mut u8;
            let resp_pa = ctrl_pa + (resp_ptr as usize - ctrl_va as usize) as u64;
            core::ptr::copy_nonoverlapping(&hdr as *const _ as *const u8, req_ptr, hdr_len);
            core::ptr::write_bytes(resp_ptr, 0, GPU_RESP_BUF_SIZE);

            (*ctrl_va).descs[d0] = GpuDesc {
                addr: req_pa,
                len: hdr_len as u32,
                flags: VRING_DESC_F_NEXT,
                next: (d0 + 1) as u16,
            };

            let mut rem = cmd_bytes;
            let mut cur_desc = d0 + 1;
            for seg in sg {
                let seg_len = rem.min(seg.len);
                rem -= seg_len;
                (*ctrl_va).descs[cur_desc] = GpuDesc {
                    addr: seg.phys_addr,
                    len: seg_len as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: (cur_desc + 1) as u16,
                };
                cur_desc += 1;
            }
            (*ctrl_va).descs[cur_desc] = GpuDesc {
                addr: resp_pa,
                len: GPU_RESP_BUF_SIZE as u32,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            };

            let avail_slot = (self.avail_idx % GPU_QUEUE_SIZE as u16) as usize;
            (*ctrl_va).avail.ring[avail_slot] = d0 as u16;
            io_mb();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            write_volatile(addr_of_mut!((*ctrl_va).avail.idx), self.avail_idx);
        }
        self.kick_queue();
        let resp = self.wait_slot(slot);
        if resp == VIRTIO_GPU_RESP_OK_NODATA || resp == 0 {
            Ok(())
        } else {
            Err(Errno::EIo)
        }
    }
}

impl Drop for VirtioGpuBackend {
    fn drop(&mut self) {
        if self.vram_pin_cap != CAP_NIL {
            let _ = sys_dma_unpin(self.vram_pin_cap);
        }
    }
}

impl DisplayBackend for VirtioGpuBackend {
    #[inline]
    fn vram_ptr(&self) -> *mut u32 {
        self.vram_va
    }

    #[inline]
    fn vram_share_bytes(&self) -> usize {
        self.vram_buf.size()
    }

    fn flush_rect(&mut self, x: usize, y: usize, w: usize, h: usize) {
        let rx = x.min(FB_WIDTH.saturating_sub(1));
        let ry = y.min(FB_HEIGHT.saturating_sub(1));
        let rw = w.max(1).min(FB_WIDTH - rx);
        let rh = h.max(1).min(FB_HEIGHT - ry);
        let rect = VirtioGpuRect {
            x: rx as u32,
            y: ry as u32,
            width: rw as u32,
            height: rh as u32,
        };
        let off = ((ry * FB_STRIDE) + (rx * 4)) as u64;
        // Enqueue both commands concurrently into separate VirtQueue slots without busy-spinning.
        let _s1 = self.enqueue_cmd(VirtioGpuTransfer2D {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                ..Default::default()
            },
            r: rect,
            offset: off,
            resource_id: 1,
            padding: 0,
        });
        let _s2 = self.enqueue_cmd(VirtioGpuFlush {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_RESOURCE_FLUSH,
                ..Default::default()
            },
            r: rect,
            resource_id: 1,
            padding: 0,
        });
    }

    fn sync_gpu(&mut self) {
        self.wait_all_inflight();
    }

    #[inline]
    fn supports_3d(&self) -> bool {
        self.has_virgl
    }

    fn get_capset_info(&mut self, capset_index: u32) -> Result<(u32, u32, u32), Errno> {
        if !self.has_virgl {
            return Err(Errno::ENotSup);
        }
        let slot = self.enqueue_cmd(VirtioGpuGetCapsetInfo {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_GET_CAPSET_INFO,
                ..Default::default()
            },
            capset_index,
            padding: 0,
        });
        let resp_type = self.wait_slot(slot);
        if resp_type != VIRTIO_GPU_RESP_OK_CAPSET_INFO {
            return Err(Errno::EIo);
        }
        // SAFETY: `slot_resp[slot]` holds `VirtioGpuRespCapsetInfo` (`<= 64` bytes).
        let info = unsafe {
            core::ptr::read_unaligned(self.slot_resp[slot].as_ptr() as *const VirtioGpuRespCapsetInfo)
        };
        Ok((info.capset_id, info.capset_max_version, info.capset_max_size))
    }

    fn ctx_create(&mut self, ctx_id: u32, ctx_init: u32) -> Result<u32, Errno> {
        if !self.has_virgl {
            return Err(Errno::ENotSup);
        }
        let cid = ctx_id.max(1);
        let mut req = VirtioGpuCtxCreate {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_CTX_CREATE,
                ctx_id: cid,
                ..Default::default()
            },
            nlen: 8,
            context_init: ctx_init,
            debug_name: [0; 64],
        };
        req.debug_name[..8].copy_from_slice(b"quark-3d");
        let resp = self.send_cmd_sync(req);
        if resp != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(Errno::EIo);
        }
        self.active_ctx_id = cid;
        Ok(cid)
    }

    fn ctx_destroy(&mut self, ctx_id: u32) -> Result<(), Errno> {
        if !self.has_virgl {
            return Err(Errno::ENotSup);
        }
        let cid = if ctx_id == 0 { self.active_ctx_id } else { ctx_id };
        let resp = self.send_cmd_sync(VirtioGpuCtxDestroy {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_CTX_DESTROY,
                ctx_id: cid,
                ..Default::default()
            },
        });
        if resp != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(Errno::EIo);
        }
        if self.active_ctx_id == cid {
            self.active_ctx_id = 0;
        }
        Ok(())
    }

    fn ctx_attach_resource(&mut self, ctx_id: u32, resource_id: u32) -> Result<(), Errno> {
        let cid = self.ensure_3d_ctx(ctx_id)?;
        let resp = self.send_cmd_sync(VirtioGpuCtxResource {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE,
                ctx_id: cid,
                ..Default::default()
            },
            resource_id,
            padding: 0,
        });
        if resp == VIRTIO_GPU_RESP_OK_NODATA {
            Ok(())
        } else {
            Err(Errno::EIo)
        }
    }

    fn resource_create_3d(
        &mut self,
        resource_id: u32,
        target: u32,
        format: u32,
        bind: u32,
        width: u32,
        height: u32,
        depth: u32,
    ) -> Result<(), Errno> {
        if !self.has_virgl {
            return Err(Errno::ENotSup);
        }
        let resp = self.send_cmd_sync(VirtioGpuResCreate3D {
            hdr: VirtioGpuCtrlHdr {
                hdr_type: VIRTIO_GPU_CMD_RESOURCE_CREATE_3D,
                ..Default::default()
            },
            resource_id,
            target,
            format,
            bind,
            width,
            height,
            depth: depth.max(1),
            array_size: 1,
            last_level: 0,
            nr_samples: 0,
            flags: 0,
            padding: 0,
        });
        if resp == VIRTIO_GPU_RESP_OK_NODATA {
            Ok(())
        } else {
            Err(Errno::EIo)
        }
    }

    fn submit_3d_cmd(&mut self, ctx_id: u32, arg0: u64, arg1: u64) -> Result<(), Errno> {
        if !self.has_virgl {
            return Err(Errno::ENotSup);
        }
        let cmd_va = arg0 as usize;
        let cmd_len = arg1 as usize;
        if cmd_va == 0 || cmd_len == 0 {
            return Err(Errno::EInval);
        }
        let cid = self.ensure_3d_ctx(ctx_id)?;
        let mut sg = [DmaSgEntry::default(); 2];
        let (sg_count, pin_cap) = sys_dma_pin_pinned(CAP_NIL, cmd_va, cmd_len, &mut sg)?;
        if sg_count == 0 || sg_count > sg.len() {
            let _ = sys_dma_unpin(pin_cap);
            return Err(Errno::ENoMem);
        }
        let res = self.submit_pinned_3d_sg(cid, cmd_len, &sg[..sg_count]);
        let _ = sys_dma_unpin(pin_cap);
        res
    }
}

struct FbHardware {
    backend: Box<dyn DisplayBackend>,
    ring_va: usize,
    cmd3d_shm_va: usize,
    frame_count: usize,
    cmd3d_count: usize,
}

static HW_LOCK: FutexLock = FutexLock::new();
static RING_READY: FutexFence = FutexFence::new(0);
static mut GLOBAL_HW: Option<FbHardware> = None;

fn process_ring_cmd(hw: &mut FbHardware, cmd: GpuRingCmd) -> Result<(), Errno> {
    match cmd.opcode {
        GPU_CMD_FLUSH_RECT | GPU_CMD_PAGE_FLIP => {
            let w = if cmd.w == 0 { FB_WIDTH } else { (cmd.w as usize).min(FB_WIDTH) };
            let h = if cmd.h == 0 { FB_HEIGHT } else { (cmd.h as usize).min(FB_HEIGHT) };
            hw.backend.flush_rect(cmd.x as usize, cmd.y as usize, w, h);
            hw.frame_count += 1;
            Ok(())
        }
        GPU_CMD_GET_CAPSET_INFO => hw.backend.get_capset_info(cmd.x).map(|_| ()),
        GPU_CMD_CTX_CREATE => hw.backend.ctx_create(cmd.x, cmd.flags).map(|_| ()),
        GPU_CMD_CTX_DESTROY => hw.backend.ctx_destroy(cmd.x),
        GPU_CMD_CTX_ATTACH_RESOURCE => hw.backend.ctx_attach_resource(cmd.x, cmd.y),
        GPU_CMD_RESOURCE_CREATE_3D => hw.backend.resource_create_3d(
            cmd.x,
            (cmd.arg0 & 0xFFFF_FFFF) as u32,
            cmd.y,
            (cmd.arg0 >> 32) as u32,
            cmd.w,
            cmd.h,
            (cmd.arg1 & 0xFFFF_FFFF) as u32,
        ),
        GPU_CMD_SUBMIT_3D => {
            let len = if cmd.arg1 != 0 { cmd.arg1 } else { cmd.w as u64 };
            let effective_va = if cmd.arg0 < CMD3D_SHM_BYTES as u64 && hw.cmd3d_shm_va != 0 {
                (hw.cmd3d_shm_va as u64).saturating_add(cmd.arg0)
            } else {
                cmd.arg0
            };
            let res = hw.backend.submit_3d_cmd(cmd.x, effective_va, len);
            if res.is_ok() {
                hw.cmd3d_count += 1;
            }
            res
        }
        _ => Ok(()),
    }
}

extern "C" fn fb_cmd_ring_worker() -> ! {
    let _ = quark_rt::syscall::sys_apply_profile_cap();
    RING_READY.wait_while(0, 0);
    // SAFETY: `ring_va` was initialized and published before `RING_READY` became 1.
    let ring = unsafe {
        let ptr = addr_of!(GLOBAL_HW)
            .as_ref()
            .and_then(|o| o.as_ref())
            .map(|h| h.ring_va)
            .unwrap_or(0) as *mut u8;
        SpscShmRing::attach(ptr, 4096)
    };
    if let Some(ring) = ring {
        while let Some(first_cmd) = ring.pop_blocking_val::<GpuRingCmd>(0) {
            let mut last_err = Errno::EOk;
            HW_LOCK.lock();
            // SAFETY: Protected by `HW_LOCK` across IPC control thread and ring worker.
            unsafe {
                if let Some(hw) = addr_of_mut!(GLOBAL_HW).as_mut().and_then(|o| o.as_mut()) {
                    if let Err(e) = process_ring_cmd(hw, first_cmd) {
                        last_err = e;
                    }
                    // Drain up to 7 additional queued commands into multi-slot VirtQueue before syncing.
                    for _ in 0..7 {
                        let Some(next_cmd) = ring.try_pop::<GpuRingCmd>() else {
                            break;
                        };
                        if let Err(e) = process_ring_cmd(hw, next_cmd) {
                            last_err = e;
                        }
                    }
                    hw.backend.sync_gpu();
                }
            }
            HW_LOCK.unlock();
            let hdr = ring.header();
            hdr.last_errno.store(last_err.as_i32() as u32, Ordering::Release);
            hdr.fence_word.fetch_add(1, Ordering::Release);
            fence(Ordering::SeqCst);
            let _ = sys_futex_wake(&hdr.fence_word, usize::MAX);
        }
    }
    sys_thread_exit(0);
}

fn default_fw_cfg_paddr() -> u64 {
    #[cfg(target_arch = "riscv64")]
    return 0x1010_0000;
    #[cfg(not(target_arch = "riscv64"))]
    return 0x0902_0000;
}

fn handle_ipc_request(call: &quark_ipc::server::IpcCallItem, abox: &Answerbox) -> Result<(), Errno> {
    match call.method {
        FB_GET_INFO => {
            abox.answer(call.call_id, Errno::EOk, FB_WIDTH, FB_HEIGHT, 32, FB_STRIDE);
            Ok(())
        }
        FB_GET_3D_CAPS => {
            HW_LOCK.lock();
            // SAFETY: Protected by `HW_LOCK`.
            let sup3d = unsafe {
                addr_of!(GLOBAL_HW)
                    .as_ref()
                    .and_then(|o| o.as_ref())
                    .map(|hw| hw.backend.supports_3d())
                    .unwrap_or(false)
            };
            HW_LOCK.unlock();
            if sup3d {
                abox.answer_ok(call.call_id, 1, 0);
                Ok(())
            } else {
                abox.answer_err(call.call_id, Errno::ENotSup);
                Err(Errno::ENotSup)
            }
        }
        FB_GET_3D_SHM => {
            HW_LOCK.lock();
            // SAFETY: Protected by `HW_LOCK`.
            let mut shm_va = unsafe {
                addr_of!(GLOBAL_HW)
                    .as_ref()
                    .and_then(|o| o.as_ref())
                    .map(|h| h.cmd3d_shm_va)
                    .unwrap_or(0)
            };
            if shm_va == 0 {
                if let Ok(va) = sys_as_area_create(
                    VirtAddr(0),
                    CMD3D_SHM_BYTES,
                    AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
                ) {
                    shm_va = va.0;
                    // SAFETY: Protected by `HW_LOCK`.
                    unsafe {
                        if let Some(hw) = addr_of_mut!(GLOBAL_HW).as_mut().and_then(|o| o.as_mut()) {
                            hw.cmd3d_shm_va = shm_va;
                        }
                    }
                }
            }
            HW_LOCK.unlock();
            if shm_va == 0 {
                abox.answer_err(call.call_id, Errno::ENoMem);
                return Err(Errno::ENoMem);
            }
            match sys_ipc_share_out_for_call(call.call_id, VirtAddr::new(shm_va), CMD3D_SHM_BYTES) {
                Ok(token) => {
                    abox.answer(call.call_id, Errno::EOk, token, CMD3D_SHM_BYTES, 0, 0);
                    Ok(())
                }
                Err(err) => {
                    abox.answer_err(call.call_id, err);
                    Err(err)
                }
            }
        }
        FB_SUBMIT_3D => {
            let ctx_id = call.args[0] as u32;
            let offset_or_va = call.args[1] as u64;
            let len = call.args[2] as u64;
            HW_LOCK.lock();
            // SAFETY: Protected by `HW_LOCK`.
            let res = unsafe {
                if let Some(hw) = addr_of_mut!(GLOBAL_HW).as_mut().and_then(|o| o.as_mut()) {
                    let effective_va = if offset_or_va < CMD3D_SHM_BYTES as u64 && hw.cmd3d_shm_va != 0 {
                        (hw.cmd3d_shm_va as u64).saturating_add(offset_or_va)
                    } else {
                        offset_or_va
                    };
                    let r = hw.backend.submit_3d_cmd(ctx_id, effective_va, len);
                    if r.is_ok() {
                        hw.cmd3d_count += 1;
                    }
                    r
                } else {
                    Err(Errno::ENoEnt)
                }
            };
            HW_LOCK.unlock();
            match res {
                Ok(()) => {
                    abox.answer_ok(call.call_id, 0, 0);
                    Ok(())
                }
                Err(err) => {
                    abox.answer_err(call.call_id, err);
                    Err(err)
                }
            }
        }
        FB_GET_SHM | IPC_M_SHARE_OUT => {
            HW_LOCK.lock();
            // SAFETY: Protected by `HW_LOCK`.
            let (ptr, bytes) = unsafe {
                let hw = addr_of!(GLOBAL_HW).as_ref().and_then(|o| o.as_ref()).unwrap();
                (hw.backend.vram_ptr() as usize, hw.backend.vram_share_bytes().max(FB_BYTES))
            };
            HW_LOCK.unlock();
            match sys_ipc_share_out_for_call(call.call_id, VirtAddr::new(ptr), bytes) {
                Ok(token) => {
                    abox.answer(call.call_id, Errno::EOk, token, 0, FB_BYTES, 0);
                    Ok(())
                }
                Err(err) => {
                    abox.answer_err(call.call_id, err);
                    Err(err)
                }
            }
        }
        FB_SETUP_RING => {
            HW_LOCK.lock();
            // SAFETY: Protected by `HW_LOCK`.
            let mut ring_va = unsafe {
                addr_of!(GLOBAL_HW)
                    .as_ref()
                    .and_then(|o| o.as_ref())
                    .map(|h| h.ring_va)
                    .unwrap_or(0)
            };
            if ring_va == 0 {
                if let Ok(va) = sys_as_area_create(VirtAddr(0), 4096, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER) {
                    // SAFETY: `va` is a fresh 4KB RW SHM page owned by `fb-drv`.
                    let ok = unsafe {
                        SpscShmRing::init_in_place(va.0 as *mut u8, 4096, core::mem::size_of::<GpuRingCmd>()).is_some()
                    };
                    if ok {
                        ring_va = va.0;
                        // SAFETY: Protected by `HW_LOCK`.
                        unsafe {
                            if let Some(hw) = addr_of_mut!(GLOBAL_HW).as_mut().and_then(|o| o.as_mut()) {
                                hw.ring_va = ring_va;
                            }
                        }
                    }
                }
            }
            HW_LOCK.unlock();
            if ring_va == 0 {
                abox.answer_err(call.call_id, Errno::ENoMem);
                return Err(Errno::ENoMem);
            }
            match sys_ipc_share_out_for_call(call.call_id, VirtAddr::new(ring_va), 4096) {
                Ok(token) => {
                    if RING_READY.value() == 0 {
                        let _ = sys_thread_create(fb_cmd_ring_worker as *const () as usize, 0);
                        RING_READY.signal(1);
                    }
                    abox.answer(call.call_id, Errno::EOk, token, 4096, core::mem::size_of::<GpuRingCmd>(), 0);
                    Ok(())
                }
                Err(err) => {
                    abox.answer_err(call.call_id, err);
                    Err(err)
                }
            }
        }
        IPC_M_SHARE_IN => {
            if !call.is_notification {
                abox.answer_ok(call.call_id, 0, 0);
            }
            Ok(())
        }
        FB_FILL_RECT => {
            let x = (call.args[0] & 0xFFFF) as isize;
            let y = ((call.args[0] >> 16) & 0xFFFF) as isize;
            let w = call.args[1] & 0xFFFF;
            let h = (call.args[1] >> 16) & 0xFFFF;
            let color = call.args[2] as u32;
            HW_LOCK.lock();
            // SAFETY: Protected by `HW_LOCK`.
            unsafe {
                if let Some(hw) = addr_of_mut!(GLOBAL_HW).as_mut().and_then(|o| o.as_mut()) {
                    hw.backend.fill_rect(x, y, w, h, color);
                }
            }
            HW_LOCK.unlock();
            if !call.is_notification {
                abox.answer_ok(call.call_id, 0, 0);
            }
            Ok(())
        }
        FB_BLIT | FB_FLUSH => {
            let x = call.args[0] & 0xFFFF;
            let y = (call.args[0] >> 16) & 0xFFFF;
            let raw_w = call.args[1] & 0xFFFF;
            let raw_h = (call.args[1] >> 16) & 0xFFFF;
            let w = if raw_w == 0 { FB_WIDTH } else { raw_w.min(FB_WIDTH) };
            let h = if raw_h == 0 { FB_HEIGHT } else { raw_h.min(FB_HEIGHT) };
            HW_LOCK.lock();
            // SAFETY: Protected by `HW_LOCK`.
            let fc = unsafe {
                if let Some(hw) = addr_of_mut!(GLOBAL_HW).as_mut().and_then(|o| o.as_mut()) {
                    hw.backend.flush_rect(x, y, w, h);
                    hw.backend.sync_gpu();
                    hw.frame_count += 1;
                    hw.frame_count
                } else {
                    0
                }
            };
            HW_LOCK.unlock();
            if !call.is_notification {
                abox.answer_ok(call.call_id, fc, 0);
            }
            Ok(())
        }
        _ => {
            if !call.is_notification {
                abox.answer_err(call.call_id, Errno::ENotSup);
            }
            Err(Errno::ENotSup)
        }
    }
}

fn init_ramfb_backend(mut vram_buf: DmaBuffer) -> Option<Box<dyn DisplayBackend>> {
    let (fw_cfg_paddr, fw_cfg_size) = match find_device(DeviceKind::FwCfg, 0) {
        Ok(dev) => (dev.mmio_base, (dev.mmio_size as usize).max(4096)),
        Err(_) => (
            query_sysinfo("hw.fw_cfg.paddr").unwrap_or_else(|_| default_fw_cfg_paddr()),
            4096,
        ),
    };
    let fw_cfg_mmio = match MmioRegion::map(PhysAddr(fw_cfg_paddr), VirtAddr(0), fw_cfg_size) {
        Ok(reg) => reg,
        Err(e) => {
            uprintln!("[fb-drv] Failed to map fw_cfg MMIO {:#x}: {:?}", fw_cfg_paddr, e);
            return None;
        }
    };
    let mut dma_scratch = match DmaBuffer::alloc(1) {
        Ok(buf) => buf,
        Err(e) => {
            uprintln!("[fb-drv] Failed to allocate fw_cfg DMA buffer: {:?}", e);
            return None;
        }
    };
    let ramfb = RamFbBackend {
        fw_cfg_ptr: fw_cfg_mmio.as_mut_ptr(),
        dma_va: dma_scratch.as_mut_ptr() as *mut FwCfgDmaScratch,
        dma_pa: dma_scratch.paddr(),
        vram_va: vram_buf.as_mut_ptr() as *mut u32,
        vram_pa: vram_buf.paddr(),
        _fw_cfg_mmio: fw_cfg_mmio,
        _dma_scratch: dma_scratch,
        vram_buf,
    };
    // SAFETY: Validated mapped MMIO and DMA scratch/VRAM allocations.
    if unsafe { ramfb.configure_ramfb() } {
        uprintln!(
            "[fb-drv] Configured etc/ramfb: {}x{} @ 32bpp, VRAM PA={:#x}",
            FB_WIDTH,
            FB_HEIGHT,
            ramfb.vram_pa.as_u64()
        );
    } else {
        uprintln!("[fb-drv] Note: etc/ramfb not detected on fw_cfg; operating in VRAM shm mode.");
    }
    Some(Box::new(ramfb))
}

fn main() -> usize {
    let _ = quark_rt::syscall::sys_apply_profile_cap();
    uprintln!("=======================================================");
    uprintln!("[fb-drv] Starting User-Space Framebuffer Driver (DDI)...");
    uprintln!("=======================================================");

    // Request 2 MiB contiguous Write-Combining DMA mapped via `HUGE_2M | WRITE_COMBINE`, falling back cleanly if fragmented.
    let vram_buf = match alloc_dma_2mb_wc()
        .or_else(|_| DmaBuffer::alloc_with_flags(FB_PAGES * 4096, 4096, AreaFlags::WRITE_COMBINE))
    {
        Ok(buf) => buf,
        Err(e) => {
            uprintln!("[fb-drv] Failed to allocate VRAM DMA buffer: {:?}", e);
            return 1;
        }
    };
    if vram_buf.size() >= PAGE_SIZE_2M {
        uprintln!(
            "[fb-drv] VRAM DMA allocated with HUGE_2M ({} bytes, PA={:#x}, VA={:#x})",
            vram_buf.size(),
            vram_buf.paddr().as_u64(),
            vram_buf.vaddr().0
        );
    }

    let mut gpu_irq: Option<u32> = None;
    let backend: Box<dyn DisplayBackend> = if let Ok(gpu_dev) = find_device(DeviceKind::VirtioGpu, 0) {
        let irq_opt = (gpu_dev.irq != 0).then_some(gpu_dev.irq);
        match VirtioGpuBackend::try_init(
            PhysAddr(gpu_dev.mmio_base),
            gpu_dev.mmio_size as usize,
            irq_opt,
            vram_buf,
        ) {
            Ok(gpu) => {
                gpu_irq = irq_opt;
                uprintln!(
                    "[fb-drv] Initialized VirtIO-GPU backend @ {:#x} (16-slot VirtQueue, virgl={}, irq={:?})",
                    gpu_dev.mmio_base,
                    gpu.supports_3d(),
                    gpu_irq
                );
                Box::new(gpu)
            }
            Err(returned_buf) => {
                let Some(b) = init_ramfb_backend(returned_buf) else { return 1; };
                b
            }
        }
    } else {
        let Some(b) = init_ramfb_backend(vram_buf) else { return 1; };
        b
    };

    // SAFETY: Initialized exclusively on main thread before driver registration/thread spawn.
    unsafe {
        GLOBAL_HW = Some(FbHardware {
            backend,
            ring_va: 0,
            cmd3d_shm_va: 0,
            frame_count: 0,
            cmd3d_count: 0,
        });
    }

    let driver = Driver::new("fb", SERVICE_FB, None);
    let _ = driver.register();
    if let Some(irq) = gpu_irq {
        if subscribe_irq(irq).is_ok() {
            GPU_IRQ_LOOP_ACTIVE.store(true, Ordering::Release);
            uprintln!("[fb-drv] Subscribed VirtIO-GPU IRQ {} for async completion fence.", irq);
        }
    }
    uprintln!("[fb-drv] Registered service 'fb' (ID {}) via DDI/NS.", SERVICE_FB);

    driver.run_loop(|event, abox| match event {
        DriverEvent::Interrupt(irq) => {
            let mmio_va = GPU_MMIO_VA.load(Ordering::Acquire);
            if mmio_va != 0 {
                // SAFETY: `mmio_va` points to mapped VirtIO-GPU MMIO page (`INT_STATUS`/`INT_ACK`).
                unsafe {
                    let istat = read_volatile((mmio_va + 0x060) as *const u32);
                    if istat != 0 {
                        write_volatile((mmio_va + 0x064) as *mut u32, istat);
                    }
                }
            }
            let _ = ack_irq(irq);
            GPU_IRQ_SEQ.fetch_add(1, Ordering::Release);
            let _ = sys_futex_wake(&GPU_IRQ_SEQ, usize::MAX);
            Ok(())
        }
        DriverEvent::IpcRequest(call) => handle_ipc_request(call, abox),
    });
}

quark_rt::entry!(main);
