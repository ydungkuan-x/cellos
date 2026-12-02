//! QuarkOS User-Space VirtIO-Blk Storage Driver (`blk-drv`).
//!
//! Hardware block driver running strictly in User Mode via QuarkOS DDI:
//! - Discovers `DeviceKind::VirtioBlk` (VirtIO device ID = 2) via `SysinfoGetData`
//! - Maps MMIO registers (`MmioMap`) and negotiates VirtIO MMIO v1/v2 `requestq`
//! - Pins client-shared data buffers via `DmaPin` (`CapType::DmaPin`) into scatter-gather descriptors
//! - Completes 512-byte sector I/O asynchronously via IRQ + `SYS_FUTEX_WAIT`/`WAKE`, then `DmaUnpin`
//! - Registers `SERVICE_BLK` with Naming Service (`ns`) and Device Manager (`devman`).

#![no_std]
#![no_main]

use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicUsize, Ordering};
use quark_abi::ddi::{DeviceKind, DmaSgEntry};
use quark_abi::ipc::{IPC_M_SHARE_IN, IPC_M_SHARE_OUT};
use quark_abi::types::{PhysAddr, VirtAddr};
use quark_abi::{AreaFlags, Errno, CAP_NIL};
use quark_drv::{
    ack_irq, find_device, io_mb, subscribe_irq, DmaBuffer, Driver, DriverEvent, MmioRegion,
};
use quark_ipc::protocol::{
    BLK_GET_INFO, BLK_GET_SHM, BLK_READ_SECTOR, BLK_WRITE_SECTOR, SERVICE_BLK,
};
use quark_ipc::server::Answerbox;
use quark_rt::syscall::{
    sys_as_area_create, sys_dma_pin_pinned, sys_dma_unpin, sys_futex_wait, sys_futex_wake,
    sys_ipc_share_out_for_call, sys_thread_yield,
};
use quark_rt::uprintln;

const VIRTIO_MAGIC: u32 = 0x7472_6976;
const VIRTIO_ID_BLK: u32 = 2;
const SECTOR_SIZE: usize = 512;
const BLK_SHM_BYTES: usize = 64 * 1024;
const BLK_QUEUE_SIZE: usize = 16;

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioBlkReqHdr {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
struct BlkDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C, align(2))]
struct BlkAvail {
    flags: u16,
    idx: u16,
    ring: [u16; BLK_QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BlkUsedElem {
    id: u32,
    len: u32,
}

#[repr(C, align(4))]
struct BlkUsed {
    flags: u16,
    idx: u16,
    ring: [BlkUsedElem; BLK_QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C, align(4096))]
struct VirtioBlkQueuePage {
    descs: [BlkDesc; BLK_QUEUE_SIZE],
    avail: BlkAvail,
    _pad: [u8; 4096 - 256 - 38],
    used: BlkUsed,
    req_hdr: VirtioBlkReqHdr,
    status: u8,
    _tail: [u8; 15],
}

const _: () = assert!(core::mem::offset_of!(VirtioBlkQueuePage, avail) == 256);
const _: () = assert!(core::mem::offset_of!(VirtioBlkQueuePage, used) == 4096);
const _: () = assert!(core::mem::size_of::<VirtioBlkQueuePage>() <= 2 * 4096);

static BLK_MMIO_VA: AtomicUsize = AtomicUsize::new(0);
static BLK_IRQ_SEQ: AtomicU32 = AtomicU32::new(0);
static BLK_IRQ_LOOP_ACTIVE: AtomicBool = AtomicBool::new(false);

struct VirtioBlkState {
    mmio: MmioRegion,
    reg_off: usize,
    vq_dma: DmaBuffer,
    shm_va: usize,
    capacity_sectors: u64,
    irq: Option<u32>,
    avail_idx: u16,
    last_used: u16,
}

static mut BLK_STATE: Option<VirtioBlkState> = None;

impl VirtioBlkState {
    #[inline]
    fn reg_ptr(&self) -> *mut u8 {
        // SAFETY: `reg_off` is within the page-aligned `MmioRegion` window.
        unsafe { self.mmio.as_mut_ptr().add(self.reg_off) }
    }

    fn try_init(mmio_base: PhysAddr, mmio_size: usize, irq: Option<u32>) -> Result<Self, Errno> {
        let page_base = PhysAddr(mmio_base.0 & !0xFFF);
        let reg_off = (mmio_base.0 & 0xFFF) as usize;
        let map_bytes = (reg_off + mmio_size.max(0x200) + 0xFFF) & !0xFFF;
        let mmio = MmioRegion::map(page_base, VirtAddr(0), map_bytes)?;
        // SAFETY: Validated sub-page MMIO register window mapped by DDI.
        let base = unsafe { mmio.as_ptr().add(reg_off) };
        let (magic, version, dev_id) = unsafe {
            (
                read_volatile(base as *const u32),
                read_volatile(base.add(0x004) as *const u32),
                read_volatile(base.add(0x008) as *const u32),
            )
        };
        if magic != VIRTIO_MAGIC || dev_id != VIRTIO_ID_BLK {
            return Err(Errno::ENoEnt);
        }

        let cap_lo = unsafe { read_volatile(base.add(0x100) as *const u32) };
        let cap_hi = unsafe { read_volatile(base.add(0x104) as *const u32) };
        let capacity_sectors = ((cap_hi as u64) << 32) | (cap_lo as u64);

        let mut vq_dma = DmaBuffer::alloc(2)?;
        vq_dma.as_mut_slice().fill(0);

        // SAFETY: Negotiate VirtIO MMIO v1/v2 `requestq` (queue 0, 16 descriptors).
        unsafe {
            let m = mmio.as_mut_ptr().add(reg_off);
            write_volatile(m.add(0x070) as *mut u32, 0); // Reset
            io_mb();
            write_volatile(m.add(0x070) as *mut u32, 1); // ACKNOWLEDGE
            write_volatile(m.add(0x070) as *mut u32, 1 | 2); // DRIVER
            if version >= 2 {
                write_volatile(m.add(0x014) as *mut u32, 0);
                let _feat0 = read_volatile(m.add(0x010) as *const u32);
                write_volatile(m.add(0x024) as *mut u32, 0);
                write_volatile(m.add(0x020) as *mut u32, 0);
                write_volatile(m.add(0x024) as *mut u32, 1);
                write_volatile(m.add(0x020) as *mut u32, 1); // VIRTIO_F_VERSION_1
                write_volatile(m.add(0x070) as *mut u32, 1 | 2 | 8); // FEATURES_OK
                if (read_volatile(m.add(0x070) as *const u32) & 8) == 0 {
                    write_volatile(m.add(0x070) as *mut u32, 0);
                    return Err(Errno::EIo);
                }
            } else {
                let _feat = read_volatile(m.add(0x010) as *const u32);
                write_volatile(m.add(0x020) as *mut u32, 0);
                write_volatile(m.add(0x028) as *mut u32, 4096); // GUEST_PAGE_SIZE
            }

            write_volatile(m.add(0x030) as *mut u32, 0); // Queue 0
            let qmax = read_volatile(m.add(0x034) as *const u32);
            if qmax < BLK_QUEUE_SIZE as u32 {
                write_volatile(m.add(0x070) as *mut u32, 0);
                return Err(Errno::EIo);
            }
            write_volatile(m.add(0x038) as *mut u32, BLK_QUEUE_SIZE as u32);
            if version == 1 {
                write_volatile(m.add(0x03c) as *mut u32, 4096);
                write_volatile(m.add(0x040) as *mut u32, (vq_dma.paddr().as_u64() >> 12) as u32);
            } else {
                let pa = vq_dma.paddr().as_u64();
                let desc_pa = pa;
                let avail_pa = pa + 256;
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

        let shm_va = sys_as_area_create(
            VirtAddr(0),
            BLK_SHM_BYTES,
            AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
        )?;

        BLK_MMIO_VA.store(base as usize, Ordering::Release);
        Ok(Self {
            mmio,
            reg_off,
            vq_dma,
            shm_va: shm_va.0,
            capacity_sectors,
            irq,
            avail_idx: 0,
            last_used: 0,
        })
    }

    fn wait_used_async(&mut self) -> bool {
        let q_va = self.vq_dma.as_ptr() as *const VirtioBlkQueuePage;
        for _ in 0..4096 {
            // SAFETY: Validated DMA queue page `used.idx` read.
            let cur_used = unsafe { read_volatile(addr_of!((*q_va).used.idx)) };
            if cur_used != self.last_used {
                self.last_used = cur_used;
                return true;
            }
            if self.irq.is_some() && BLK_IRQ_LOOP_ACTIVE.load(Ordering::Acquire) {
                let seq = BLK_IRQ_SEQ.load(Ordering::Acquire);
                let cur_used2 = unsafe { read_volatile(addr_of!((*q_va).used.idx)) };
                if cur_used2 != self.last_used {
                    self.last_used = cur_used2;
                    return true;
                }
                let _ = sys_futex_wait(&BLK_IRQ_SEQ, seq, 5_000_000);
            } else {
                // SAFETY: Polling fallback prior to driver event loop start.
                unsafe {
                    let m = self.reg_ptr();
                    let istat = read_volatile(m.add(0x060) as *const u32);
                    if istat != 0 {
                        write_volatile(m.add(0x064) as *mut u32, istat);
                    }
                }
                sys_thread_yield();
            }
        }
        false
    }

    fn transfer_sectors(&mut self, lba: u64, sector_count: usize, shm_offset: usize, write: bool) -> Result<usize, Errno> {
        if sector_count == 0 || sector_count > 16 {
            return Err(Errno::EInval);
        }
        if lba.saturating_add(sector_count as u64) > self.capacity_sectors {
            return Err(Errno::EInval);
        }
        let bytes = sector_count * SECTOR_SIZE;
        if shm_offset.checked_add(bytes).map_or(true, |end| end > BLK_SHM_BYTES) {
            return Err(Errno::EInval);
        }

        // Pin SHM pages with CapType::DmaPin and obtain scatter-gather physical addresses.
        let data_va = self.shm_va + shm_offset;
        let mut sg = [DmaSgEntry::default(); 8];
        let (sg_count, pin_cap) = sys_dma_pin_pinned(CAP_NIL, data_va, bytes, &mut sg)?;
        if sg_count == 0 || sg_count > sg.len() {
            if pin_cap != CAP_NIL {
                let _ = sys_dma_unpin(pin_cap);
            }
            return Err(Errno::EIo);
        }

        let q_pa = self.vq_dma.paddr().as_u64();
        let q_va = self.vq_dma.as_mut_ptr() as *mut VirtioBlkQueuePage;

        // SAFETY: Populating single inflight descriptor chain (`hdr -> sg[..] -> status`).
        unsafe {
            let hdr_ptr = addr_of_mut!((*q_va).req_hdr);
            let status_ptr = addr_of_mut!((*q_va).status);
            let hdr_pa = q_pa + (hdr_ptr as usize - q_va as usize) as u64;
            let status_pa = q_pa + (status_ptr as usize - q_va as usize) as u64;

            write_volatile(
                hdr_ptr,
                VirtioBlkReqHdr {
                    req_type: if write { VIRTIO_BLK_T_OUT } else { VIRTIO_BLK_T_IN },
                    reserved: 0,
                    sector: lba,
                },
            );
            write_volatile(status_ptr, 0xFF);

            (*q_va).descs[0] = BlkDesc {
                addr: hdr_pa,
                len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
                flags: VRING_DESC_F_NEXT,
                next: 1,
            };

            let data_flags = if write {
                VRING_DESC_F_NEXT
            } else {
                VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
            };
            let mut rem = bytes;
            let mut d_idx = 1usize;
            for entry in &sg[..sg_count] {
                let seg_len = rem.min(entry.len);
                rem -= seg_len;
                (*q_va).descs[d_idx] = BlkDesc {
                    addr: entry.phys_addr,
                    len: seg_len as u32,
                    flags: data_flags,
                    next: (d_idx + 1) as u16,
                };
                d_idx += 1;
            }
            (*q_va).descs[d_idx] = BlkDesc {
                addr: status_pa,
                len: 1,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            };

            let avail_slot = (self.avail_idx % BLK_QUEUE_SIZE as u16) as usize;
            (*q_va).avail.ring[avail_slot] = 0;
            io_mb();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            write_volatile(addr_of_mut!((*q_va).avail.idx), self.avail_idx);
            io_mb();
            write_volatile(self.reg_ptr().add(0x050) as *mut u32, 0);
        }

        let completed = self.wait_used_async();
        let status = unsafe { read_volatile(addr_of!((*q_va).status)) };
        fence(Ordering::Acquire);

        if pin_cap != CAP_NIL {
            let _ = sys_dma_unpin(pin_cap);
        }

        if completed && status == 0 {
            Ok(bytes)
        } else {
            Err(Errno::EIo)
        }
    }
}

fn handle_ipc(call: &quark_ipc::server::IpcCallItem, abox: &Answerbox) -> Result<(), Errno> {
    // SAFETY: Event loop handles IPC calls sequentially on driver main thread.
    let blk = unsafe { addr_of_mut!(BLK_STATE).as_mut().and_then(|o| o.as_mut()) };
    let Some(blk) = blk else {
        if !call.is_notification {
            abox.answer_err(call.call_id, Errno::ENoEnt);
        }
        return Err(Errno::ENoEnt);
    };

    match call.method {
        BLK_GET_INFO => {
            abox.answer(
                call.call_id,
                Errno::EOk,
                blk.capacity_sectors as usize,
                SECTOR_SIZE,
                BLK_SHM_BYTES,
                blk.irq.unwrap_or(0) as usize,
            );
            Ok(())
        }
        BLK_GET_SHM => {
            match sys_ipc_share_out_for_call(call.call_id, VirtAddr::new(blk.shm_va), BLK_SHM_BYTES) {
                Ok(tok) => {
                    abox.answer(call.call_id, Errno::EOk, tok, BLK_SHM_BYTES, SECTOR_SIZE, 0);
                    Ok(())
                }
                Err(e) => {
                    abox.answer_err(call.call_id, e);
                    Err(e)
                }
            }
        }
        BLK_READ_SECTOR | BLK_WRITE_SECTOR => {
            let lba = call.args[0] as u64;
            let count = call.args[1].max(1);
            let shm_off = call.args[2];
            let write = call.method == BLK_WRITE_SECTOR;
            match blk.transfer_sectors(lba, count, shm_off, write) {
                Ok(bytes) => {
                    abox.answer(call.call_id, Errno::EOk, bytes, lba as usize, 0, 0);
                    Ok(())
                }
                Err(e) => {
                    abox.answer_err(call.call_id, e);
                    Err(e)
                }
            }
        }
        IPC_M_SHARE_IN | IPC_M_SHARE_OUT => {
            if !call.is_notification {
                abox.answer_ok(call.call_id, 0, 0);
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

fn main() -> usize {
    uprintln!("=======================================================");
    uprintln!("[blk-drv] Starting User-Space VirtIO-Blk Driver (DDI)...");
    uprintln!("=======================================================");

    let Ok(blk_dev) = find_device(DeviceKind::VirtioBlk, 0) else {
        uprintln!("[blk-drv] No VirtIO-Blk device detected; exiting cleanly.");
        return 0;
    };
    let irq_opt = (blk_dev.irq != 0).then_some(blk_dev.irq);

    let blk = match VirtioBlkState::try_init(
        PhysAddr(blk_dev.mmio_base),
        blk_dev.mmio_size as usize,
        irq_opt,
    ) {
        Ok(b) => b,
        Err(e) => {
            uprintln!("[blk-drv] Failed to initialize VirtIO-Blk @ {:#x}: {:?}", blk_dev.mmio_base, e);
            return 1;
        }
    };

    uprintln!(
        "[blk-drv] Initialized VirtIO-Blk @ {:#x} (capacity={} sectors / {} KB, irq={:?})",
        blk_dev.mmio_base,
        blk.capacity_sectors,
        (blk.capacity_sectors * (SECTOR_SIZE as u64)) / 1024,
        blk.irq
    );

    // SAFETY: Single-threaded initialization prior to entering `run_loop`.
    unsafe {
        BLK_STATE = Some(blk);
    }

    let driver = Driver::new("blk", SERVICE_BLK, None);
    let _ = driver.register();
    if let Some(irq) = irq_opt {
        if subscribe_irq(irq).is_ok() {
            BLK_IRQ_LOOP_ACTIVE.store(true, Ordering::Release);
            uprintln!("[blk-drv] Subscribed VirtIO-Blk IRQ {} for async sector I/O.", irq);
        }
    }
    uprintln!("[blk-drv] Registered service 'blk' (ID {}) via DDI/NS.", SERVICE_BLK);

    driver.run_loop(|event, abox| match event {
        DriverEvent::Interrupt(irq) => {
            let mmio_va = BLK_MMIO_VA.load(Ordering::Acquire);
            if mmio_va != 0 {
                // SAFETY: Validated mapped VirtIO-Blk MMIO register page (`INT_STATUS`/`INT_ACK`).
                unsafe {
                    let istat = read_volatile((mmio_va + 0x060) as *const u32);
                    if istat != 0 {
                        write_volatile((mmio_va + 0x064) as *mut u32, istat);
                    }
                }
            }
            let _ = ack_irq(irq);
            BLK_IRQ_SEQ.fetch_add(1, Ordering::Release);
            let _ = sys_futex_wake(&BLK_IRQ_SEQ, usize::MAX);
            Ok(())
        }
        DriverEvent::IpcRequest(call) => handle_ipc(call, abox),
    });
}

quark_rt::entry!(main);
