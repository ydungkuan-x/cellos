//! QuarkOS User-Space Input Driver (`input-drv`).
//!
//! Isolated hardware driver executing strictly in User Mode via QuarkOS DDI:
//! - Discovers VirtIO MMIO slots, UART fallback MMIO, and IRQ numbers via `SYS_SYSINFO_GET`
//! - Maps MMIO regions (`MmioMap`) and allocates DMA VirtQueues (`DmaAlloc`)
//! - Subscribes to hardware IRQs (`IrqSubscribe`) and acknowledges handled lines (`IrqAck`)
//! - Registers `"input"` (`SERVICE_INPUT`) with Naming Service & Device Manager
//! - Translates VirtIO evdev / UART RX events and forwards them to `servers/display` over IPC.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::VecDeque;
use core::ptr::{read_volatile, write_volatile};
use quark_abi::ddi::DeviceKind;
use quark_abi::types::{PhysAddr, VirtAddr};
use quark_abi::Errno;
use quark_drv::{
    ack_irq, alloc_dma_buffer, find_device, map_mmio_range, query_sysinfo, subscribe_irq, Driver,
    DriverEvent,
};
use quark_ipc::client::Phone;
use quark_ipc::protocol::{
    CONSOLE_GETC, DISPLAY_PUSH_INPUT, INPUT_EV_ABS, INPUT_EV_BTN, INPUT_EV_CHAR, INPUT_EV_KEY,
    INPUT_EV_REL, INPUT_POLL_EVENT, INPUT_REGISTER_LISTENER, SERVICE_DISPLAY, SERVICE_INPUT,
    SERVICE_UART,
};
use quark_ipc::server::Answerbox;
use quark_rt::uprintln;

const VIRTIO_MAGIC: u32 = 0x7472_6976;
const VIRTIO_ID_INPUT: u32 = 18;

const VIRTIO_MMIO_MAGIC_VALUE: usize = 0x000;
const VIRTIO_MMIO_VERSION: usize = 0x004;
const VIRTIO_MMIO_DEVICE_ID: usize = 0x008;
const VIRTIO_MMIO_DRIVER_FEATURES: usize = 0x020;
const VIRTIO_MMIO_DRIVER_FEATURES_SEL: usize = 0x024;
const VIRTIO_MMIO_GUEST_PAGE_SIZE: usize = 0x028;
const VIRTIO_MMIO_QUEUE_SEL: usize = 0x030;
const VIRTIO_MMIO_QUEUE_NUM_MAX: usize = 0x034;
const VIRTIO_MMIO_QUEUE_NUM: usize = 0x038;
const VIRTIO_MMIO_QUEUE_ALIGN: usize = 0x03c;
const VIRTIO_MMIO_QUEUE_PFN: usize = 0x040;
const VIRTIO_MMIO_QUEUE_READY: usize = 0x044;
const VIRTIO_MMIO_QUEUE_NOTIFY: usize = 0x050;
const VIRTIO_MMIO_INT_STATUS: usize = 0x060;
const VIRTIO_MMIO_INT_ACK: usize = 0x064;
const VIRTIO_MMIO_STATUS: usize = 0x070;
const VIRTIO_MMIO_QUEUE_DESC_LOW: usize = 0x080;
const VIRTIO_MMIO_QUEUE_DESC_HIGH: usize = 0x084;
const VIRTIO_MMIO_QUEUE_AVAIL_LOW: usize = 0x090;
const VIRTIO_MMIO_QUEUE_AVAIL_HIGH: usize = 0x094;
const VIRTIO_MMIO_QUEUE_USED_LOW: usize = 0x0a0;
const VIRTIO_MMIO_QUEUE_USED_HIGH: usize = 0x0a4;

const QUEUE_SIZE: usize = 16;
const VRING_DESC_F_WRITE: u16 = 2;

#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
struct VRingDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C, align(2))]
#[derive(Clone, Copy)]
struct VRingAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VRingUsedElem {
    id: u32,
    len: u32,
}

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct VRingUsed {
    flags: u16,
    idx: u16,
    ring: [VRingUsedElem; QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioInputEvent {
    event_type: u16,
    code: u16,
    value: u32,
}

#[repr(C, align(4096))]
struct VirtQueueDmaMem {
    ring_bytes: [u8; 8192],
    event_bufs: [VirtioInputEvent; QUEUE_SIZE],
}

#[derive(Clone, Copy)]
struct DecodedEvent {
    kind: usize,
    code: usize,
    value: usize,
}

struct VirtioInputSlot {
    mmio_va: usize,
    dma_va: *mut VirtQueueDmaMem,
    last_used_idx: u16,
    active: bool,
}

struct InputDriverState {
    slots: [VirtioInputSlot; 4],
    slot_count: usize,
    uart_phone: Option<Phone>,
    shift_down: bool,
    display_phone: Option<Phone>,
    pending_events: VecDeque<DecodedEvent>,
}

impl InputDriverState {
    fn new() -> Self {
        const EMPTY_SLOT: VirtioInputSlot = VirtioInputSlot {
            mmio_va: 0,
            dma_va: core::ptr::null_mut(),
            last_used_idx: 0,
            active: false,
        };
        Self {
            slots: [EMPTY_SLOT; 4],
            slot_count: 0,
            uart_phone: None,
            shift_down: false,
            display_phone: None,
            pending_events: VecDeque::new(),
        }
    }

    unsafe fn bind_virtio_slot(&mut self, slot_idx: usize, phys: u64, irq: u32, found: &mut usize) {
        if *found >= 4 {
            return;
        }
        let page_offset = (phys & 0xFFF) as usize;
        let Ok(va_ptr) = map_mmio_range(PhysAddr(phys & !0xFFF), VirtAddr(0), 1) else {
            return;
        };
        let base = va_ptr as usize + page_offset;
        let magic = read_volatile((base + VIRTIO_MMIO_MAGIC_VALUE) as *const u32);
        if magic != VIRTIO_MAGIC {
            return;
        }
        let dev_id = read_volatile((base + VIRTIO_MMIO_DEVICE_ID) as *const u32);
        if dev_id != VIRTIO_ID_INPUT {
            return;
        }

        let ver = read_volatile((base + VIRTIO_MMIO_VERSION) as *const u32);
        let Ok((dma_ptr, dma_pa)) = alloc_dma_buffer(3) else {
            return;
        };
        let dma = dma_ptr as *mut VirtQueueDmaMem;

        write_volatile((base + VIRTIO_MMIO_STATUS) as *mut u32, 0);
        write_volatile((base + VIRTIO_MMIO_STATUS) as *mut u32, 1 | 2);
        if ver >= 2 {
            write_volatile((base + VIRTIO_MMIO_DRIVER_FEATURES_SEL) as *mut u32, 0);
            write_volatile((base + VIRTIO_MMIO_DRIVER_FEATURES) as *mut u32, 0);
            write_volatile((base + VIRTIO_MMIO_STATUS) as *mut u32, 1 | 2 | 8);
        } else {
            write_volatile((base + VIRTIO_MMIO_GUEST_PAGE_SIZE) as *mut u32, 4096);
        }

        write_volatile((base + VIRTIO_MMIO_QUEUE_SEL) as *mut u32, 0);
        if read_volatile((base + VIRTIO_MMIO_QUEUE_NUM_MAX) as *const u32) < QUEUE_SIZE as u32 {
            return;
        }
        write_volatile((base + VIRTIO_MMIO_QUEUE_NUM) as *mut u32, QUEUE_SIZE as u32);

        let ring_va = (*dma).ring_bytes.as_mut_ptr();
        let descs = ring_va as *mut VRingDesc;
        let avail = ring_va.add(256) as *mut VRingAvail;
        let used = ring_va.add(4096) as *mut VRingUsed;
        let bufs_pa = dma_pa.as_u64() + 8192;

        for d in 0..QUEUE_SIZE {
            (*descs.add(d)).addr = bufs_pa + (d * core::mem::size_of::<VirtioInputEvent>()) as u64;
            (*descs.add(d)).len = core::mem::size_of::<VirtioInputEvent>() as u32;
            (*descs.add(d)).flags = VRING_DESC_F_WRITE;
            (*descs.add(d)).next = 0;
            (*avail).ring[d] = d as u16;
        }
        (*avail).flags = 0;
        (*avail).idx = QUEUE_SIZE as u16;
        (*used).flags = 0;
        (*used).idx = 0;

        let desc_pa = dma_pa.as_u64();
        let avail_pa = dma_pa.as_u64() + 256;
        let used_pa = dma_pa.as_u64() + 4096;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

        if ver >= 2 {
            write_volatile((base + VIRTIO_MMIO_QUEUE_DESC_LOW) as *mut u32, desc_pa as u32);
            write_volatile((base + VIRTIO_MMIO_QUEUE_DESC_HIGH) as *mut u32, (desc_pa >> 32) as u32);
            write_volatile((base + VIRTIO_MMIO_QUEUE_AVAIL_LOW) as *mut u32, avail_pa as u32);
            write_volatile((base + VIRTIO_MMIO_QUEUE_AVAIL_HIGH) as *mut u32, (avail_pa >> 32) as u32);
            write_volatile((base + VIRTIO_MMIO_QUEUE_USED_LOW) as *mut u32, used_pa as u32);
            write_volatile((base + VIRTIO_MMIO_QUEUE_USED_HIGH) as *mut u32, (used_pa >> 32) as u32);
            write_volatile((base + VIRTIO_MMIO_QUEUE_READY) as *mut u32, 1);
        } else {
            write_volatile((base + VIRTIO_MMIO_GUEST_PAGE_SIZE) as *mut u32, 4096);
            write_volatile((base + VIRTIO_MMIO_QUEUE_ALIGN) as *mut u32, 4096);
            write_volatile((base + VIRTIO_MMIO_QUEUE_PFN) as *mut u32, (desc_pa >> 12) as u32);
        }

        write_volatile(
            (base + VIRTIO_MMIO_STATUS) as *mut u32,
            if ver >= 2 { 1 | 2 | 4 | 8 } else { 1 | 2 | 4 },
        );
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        write_volatile((base + VIRTIO_MMIO_QUEUE_NOTIFY) as *mut u32, 0);

        let _ = subscribe_irq(irq);
        self.slots[*found] = VirtioInputSlot {
            mmio_va: base,
            dma_va: dma,
            last_used_idx: 0,
            active: true,
        };
        *found += 1;
        uprintln!("[input-drv] Bound VirtIO-input slot #{} (PA={:#x}, IRQ={})", slot_idx, phys, irq);
    }

    unsafe fn probe_virtio_devices(&mut self) {
        let mut found = 0usize;
        let mut discovered_any = false;
        for idx in 0..64 {
            match find_device(DeviceKind::VirtioInput, idx) {
                Ok(dev) => {
                    discovered_any = true;
                    self.bind_virtio_slot(idx, dev.mmio_base, dev.irq, &mut found);
                }
                Err(_) => break,
            }
        }
        if !discovered_any {
            let mmio_base = query_sysinfo("hw.virtio.mmio_base").unwrap_or(0x0a00_0000);
            let step = query_sysinfo("hw.virtio.mmio_step").unwrap_or(0x200);
            let count = query_sysinfo("hw.virtio.mmio_count").unwrap_or(32);
            let irq_base = query_sysinfo("hw.virtio.irq_base").unwrap_or(48) as u32;
            for i in 0..(count as usize) {
                if found >= 4 {
                    break;
                }
                self.bind_virtio_slot(i, mmio_base + (i as u64) * step, irq_base + i as u32, &mut found);
            }
        }
        self.slot_count = found;
    }

    fn emit(&mut self, ev: DecodedEvent) {
        if self.display_phone.is_none() {
            self.display_phone = Phone::connect_to_service(SERVICE_DISPLAY).ok();
        }
        if let Some(disp) = &self.display_phone {
            let _ = disp.call_notify(DISPLAY_PUSH_INPUT, ev.kind, ev.code, ev.value, 0);
        } else if self.pending_events.len() < 64 {
            self.pending_events.push_back(ev);
        }
    }

    unsafe fn drain_virtio(&mut self) {
        let mut emitted = [DecodedEvent { kind: 0, code: 0, value: 0 }; 32];
        let mut emit_cnt = 0usize;

        for s in 0..self.slot_count {
            let slot = &mut self.slots[s];
            if !slot.active {
                continue;
            }
            let istatus = read_volatile((slot.mmio_va + VIRTIO_MMIO_INT_STATUS) as *const u32);
            if istatus != 0 {
                write_volatile((slot.mmio_va + VIRTIO_MMIO_INT_ACK) as *mut u32, istatus);
            }

            let ring_va = (*slot.dma_va).ring_bytes.as_mut_ptr();
            let avail = ring_va.add(256) as *mut VRingAvail;
            let used = ring_va.add(4096) as *mut VRingUsed;
            let cur_used = read_volatile(&(*used).idx);
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            let mut replenished = false;

            while slot.last_used_idx != cur_used {
                let idx = (slot.last_used_idx % QUEUE_SIZE as u16) as usize;
                let desc_id = read_volatile(&(*used).ring[idx].id) as usize;
                if desc_id < QUEUE_SIZE {
                    let ev = read_volatile(&(*slot.dma_va).event_bufs[desc_id]);
                    match ev.event_type {
                        1 => {
                            if ev.code == 42 || ev.code == 54 {
                                self.shift_down = ev.value != 0;
                            } else if ev.code == 272 || ev.code == 273 || ev.code == 274 {
                                if emit_cnt < 32 {
                                    emitted[emit_cnt] = DecodedEvent {
                                        kind: INPUT_EV_BTN,
                                        code: ev.code as usize,
                                        value: ev.value as usize,
                                    };
                                    emit_cnt += 1;
                                }
                            } else if (ev.value == 1 || ev.value == 2) && emit_cnt < 32 {
                                let ch = evdev_to_char(ev.code, self.shift_down).map(|c| c as usize).unwrap_or(0);
                                emitted[emit_cnt] = DecodedEvent {
                                    kind: if ch != 0 { INPUT_EV_CHAR } else { INPUT_EV_KEY },
                                    code: ev.code as usize,
                                    value: ch,
                                };
                                emit_cnt += 1;
                            }
                        }
                        2 if emit_cnt < 32 => {
                            emitted[emit_cnt] = DecodedEvent {
                                kind: INPUT_EV_REL,
                                code: ev.code as usize,
                                value: ev.value as usize,
                            };
                            emit_cnt += 1;
                        }
                        3 if emit_cnt < 32 => {
                            emitted[emit_cnt] = DecodedEvent {
                                kind: INPUT_EV_ABS,
                                code: ev.code as usize,
                                value: ev.value as usize,
                            };
                            emit_cnt += 1;
                        }
                        _ => {}
                    }
                    let a_idx = ((*avail).idx % QUEUE_SIZE as u16) as usize;
                    (*avail).ring[a_idx] = desc_id as u16;
                    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                    (*avail).idx = (*avail).idx.wrapping_add(1);
                    replenished = true;
                }
                slot.last_used_idx = slot.last_used_idx.wrapping_add(1);
            }
            if replenished {
                write_volatile((slot.mmio_va + VIRTIO_MMIO_QUEUE_NOTIFY) as *mut u32, 0);
            }
        }

        for item in &emitted[..emit_cnt] {
            self.emit(*item);
        }
    }

    fn poll_uart_console(&mut self) {
        if self.uart_phone.is_none() {
            self.uart_phone = Phone::connect_to_service(SERVICE_UART).ok();
        }
        let mut polled = [0usize; 8];
        let mut count = 0usize;
        if let Some(uart) = &self.uart_phone {
            for _ in 0..8 {
                match uart.call_sync(CONSOLE_GETC, 0, 0, 0, 0) {
                    Ok(ans) if ans.retval == Errno::EOk && ans.args[0] != 0 => {
                        polled[count] = ans.args[0] & 0xFF;
                        count += 1;
                    }
                    _ => break,
                }
            }
        }
        for &ch in &polled[..count] {
            self.emit(DecodedEvent {
                kind: INPUT_EV_CHAR,
                code: 0,
                value: ch,
            });
        }
    }
}

fn evdev_to_char(code: u16, shift: bool) -> Option<char> {
    match code {
        2 => Some(if shift { '!' } else { '1' }),
        3 => Some(if shift { '@' } else { '2' }),
        4 => Some(if shift { '#' } else { '3' }),
        5 => Some(if shift { '$' } else { '4' }),
        6 => Some(if shift { '%' } else { '5' }),
        7 => Some(if shift { '^' } else { '6' }),
        8 => Some(if shift { '&' } else { '7' }),
        9 => Some(if shift { '*' } else { '8' }),
        10 => Some(if shift { '(' } else { '9' }),
        11 => Some(if shift { ')' } else { '0' }),
        12 => Some(if shift { '_' } else { '-' }),
        13 => Some(if shift { '+' } else { '=' }),
        14 => Some('\x08'),
        15 => Some('\t'),
        16 => Some(if shift { 'Q' } else { 'q' }),
        17 => Some(if shift { 'W' } else { 'w' }),
        18 => Some(if shift { 'E' } else { 'e' }),
        19 => Some(if shift { 'R' } else { 'r' }),
        20 => Some(if shift { 'T' } else { 't' }),
        21 => Some(if shift { 'Y' } else { 'y' }),
        22 => Some(if shift { 'U' } else { 'u' }),
        23 => Some(if shift { 'I' } else { 'i' }),
        24 => Some(if shift { 'O' } else { 'o' }),
        25 => Some(if shift { 'P' } else { 'p' }),
        28 => Some('\n'),
        30 => Some(if shift { 'A' } else { 'a' }),
        31 => Some(if shift { 'S' } else { 's' }),
        32 => Some(if shift { 'D' } else { 'd' }),
        33 => Some(if shift { 'F' } else { 'f' }),
        34 => Some(if shift { 'G' } else { 'g' }),
        35 => Some(if shift { 'H' } else { 'h' }),
        36 => Some(if shift { 'J' } else { 'j' }),
        37 => Some(if shift { 'K' } else { 'k' }),
        38 => Some(if shift { 'L' } else { 'l' }),
        44 => Some(if shift { 'Z' } else { 'z' }),
        45 => Some(if shift { 'X' } else { 'x' }),
        46 => Some(if shift { 'C' } else { 'c' }),
        47 => Some(if shift { 'V' } else { 'v' }),
        48 => Some(if shift { 'B' } else { 'b' }),
        49 => Some(if shift { 'N' } else { 'n' }),
        50 => Some(if shift { 'M' } else { 'm' }),
        51 => Some(if shift { '<' } else { ',' }),
        52 => Some(if shift { '>' } else { '.' }),
        53 => Some(if shift { '?' } else { '/' }),
        55 => Some('*'),
        57 => Some(' '),
        71 => Some('7'), 72 => Some('8'), 73 => Some('9'), 74 => Some('-'),
        75 => Some('4'), 76 => Some('5'), 77 => Some('6'), 78 => Some('+'),
        79 => Some('1'), 80 => Some('2'), 81 => Some('3'), 82 => Some('0'),
        83 => Some('.'), 98 => Some('/'),
        _ => None,
    }
}

fn handle_ipc(state: &mut InputDriverState, call: &quark_ipc::server::IpcCallItem, abox: &Answerbox) -> Result<(), Errno> {
    match call.method {
        INPUT_REGISTER_LISTENER => {
            abox.answer_ok(call.call_id, state.slot_count, 0);
            if !state.pending_events.is_empty() {
                if let Ok(phone) = Phone::connect_to_service(SERVICE_DISPLAY) {
                    state.display_phone = Some(phone);
                    while let Some(ev) = state.pending_events.pop_front() {
                        state.emit(ev);
                    }
                }
            }
            Ok(())
        }
        INPUT_POLL_EVENT => {
            // SAFETY: Drains VirtIO queues and polls UART console via IPC without duplicating UART MMIO/IRQ.
            unsafe {
                state.drain_virtio();
            }
            state.poll_uart_console();
            if let Some(ev) = state.pending_events.pop_front() {
                abox.answer(call.call_id, Errno::EOk, ev.kind, ev.code, ev.value, 0);
            } else {
                abox.answer_ok(call.call_id, 0, 0);
            }
            Ok(())
        }
        _ => {
            abox.answer_err(call.call_id, Errno::ENotSup);
            Err(Errno::ENotSup)
        }
    }
}

fn main() -> usize {
    let _ = quark_rt::syscall::sys_apply_profile_cap();
    uprintln!("=======================================================");
    uprintln!("[input-drv] Starting User-Space Input Driver (DDI)...");
    uprintln!("=======================================================");

    let mut state = InputDriverState::new();
    // SAFETY: Maps platform VirtIO MMIO devices discovered from `SysinfoDevice` via delegated caps.
    unsafe { state.probe_virtio_devices(); }
    state.uart_phone = Phone::connect_to_service(SERVICE_UART).ok();

    let driver = Driver::new("input", SERVICE_INPUT, None);
    let _ = driver.register();
    uprintln!("[input-drv] Registered service 'input' (ID {}) via DDI/NS.", SERVICE_INPUT);

    driver.run_loop(|event, abox| match event {
        DriverEvent::Interrupt(irq) => {
            // SAFETY: Hardware registers mapped via DDI MMIO.
            unsafe {
                state.drain_virtio();
            }
            let _ = ack_irq(irq);
            Ok(())
        }
        DriverEvent::IpcRequest(call) => handle_ipc(&mut state, call, abox),
    });
}

quark_rt::entry!(main);
