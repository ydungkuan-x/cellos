//! Driver Lifecycle, Typed SysinfoDevice Discovery, Capability Lookup, and IRQ/IPC Event Loop.

use quark_abi::cap::{CapDesc, CapRights, CapType, CAP_NIL};
use quark_abi::ddi::{DeviceKind, SysinfoDevice};
use quark_abi::types::{CapHandle, PhysAddr};
use quark_abi::Errno;
use quark_ipc::client::Phone;
use quark_ipc::protocol::{DEVMAN_REGISTER_DRIVER, SERVICE_DEVMAN};
use quark_ipc::server::{Answerbox, IpcCallItem};
use quark_rt::syscall::{
    sys_cap_list, sys_sysinfo_find_device_by_compat, sys_sysinfo_get_device, sys_sysinfo_get_value,
};
use crate::irq::{ack_irq, subscribe_irq};

/// Queries a platform/hardware scalar property published by the kernel (`SYS_SYSINFO_GET`).
#[inline]
pub fn query_sysinfo(key: &str) -> Result<u64, Errno> {
    sys_sysinfo_get_value(key)
}

/// Discovers the `index`-th `SysinfoDevice` matching `kind` (`SysinfoGetData`).
#[inline]
pub fn find_device(kind: DeviceKind, index: usize) -> Result<SysinfoDevice, Errno> {
    sys_sysinfo_get_device(index, Some(kind))
}

/// Discovers the `index`-th `SysinfoDevice` matching compatible string (`SysinfoGetData`).
#[inline]
pub fn find_device_by_compat(compat: &str, index: usize) -> Result<SysinfoDevice, Errno> {
    sys_sysinfo_find_device_by_compat(index, compat)
}

/// Reads the `index`-th `SysinfoDevice` entry from the kernel device list.
#[inline]
pub fn get_device(index: usize) -> Result<SysinfoDevice, Errno> {
    sys_sysinfo_get_device(index, None)
}

/// Looks up the matching delegated `CapType::Mmio` handle in caller's `CapTable`.
pub fn find_mmio_cap(paddr: PhysAddr, size: usize) -> CapHandle {
    let mut caps = [CapDesc::default(); 64];
    let Ok(count) = sys_cap_list(&mut caps) else {
        return CAP_NIL;
    };
    let req_start = paddr.0;
    let Some(req_end) = req_start.checked_add(size as u64) else {
        return CAP_NIL;
    };
    for c in caps.iter().take(count.min(caps.len())) {
        if c.cap_type == CapType::Mmio && c.rights.contains(CapRights::MAP) {
            let cap_end = c.base_addr.saturating_add(c.size as u64);
            if req_start >= c.base_addr && req_end <= cap_end {
                return c.handle;
            }
        }
    }
    CAP_NIL
}

/// Looks up a delegated `CapType::Dma` handle covering `bytes` in caller's `CapTable`.
pub fn find_dma_cap(bytes: usize) -> CapHandle {
    let mut caps = [CapDesc::default(); 64];
    let Ok(count) = sys_cap_list(&mut caps) else {
        return CAP_NIL;
    };
    for c in caps.iter().take(count.min(caps.len())) {
        if c.cap_type == CapType::Dma
            && c.rights.contains(CapRights::MAP)
            && (c.size == 0 || bytes <= c.size)
        {
            return c.handle;
        }
    }
    CAP_NIL
}

/// Looks up a delegated `CapType::Irq` handle matching `irq` in caller's `CapTable`.
pub fn find_irq_cap(irq: u32) -> CapHandle {
    let mut caps = [CapDesc::default(); 64];
    let Ok(count) = sys_cap_list(&mut caps) else {
        return CAP_NIL;
    };
    for c in caps.iter().take(count.min(caps.len())) {
        if c.cap_type == CapType::Irq && c.rights.contains(CapRights::IRQ) && c.irq == irq {
            return c.handle;
        }
    }
    CAP_NIL
}

#[derive(Debug)]
pub enum DriverEvent<'a> {
    Interrupt(u32),
    IpcRequest(&'a IpcCallItem),
}

pub struct Driver {
    pub name: &'static str,
    pub service_id: usize,
    pub irq_num: Option<u32>,
}

impl Driver {
    pub const fn new(name: &'static str, service_id: usize, irq_num: Option<u32>) -> Self {
        Self { name, service_id, irq_num }
    }

    pub fn register(&self) -> Result<(), Errno> {
        let ns_phone = Phone::ns();
        let _ = ns_phone.register_service(self.service_id);

        if let Ok(devman_phone) = Phone::connect_to_service(SERVICE_DEVMAN) {
            let _ = devman_phone.call_sync(DEVMAN_REGISTER_DRIVER, self.service_id, 0, 0, 0);
        }

        if let Some(irq) = self.irq_num {
            subscribe_irq(irq)?;
        }

        Ok(())
    }

    pub fn run_loop<F>(&self, handler: F) -> !
    where
        F: FnMut(DriverEvent, &Answerbox) -> Result<(), Errno>,
    {
        self.run_loop_inner(handler, false)
    }

    /// Runs the blocking Answerbox loop and automatically unmasks each handled IRQ line.
    pub fn run_loop_auto_ack<F>(&self, handler: F) -> !
    where
        F: FnMut(DriverEvent, &Answerbox) -> Result<(), Errno>,
    {
        self.run_loop_inner(handler, true)
    }

    fn run_loop_inner<F>(&self, mut handler: F, auto_ack: bool) -> !
    where
        F: FnMut(DriverEvent, &Answerbox) -> Result<(), Errno>,
    {
        let answerbox = Answerbox::new();
        loop {
            if let Ok(call) = answerbox.wait_call() {
                if call.is_notification {
                    let irq = call.args[0] as u32;
                    let res = handler(DriverEvent::Interrupt(irq), &answerbox);
                    if auto_ack && res.is_ok() {
                        let _ = ack_irq(irq);
                    }
                } else if call.method == quark_abi::ipc::IPC_M_CONNECT_ME_TO {
                    answerbox.answer_ok(call.call_id, 0, 0);
                } else {
                    let _ = handler(DriverEvent::IpcRequest(&call), &answerbox);
                }
            }
        }
    }
}
