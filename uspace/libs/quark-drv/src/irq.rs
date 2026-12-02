//! Hardware IRQ Registration, Blocking Wait, and Acknowledgement for DDI Drivers.

use quark_abi::ddi::IrqRegisterReq;
use quark_abi::types::CapHandle;
use quark_abi::Errno;
use quark_ipc::server::Answerbox;
use quark_rt::syscall::{sys_irq_ack, sys_irq_subscribe_req, sys_irq_unsubscribe};
use crate::device::find_irq_cap;

/// Subscribes an IRQ using an explicit delegated `CapType::Irq` handle (`IrqRegisterReq`).
pub fn subscribe_irq_with_cap(inr: u32, badge: usize, cap_handle: CapHandle) -> Result<CapHandle, Errno> {
    let req = IrqRegisterReq {
        irq: inr,
        _pad0: 0,
        badge,
        cap_handle,
        _pad1: 0,
    };
    sys_irq_subscribe_req(&req)
}

/// Subscribes the current task's Answerbox to receive hardware interrupt notifications.
pub fn subscribe_irq(inr: u32) -> Result<(), Errno> {
    let cap = find_irq_cap(inr);
    subscribe_irq_with_cap(inr, inr as usize, cap).map(|_| ())
}

/// Registers ownership of hardware line `inr` and returns an RAII `IrqHandle`.
pub fn register_irq(inr: u32) -> Result<IrqHandle, Errno> {
    subscribe_irq(inr)?;
    Ok(IrqHandle { irq: inr, active: true })
}

/// Blocks on the task's `Answerbox` until a hardware IRQ notification arrives.
pub fn wait_irq(expected_irq: Option<u32>) -> Result<u32, Errno> {
    let answerbox = Answerbox::new();
    loop {
        let item = answerbox.wait_call()?;
        if item.is_notification {
            let irq = item.args[0] as u32;
            if expected_irq.map_or(true, |target| target == irq) {
                return Ok(irq);
            }
        }
    }
}

/// Acknowledges and unmasks a hardware IRQ line after the driver clears device registers.
pub fn ack_irq(inr: u32) -> Result<(), Errno> {
    sys_irq_ack(inr)
}

/// RAII handle representing a claimed hardware IRQ subscription.
pub struct IrqHandle {
    irq: u32,
    active: bool,
}

impl IrqHandle {
    #[inline]
    pub const fn irq(&self) -> u32 {
        self.irq
    }

    pub fn wait(&self) -> Result<(), Errno> {
        let _ = wait_irq(Some(self.irq))?;
        Ok(())
    }

    pub fn ack(&self) -> Result<(), Errno> {
        ack_irq(self.irq)
    }

    pub fn unregister(mut self) -> Result<(), Errno> {
        self.active = false;
        sys_irq_unsubscribe(self.irq)
    }
}

impl Drop for IrqHandle {
    fn drop(&mut self) {
        if self.active {
            let _ = sys_irq_unsubscribe(self.irq);
        }
    }
}
