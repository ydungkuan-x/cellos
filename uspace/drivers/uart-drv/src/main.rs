//! QuarkOS User-space UART Driver (`uart-drv`).
//!
//! Demonstrates QuarkOS microkernel DDI (Device Driver Interface):
//! - Discovers UART MMIO address & IRQ dynamically via `SYS_SYSINFO_GET` (`query_sysinfo`)
//! - Maps physical UART MMIO via `MmioMap` (`MmioRegion`)
//! - Receives hardware IRQ notifications via QuarkOS IPC (`IPC_CALL_NOTIF`)
//! - Registers `"console"` (`SERVICE_UART`) and serves `CONSOLE_*` IPC calls.

#![no_std]
#![no_main]

use quark_abi::ddi::DeviceKind;
use quark_abi::types::{PhysAddr, VirtAddr};
use quark_abi::Errno;
use quark_drv::{find_device, query_sysinfo, Driver, DriverEvent, MmioRegion};
use quark_ipc::protocol::{CONSOLE_GETC, CONSOLE_PUTC, CONSOLE_WRITE, SERVICE_UART};
use quark_rt::uprintln;

#[cfg(target_arch = "aarch64")]
const DEFAULT_UART_PADDR: u64 = 0x0900_0000;
#[cfg(target_arch = "aarch64")]
const DEFAULT_UART_IRQ: u32 = 33;

#[cfg(target_arch = "riscv64")]
const DEFAULT_UART_PADDR: u64 = 0x1000_0000;
#[cfg(target_arch = "riscv64")]
const DEFAULT_UART_IRQ: u32 = 10;

struct UartHardware {
    mmio: MmioRegion,
}

impl UartHardware {
    fn new(mmio: MmioRegion) -> Self {
        Self { mmio }
    }

    fn putc(&self, c: u8) {
        #[cfg(target_arch = "aarch64")]
        {
            while (self.mmio.read32(0x18) & (1 << 5)) != 0 {
                core::hint::spin_loop();
            }
            self.mmio.write32(0x00, c as u32);
        }

        #[cfg(target_arch = "riscv64")]
        {
            while (self.mmio.read8(5) & (1 << 5)) == 0 {
                core::hint::spin_loop();
            }
            self.mmio.write8(0, c);
        }

        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
        let _ = c;
    }

    fn getc(&self) -> Option<u8> {
        #[cfg(target_arch = "aarch64")]
        if (self.mmio.read32(0x18) & (1 << 4)) == 0 {
            return Some((self.mmio.read32(0x00) & 0xFF) as u8);
        }

        #[cfg(target_arch = "riscv64")]
        if (self.mmio.read8(5) & 1) != 0 {
            return Some(self.mmio.read8(0));
        }

        None
    }
}

fn main() -> usize {
    uprintln!("=======================================================");
    uprintln!("[uart-drv] Starting user-space UART Driver via DDI...");
    uprintln!("=======================================================");

    let (uart_paddr, uart_irq, uart_size, compat) = match find_device(DeviceKind::Uart, 0) {
        Ok(dev) => (
            dev.mmio_base,
            dev.irq,
            (dev.mmio_size as usize).max(4096),
            dev.compatible,
        ),
        Err(_) => {
            let mut c = [0u8; 48];
            let fb = b"platform-fallback";
            c[..fb.len()].copy_from_slice(fb);
            (
                query_sysinfo("hw.uart.paddr").unwrap_or(DEFAULT_UART_PADDR),
                query_sysinfo("hw.uart.irq").unwrap_or(DEFAULT_UART_IRQ as u64) as u32,
                4096,
                c,
            )
        }
    };
    let compat_len = compat.iter().position(|&b| b == 0).unwrap_or(compat.len());
    let compat_str = core::str::from_utf8(&compat[..compat_len]).unwrap_or("uart");
    uprintln!(
        "[uart-drv] SysinfoDevice('{}'): PA={:#x}, size={}, IRQ={}",
        compat_str,
        uart_paddr,
        uart_size,
        uart_irq
    );

    let mmio = match MmioRegion::map(PhysAddr(uart_paddr), VirtAddr(0), uart_size) {
        Ok(reg) => {
            uprintln!(
                "[uart-drv] Mapped physical MMIO 0x{:x} -> User VA 0x{:x}",
                uart_paddr,
                reg.as_ptr() as usize
            );
            reg
        }
        Err(e) => {
            uprintln!("[uart-drv] Failed to map UART MMIO: {:?}", e);
            return 1;
        }
    };

    let uart = UartHardware::new(mmio);

    let driver = Driver::new("console", SERVICE_UART, Some(uart_irq));
    if let Err(e) = driver.register() {
        uprintln!("[uart-drv] Warning: Driver registration encountered: {:?}", e);
    } else {
        uprintln!("[uart-drv] Registered driver for Service {} with IRQ {}", SERVICE_UART, uart_irq);
    }

    driver.run_loop_auto_ack(|event, answerbox| match event {
        DriverEvent::Interrupt(irq) => {
            uprintln!("[uart-drv] DDI Event: Hardware IRQ {} notification received!", irq);
            if let Some(ch) = uart.getc() {
                uprintln!("[uart-drv] Read character from RX FIFO: '{}' (0x{:02x})", ch as char, ch);
            }
            Ok(())
        }
        DriverEvent::IpcRequest(call) => match call.method {
            CONSOLE_PUTC => {
                let c = call.args[0] as u8;
                uart.putc(c);
                answerbox.answer_ok(call.call_id, 0, 0);
                Ok(())
            }
            CONSOLE_WRITE => {
                let packed = call.args[0];
                let len = call.args[1].min(4);
                for i in 0..len {
                    let b = ((packed >> (i * 8)) & 0xFF) as u8;
                    uart.putc(b);
                }
                answerbox.answer_ok(call.call_id, len, 0);
                Ok(())
            }
            CONSOLE_GETC => {
                let ch = uart.getc().unwrap_or(0);
                answerbox.answer_ok(call.call_id, ch as usize, 0);
                Ok(())
            }
            _ => {
                answerbox.answer_err(call.call_id, Errno::ENotSup);
                Err(Errno::ENotSup)
            }
        },
    });
}

quark_rt::entry!(main);
