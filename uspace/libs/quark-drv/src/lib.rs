//! QuarkOS User-space Driver Framework (`quark-drv`).

#![no_std]

pub mod device;
pub mod dma;
pub mod irq;
pub mod mmio;

pub use device::{
    find_device, find_device_by_compat, find_dma_cap, find_irq_cap, find_mmio_cap, get_device,
    query_sysinfo, Driver, DriverEvent,
};
pub use dma::{
    alloc_dma_2mb, alloc_dma_2mb_wc, alloc_dma_buffer, alloc_dma_req, alloc_dma_req_flags,
    DmaBuffer,
};
pub use irq::{ack_irq, register_irq, subscribe_irq, subscribe_irq_with_cap, wait_irq, IrqHandle};
pub use mmio::{io_mb, io_rmb, io_wmb, map_mmio_range, map_mmio_range_with_cap, MmioRegion};
