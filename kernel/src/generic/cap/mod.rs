//! Capability system for QuarkOS Microkernel.

pub mod kobject;
pub mod table;

pub use kobject::{CapObject, DmaCap, DmaDomainHandle, DmaPinObject, IrqObject, MmioCap};
pub use table::{CapEntry, CapTable};
