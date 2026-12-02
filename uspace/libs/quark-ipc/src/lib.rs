//! QuarkOS High-Level IPC Framework (`quark-ipc`).
//!
//! Provides Client session/phone abstraction, Server answerbox event loop,
//! and standard QuarkOS multiserver IPC protocols.

#![no_std]

pub mod client;
pub mod protocol;
pub mod ring;
pub mod server;

pub use client::{Phone, Session};
pub use protocol::*;
pub use ring::{
    ShmRingHeader, SpscShmRing, SHM_RING_FLAG_CLOSED, SHM_RING_HEADER_SIZE, SHM_RING_MAGIC,
};
pub use server::{Answerbox, IpcCallItem, IpcServer, run_event_loop};
