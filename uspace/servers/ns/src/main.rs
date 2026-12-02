//! QuarkOS Naming Service Server (`ns`).
//!
//! Central service registry for the QuarkOS multiserver operating system.
//! Tasks use the default phone (PHONE_NS = CapHandle(1)) to register and discover services.

#![no_std]
#![no_main]

use quark_abi::ipc::IPC_M_CONNECT_TO_ME;
use quark_abi::types::CapHandle;
use quark_abi::Errno;
use quark_ipc::protocol::{NS_CONNECT, NS_PING, NS_REGISTER, SERVICE_NS};
use quark_ipc::server::{Answerbox, IpcCallItem, IpcServer, run_event_loop};
use quark_rt::uprintln;

const MAX_SERVICES: usize = 32;

struct ServiceEntry {
    service_id: usize,
    phone_handle: CapHandle,
    active: bool,
}

struct NamingService {
    services: [ServiceEntry; MAX_SERVICES],
}

impl NamingService {
    const fn new() -> Self {
        const EMPTY_ENTRY: ServiceEntry = ServiceEntry {
            service_id: 0,
            phone_handle: CapHandle(0),
            active: false,
        };
        Self {
            services: [EMPTY_ENTRY; MAX_SERVICES],
        }
    }

    fn register_service(&mut self, service_id: usize, phone_handle: CapHandle) -> Result<(), Errno> {
        // Update existing or allocate new slot
        for entry in self.services.iter_mut() {
            if entry.active && entry.service_id == service_id {
                entry.phone_handle = phone_handle;
                return Ok(());
            }
        }
        for entry in self.services.iter_mut() {
            if !entry.active {
                entry.service_id = service_id;
                entry.phone_handle = phone_handle;
                entry.active = true;
                return Ok(());
            }
        }
        Err(Errno::ENoMem)
    }

    fn lookup_service(&self, service_id: usize) -> Option<CapHandle> {
        for entry in self.services.iter() {
            if entry.active && entry.service_id == service_id {
                return Some(entry.phone_handle);
            }
        }
        None
    }
}

impl IpcServer for NamingService {
    fn handle_connect_me_to(&mut self, call: &IpcCallItem, answerbox: &Answerbox) {
        let service_id = call.args[0];
        if let Some(handle) = self.lookup_service(service_id) {
            uprintln!("[ns] Resolved service ID: {} -> Cap: {}", service_id, handle.0);
            if let Err(err) = answerbox.forward_call(call.call_id, handle) {
                answerbox.answer_err(call.call_id, err);
            }
        } else {
            answerbox.answer_err(call.call_id, Errno::ENoEnt);
        }
    }

    fn handle_call(&mut self, call: &IpcCallItem, answerbox: &Answerbox) -> Result<(), Errno> {
        match call.method {
            NS_PING => {
                answerbox.answer_ok(call.call_id, 0, 0);
                Ok(())
            }
            IPC_M_CONNECT_TO_ME | NS_REGISTER => {
                let service_id = call.args[0];
                let phone_handle = if call.cap_handle.0 != 0 {
                    call.cap_handle
                } else if call.args[4] != 0 {
                    CapHandle(call.args[4] as u32)
                } else {
                    CapHandle(call.args[1] as u32)
                };

                match self.register_service(service_id, phone_handle) {
                    Ok(()) => {
                        uprintln!("[ns] Registered service ID: {} -> Cap: {}", service_id, phone_handle.0);
                        answerbox.answer_ok(call.call_id, 0, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            NS_CONNECT => {
                answerbox.answer_err(call.call_id, Errno::ENotSup);
                Err(Errno::ENotSup)
            }
            _ => {
                answerbox.answer_err(call.call_id, Errno::ENotSup);
                Err(Errno::ENotSup)
            }
        }
    }
}

fn main() -> usize {
    uprintln!("=======================================================");
    uprintln!("[ns] QuarkOS Naming Service Server started (Service: {})", SERVICE_NS);
    uprintln!("=======================================================");

    let mut ns = NamingService::new();
    let _ = ns.register_service(SERVICE_NS, CapHandle(SERVICE_NS as u32));

    run_event_loop(ns);
}

quark_rt::entry!(main);
