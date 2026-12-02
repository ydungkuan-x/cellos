//! QuarkOS Device Manager Server (`devman`).
//!
//! Manages hardware device tree, matches drivers, and coordinates driver registration.

#![no_std]
#![no_main]

use quark_abi::Errno;
use quark_ipc::client::Phone;
use quark_ipc::protocol::{DEVMAN_GET_DEVICE, DEVMAN_REGISTER_DRIVER, SERVICE_DEVMAN};
use quark_ipc::server::{Answerbox, IpcCallItem, IpcServer, run_event_loop};
use quark_rt::uprintln;

const MAX_DEVICES: usize = 16;

#[derive(Clone, Copy)]
struct DeviceRecord {
    id: usize,
    driver_service_id: usize,
    active: bool,
}

struct DeviceManager {
    devices: [DeviceRecord; MAX_DEVICES],
    count: usize,
}

impl DeviceManager {
    const fn new() -> Self {
        const EMPTY_DEV: DeviceRecord = DeviceRecord {
            id: 0,
            driver_service_id: 0,
            active: false,
        };
        Self {
            devices: [EMPTY_DEV; MAX_DEVICES],
            count: 0,
        }
    }

    fn register_driver(&mut self, service_id: usize) -> Result<usize, Errno> {
        if self.count >= MAX_DEVICES {
            return Err(Errno::ENoMem);
        }
        let dev_id = self.count + 1;
        self.devices[self.count] = DeviceRecord {
            id: dev_id,
            driver_service_id: service_id,
            active: true,
        };
        self.count += 1;
        Ok(dev_id)
    }

    fn get_device(&self, dev_id: usize) -> Option<usize> {
        for dev in self.devices.iter() {
            if dev.active && dev.id == dev_id {
                return Some(dev.driver_service_id);
            }
        }
        None
    }
}

impl IpcServer for DeviceManager {
    fn handle_call(&mut self, call: &IpcCallItem, answerbox: &Answerbox) -> Result<(), Errno> {
        match call.method {
            DEVMAN_REGISTER_DRIVER => {
                let driver_service_id = call.args[0];
                match self.register_driver(driver_service_id) {
                    Ok(dev_id) => {
                        uprintln!("[devman] Registered driver (Service: {}) as Device ID: {}", driver_service_id, dev_id);
                        answerbox.answer_ok(call.call_id, dev_id, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            DEVMAN_GET_DEVICE => {
                let dev_id = call.args[0];
                if let Some(drv_srv) = self.get_device(dev_id) {
                    answerbox.answer_ok(call.call_id, drv_srv, 0);
                    Ok(())
                } else {
                    answerbox.answer_err(call.call_id, Errno::ENoEnt);
                    Err(Errno::ENoEnt)
                }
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
    uprintln!("[devman] QuarkOS Device Manager started (Service: {})", SERVICE_DEVMAN);
    uprintln!("=======================================================");

    // Register with Naming Service via standard IPC_M_CONNECT_TO_ME
    let ns_phone = Phone::ns();
    let _ = ns_phone.register_service(SERVICE_DEVMAN);

    let devman = DeviceManager::new();
    run_event_loop(devman);
}

quark_rt::entry!(main);
