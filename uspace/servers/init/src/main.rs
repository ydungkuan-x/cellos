//! QuarkOS Root Init Coordinator (`init`).
//!
//! Bootstrapped directly by the microkernel alongside Naming Service (`ns`).
//! Enumerates ELF64 user binaries in `initrd.tar`, queries initial hardware/DDI capabilities
//! from kernel `CapList` + `SysinfoDevice`, spawns services/drivers/apps in dependency
//! order via `TaskSpawn`, and delegates least-privilege capabilities only to drivers.

#![no_std]
#![no_main]

use quark_abi::cap::{CapDesc, CapRights, CapTransfer, CapType};
use quark_abi::ddi::{DeviceKind, SysinfoDevice};
use quark_abi::ipc::{
    IpcData, IPC_CALL_ANSWERED, IPC_CALL_DISCARD_ANSWER, IPC_CALL_NOTIF, IPC_M_TASK_CRASHED,
};
use quark_abi::types::{CapHandle, TaskId};
use quark_abi::Errno;
use quark_ipc::client::Phone;
use quark_ipc::protocol::{
    DISPLAY_SET_INPUT_TASK, NS_PING, SERVICE_BLK, SERVICE_DEVMAN, SERVICE_DISPLAY, SERVICE_FB,
    SERVICE_INPUT, SERVICE_UART, SERVICE_VFS,
};
use quark_rt::syscall::{
    sys_cap_list, sys_cap_revoke, sys_initrd_module_name, sys_ipc_answer, sys_ipc_wait,
    sys_sysinfo_get_device, sys_sysinfo_get_value, sys_task_spawn_initrd, sys_thread_usleep,
    sys_thread_yield,
};
use quark_rt::uprintln;

const MAX_MODS: usize = 32;
const MAX_CAPS: usize = 128;
const MAX_GRANTS: usize = 48;
const MAX_SERVICES: usize = 8;
const MAX_RESTARTS: u8 = 3;

#[derive(Clone, Copy)]
struct SupervisedService {
    active: bool,
    name: &'static str,
    desc: &'static str,
    service_id: usize,
    current_tid: TaskId,
    grants: [CapTransfer; MAX_GRANTS],
    glen: usize,
    restarts: u8,
}

impl SupervisedService {
    const fn empty() -> Self {
        Self {
            active: false,
            name: "",
            desc: "",
            service_id: 0,
            current_tid: TaskId(0),
            grants: [CapTransfer {
                src_handle: CapHandle(0),
                rights: CapRights::empty(),
            }; MAX_GRANTS],
            glen: 0,
            restarts: 0,
        }
    }
}

struct SupervisorTable {
    services: [SupervisedService; MAX_SERVICES],
}

impl SupervisorTable {
    const fn new() -> Self {
        Self {
            services: [SupervisedService::empty(); MAX_SERVICES],
        }
    }

    fn register(
        &mut self,
        name: &'static str,
        desc: &'static str,
        service_id: usize,
        tid: TaskId,
        grants: &[CapTransfer],
    ) {
        let Some(slot) = self.services.iter_mut().find(|s| !s.active) else {
            return;
        };
        let glen = grants.len().min(slot.grants.len());
        slot.grants[..glen].copy_from_slice(&grants[..glen]);
        slot.glen = glen;
        slot.name = name;
        slot.desc = desc;
        slot.service_id = service_id;
        slot.current_tid = tid;
        slot.restarts = 0;
        slot.active = true;
    }

    fn spawn_supervised(
        &mut self,
        name: &'static str,
        spawn_cap: CapHandle,
        grants: &[CapTransfer],
        desc: &'static str,
        service_id: usize,
    ) -> Option<(TaskId, Option<Phone>)> {
        let tid = spawn_with_caps(name, spawn_cap, grants, desc)?;
        self.register(name, desc, service_id, tid, grants);
        let phone = if service_id != 0 {
            wait_for_service(service_id)
        } else {
            None
        };
        Some((tid, phone))
    }

    fn find_tid_by_name(&self, target: &str) -> Option<TaskId> {
        self.services
            .iter()
            .find(|s| s.active && s.name == target)
            .map(|s| s.current_tid)
    }

    fn handle_crash(&mut self, crashed_tid: TaskId, spawn_cap: CapHandle) {
        let Some(idx) = self
            .services
            .iter()
            .position(|s| s.active && s.current_tid == crashed_tid)
        else {
            return;
        };

        if self.services[idx].restarts >= MAX_RESTARTS {
            uprintln!(
                "[init] Service {} exceeded max restarts, giving up.",
                self.services[idx].name
            );
            return;
        }

        self.services[idx].restarts += 1;
        let svc = self.services[idx];
        uprintln!(
            "[init] Restarting {} (attempt {}/{})...",
            svc.name,
            svc.restarts,
            MAX_RESTARTS
        );
        sys_thread_usleep(50_000usize.saturating_mul(svc.restarts as usize));

        let Some(new_tid) = spawn_with_caps(svc.name, spawn_cap, &svc.grants[..svc.glen], svc.desc)
        else {
            uprintln!("[init] Restart of {} failed!", svc.name);
            return;
        };

        self.services[idx].current_tid = new_tid;
        let phone = if svc.service_id != 0 {
            wait_for_service(svc.service_id)
        } else {
            None
        };

        if svc.name == "display" || svc.name == "input-drv" {
            if let (Some(_disp_tid), Some(in_tid)) =
                (self.find_tid_by_name("display"), self.find_tid_by_name("input-drv"))
            {
                let disp_phone = if svc.name == "display" { phone } else { None };
                wire_display_input(disp_phone, in_tid);
            } else if let Some(p) = phone {
                let _ = sys_cap_revoke(p.handle);
            }
        } else if let Some(p) = phone {
            let _ = sys_cap_revoke(p.handle);
        }
    }
}

fn wire_display_input(mut disp_phone: Option<Phone>, in_tid: TaskId) {
    if disp_phone.is_none() {
        for _ in 0..200 {
            if let Ok(p) = Phone::connect_to_service(SERVICE_DISPLAY) {
                disp_phone = Some(p);
                break;
            }
            sys_thread_yield();
        }
    }
    if let Some(phone) = disp_phone {
        for _ in 0..200 {
            match phone.call_sync(DISPLAY_SET_INPUT_TASK, in_tid.0 as usize, 0, 0, 0) {
                Ok(ans) if ans.retval == Errno::EOk || ans.retval == Errno::EPerm => break,
                _ => sys_thread_yield(),
            }
        }
        let _ = sys_cap_revoke(phone.handle);
    }
}

struct ModuleList {
    names: [[u8; 32]; MAX_MODS],
    lens: [usize; MAX_MODS],
    count: usize,
}

impl ModuleList {
    fn load() -> Self {
        let mut out = Self {
            names: [[0; 32]; MAX_MODS],
            lens: [0; MAX_MODS],
            count: 0,
        };
        let total = sys_sysinfo_get_value("boot.initrd.modules.count").unwrap_or(0) as usize;
        for idx in 0..total.min(MAX_MODS) {
            if let Ok(len) = sys_initrd_module_name(idx, &mut out.names[out.count]) {
                out.lens[out.count] = len.min(out.names[out.count].len());
                out.count += 1;
            }
        }
        out
    }

    fn contains(&self, target: &str) -> bool {
        for i in 0..self.count {
            if let Ok(s) = core::str::from_utf8(&self.names[i][..self.lens[i]]) {
                if s == target {
                    return true;
                }
            }
        }
        false
    }
}

struct InitCaps {
    descs: [CapDesc; MAX_CAPS],
    count: usize,
    spawn_cap: Option<CapHandle>,
    sysinfo_cap: Option<CapHandle>,
    dma_cap: Option<CapHandle>,
    profile_rt: Option<CapHandle>,
    profile_interactive: Option<CapHandle>,
}

impl InitCaps {
    fn load() -> Self {
        let mut descs = [CapDesc::default(); MAX_CAPS];
        let count = sys_cap_list(&mut descs).unwrap_or(0).min(MAX_CAPS);
        let mut spawn_cap = None;
        let mut sysinfo_cap = None;
        let mut dma_cap = None;
        let mut profile_rt = None;
        let mut profile_interactive = None;

        for c in descs.iter().take(count) {
            match c.cap_type {
                CapType::Spawn if c.rights.contains(CapRights::SPAWN) => spawn_cap = Some(c.handle),
                CapType::Sysinfo if c.rights.contains(CapRights::DELEGATE) => {
                    sysinfo_cap = Some(c.handle)
                }
                CapType::Dma if c.rights.contains(CapRights::DELEGATE) => {
                    dma_cap = Some(c.handle)
                }
                CapType::Profile if c.rights.contains(CapRights::DELEGATE) => {
                    if c.base_addr == 0 {
                        profile_rt = Some(c.handle);
                    } else if c.base_addr == 1 {
                        profile_interactive = Some(c.handle);
                    }
                }
                _ => {}
            }
        }

        Self {
            descs,
            count,
            spawn_cap,
            sysinfo_cap,
            dma_cap,
            profile_rt,
            profile_interactive,
        }
    }

    fn push_grant(grants: &mut [CapTransfer; MAX_GRANTS], len: &mut usize, handle: CapHandle, rights: CapRights) {
        if *len >= grants.len() {
            return;
        }
        if grants[..*len].iter().any(|g| g.src_handle == handle) {
            return;
        }
        grants[*len] = CapTransfer {
            src_handle: handle,
            rights,
        };
        *len += 1;
    }

    fn push_device_grants(&self, dev: &SysinfoDevice, grants: &mut [CapTransfer; MAX_GRANTS], len: &mut usize) {
        if dev.mmio_base != 0 {
            let dev_end = dev.mmio_base.saturating_add(dev.mmio_size.max(1));
            for c in self.descs.iter().take(self.count) {
                if c.cap_type == CapType::Mmio && c.rights.contains(CapRights::DELEGATE) {
                    let cap_end = c.base_addr.saturating_add(c.size as u64);
                    if dev.mmio_base >= c.base_addr && dev_end <= cap_end {
                        Self::push_grant(grants, len, c.handle, CapRights::MAP);
                    }
                }
            }
        }
        if dev.irq != 0 {
            for c in self.descs.iter().take(self.count) {
                if c.cap_type == CapType::Irq
                    && c.rights.contains(CapRights::DELEGATE)
                    && c.irq == dev.irq
                {
                    Self::push_grant(grants, len, c.handle, CapRights::IRQ);
                }
            }
        }
    }
}

fn wait_for_service(service_id: usize) -> Option<Phone> {
    for _ in 0..128 {
        if let Ok(phone) = Phone::connect_to_service(service_id) {
            return Some(phone);
        }
        sys_thread_yield();
    }
    None
}

fn spawn_with_caps(
    name: &str,
    spawn_cap: CapHandle,
    grants: &[CapTransfer],
    desc: &str,
) -> Option<TaskId> {
    match sys_task_spawn_initrd(name, spawn_cap, grants) {
        Ok(tid) => {
            uprintln!("[init] spawned {} (task_id={}, caps: {})", name, tid.0, desc);
            Some(tid)
        }
        Err(e) => {
            uprintln!("[init] failed to spawn {}: {:?}", name, e);
            None
        }
    }
}

fn main() -> usize {
    uprintln!("=======================================================");
    uprintln!("[init] QuarkOS Multiserver Init Task started");
    uprintln!("=======================================================");

    let expected_abi = quark_abi::QUARK_ABI_VERSION as u64;
    match sys_sysinfo_get_value("system.abi_version") {
        Ok(ver) if ver == expected_abi => {
            uprintln!("[init] Quark ABI v{}.{} verified", ver >> 16, ver & 0xFFFF);
        }
        Ok(ver) => {
            uprintln!(
                "[init] WARNING: Quark ABI version mismatch! kernel={:#x}, expected={:#x}",
                ver,
                expected_abi
            );
            return 1;
        }
        Err(e) => {
            uprintln!(
                "[init] WARNING: Failed to query system.abi_version ({:?}), expected={:#x}",
                e,
                expected_abi
            );
            return 1;
        }
    }

    let ns_phone = Phone::ns();
    uprintln!("[init] Pinging Naming Service...");
    for _ in 0..32 {
        match ns_phone.call_sync(NS_PING, 0, 0, 0, 0) {
            Ok(ans) => {
                uprintln!("[init] Naming Service is ALIVE (Retval: {:?})", ans.retval);
                break;
            }
            Err(_) => sys_thread_yield(),
        }
    }

    let modules = ModuleList::load();
    let caps = InitCaps::load();
    let Some(spawn_cap) = caps.spawn_cap else {
        uprintln!("[init] Fatal: missing CapType::Spawn authority!");
        return 1;
    };

    let mut supervisor = SupervisorTable::new();

    // 1. Core microkernel services (unprivileged)
    if modules.contains("devman") && spawn_with_caps("devman", spawn_cap, &[], "unprivileged").is_some() {
        uprintln!("[init] Checking Device Manager service (ID: {})...", SERVICE_DEVMAN);
        if let Some(p) = wait_for_service(SERVICE_DEVMAN) {
            uprintln!("[init] Connected to Device Manager (Cap: {})", p.handle.0);
        }
    }

    if modules.contains("vfs") {
        if let Some(vfs_tid) = spawn_with_caps("vfs", spawn_cap, &[], "unprivileged") {
            supervisor.register("vfs", "unprivileged", SERVICE_VFS, vfs_tid, &[]);
            uprintln!("[init] Checking Virtual File System service (ID: {})...", SERVICE_VFS);
            if let Some(p) = wait_for_service(SERVICE_VFS) {
                uprintln!("[init] Connected to VFS (Cap: {})", p.handle.0);
            }
        }
    }

    // 2. Scoped User-Space DDI Drivers (delegating only required MMIO / IRQ / DMA / Sysinfo)
    if modules.contains("uart-drv") {
        let mut grants = [CapTransfer::default(); MAX_GRANTS];
        let mut glen = 0usize;
        if let Some(sc) = caps.sysinfo_cap {
            InitCaps::push_grant(&mut grants, &mut glen, sc, CapRights::READ);
        }
        if let Ok(uart_dev) = sys_sysinfo_get_device(0, Some(DeviceKind::Uart)) {
            caps.push_device_grants(&uart_dev, &mut grants, &mut glen);
        }
        let _ = supervisor.spawn_supervised(
            "uart-drv",
            spawn_cap,
            &grants[..glen],
            "DDI MMIO+IRQ",
            SERVICE_UART,
        );
    }

    if modules.contains("fb-drv") {
        let mut grants = [CapTransfer::default(); MAX_GRANTS];
        let mut glen = 0usize;
        if let Some(sc) = caps.sysinfo_cap {
            InitCaps::push_grant(&mut grants, &mut glen, sc, CapRights::READ);
        }
        if let Some(dc) = caps.dma_cap {
            InitCaps::push_grant(&mut grants, &mut glen, dc, CapRights::MAP);
        }
        if let Some(pc) = caps.profile_rt {
            InitCaps::push_grant(&mut grants, &mut glen, pc, CapRights::WRITE);
        }
        if let Ok(fw_dev) = sys_sysinfo_get_device(0, Some(DeviceKind::FwCfg)) {
            caps.push_device_grants(&fw_dev, &mut grants, &mut glen);
        }
        if let Ok(gpu_dev) = sys_sysinfo_get_device(0, Some(DeviceKind::VirtioGpu)) {
            caps.push_device_grants(&gpu_dev, &mut grants, &mut glen);
        }
        let _ = supervisor.spawn_supervised(
            "fb-drv",
            spawn_cap,
            &grants[..glen],
            "DDI MMIO+DMA+Profile",
            SERVICE_FB,
        );
    }

    let input_drv_tid = if modules.contains("input-drv") {
        let mut grants = [CapTransfer::default(); MAX_GRANTS];
        let mut glen = 0usize;
        if let Some(sc) = caps.sysinfo_cap {
            InitCaps::push_grant(&mut grants, &mut glen, sc, CapRights::READ);
        }
        if let Some(dc) = caps.dma_cap {
            InitCaps::push_grant(&mut grants, &mut glen, dc, CapRights::MAP);
        }
        if let Some(pc) = caps.profile_rt {
            InitCaps::push_grant(&mut grants, &mut glen, pc, CapRights::WRITE);
        }
        for idx in 0..32 {
            match sys_sysinfo_get_device(idx, Some(DeviceKind::VirtioInput)) {
                Ok(dev) => caps.push_device_grants(&dev, &mut grants, &mut glen),
                Err(_) => break,
            }
        }
        supervisor
            .spawn_supervised(
                "input-drv",
                spawn_cap,
                &grants[..glen],
                "DDI MMIO+IRQ+DMA+Profile",
                SERVICE_INPUT,
            )
            .map(|(tid, _)| tid)
    } else {
        None
    };

    if modules.contains("blk-drv") {
        if let Ok(blk_dev) = sys_sysinfo_get_device(0, Some(DeviceKind::VirtioBlk)) {
            let mut grants = [CapTransfer::default(); MAX_GRANTS];
            let mut glen = 0usize;
            if let Some(sc) = caps.sysinfo_cap {
                InitCaps::push_grant(&mut grants, &mut glen, sc, CapRights::READ);
            }
            if let Some(dc) = caps.dma_cap {
                InitCaps::push_grant(&mut grants, &mut glen, dc, CapRights::MAP);
            }
            caps.push_device_grants(&blk_dev, &mut grants, &mut glen);
            let _ = supervisor.spawn_supervised(
                "blk-drv",
                spawn_cap,
                &grants[..glen],
                "DDI MMIO+IRQ+DMA",
                SERVICE_BLK,
            );
        }
    }

    // 3. UI & Applications (unprivileged + capability-scoped scheduling Profiles)
    if modules.contains("display") {
        let mut grants = [CapTransfer::default(); MAX_GRANTS];
        let mut glen = 0usize;
        if let Some(pc) = caps.profile_rt {
            InitCaps::push_grant(&mut grants, &mut glen, pc, CapRights::WRITE);
        }
        if let Some((_, disp_phone)) = supervisor.spawn_supervised(
            "display",
            spawn_cap,
            &grants[..glen],
            "Profile(Realtime)",
            SERVICE_DISPLAY,
        ) {
            if let Some(in_tid) = input_drv_tid {
                wire_display_input(disp_phone, in_tid);
            }
        }
    }
    if modules.contains("desktop") {
        let mut grants = [CapTransfer::default(); MAX_GRANTS];
        let mut glen = 0usize;
        if let Some(pc) = caps.profile_interactive {
            InitCaps::push_grant(&mut grants, &mut glen, pc, CapRights::WRITE);
        }
        let _ = spawn_with_caps("desktop", spawn_cap, &grants[..glen], "Profile(Interactive)");
    }
    if modules.contains("nsh") {
        let _ = spawn_with_caps("nsh", spawn_cap, &[], "unprivileged");
    }
    if modules.contains("demo3d") {
        let _ = spawn_with_caps("demo3d", spawn_cap, &[], "unprivileged");
    }

    uprintln!("-------------------------------------------------------");
    uprintln!("[init] QuarkOS Multiserver Core initialization complete!");
    uprintln!("-------------------------------------------------------");

    let mut data = IpcData::new();
    loop {
        if sys_ipc_wait(&mut data) == 0 {
            let imethod = data.imethod();
            let is_notif = (data.flags & IPC_CALL_NOTIF) != 0;
            if imethod == IPC_M_TASK_CRASHED {
                let crashed_task = data.arg1();
                let pc = data.arg2();
                let addr = data.arg3();
                let cause = data.arg4();
                uprintln!(
                    "[init] CRASH task={} pc={:#x} addr={:#x} cause={:#x}",
                    crashed_task,
                    pc,
                    addr,
                    cause
                );
                if is_notif && data.task_id.as_u64() == crashed_task as u64 {
                    supervisor.handle_crash(data.task_id, spawn_cap);
                }
            } else if !is_notif
                && (data.flags & (IPC_CALL_ANSWERED | IPC_CALL_DISCARD_ANSWER)) == 0
            {
                let _ = sys_ipc_answer(
                    data.request_label,
                    Errno::ENotSup.as_i32() as usize,
                    0,
                    0,
                    0,
                    0,
                );
            }
        } else {
            sys_thread_yield();
        }
    }
}

quark_rt::entry!(main);
