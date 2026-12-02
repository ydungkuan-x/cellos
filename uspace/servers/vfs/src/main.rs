//! QuarkOS Virtual File System Server (`vfs`).
//!
//! Provides file abstraction, mount points, file descriptors, and ramfs for user-space.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use quark_abi::ipc::{
    DATA_XFER_LIMIT, IPC_M_CONNECT_ME_TO, IPC_M_DATA_READ, IPC_M_DATA_WRITE, IPC_M_PHONE_HUNGUP,
};
use quark_abi::types::{CapHandle, TaskId, VirtAddr};
use quark_abi::{AreaFlags, Errno};
use quark_ipc::client::Phone;
use quark_ipc::protocol::{
    BLK_GET_INFO, BLK_GET_SHM, BLK_READ_SECTOR, SERVICE_BLK, SERVICE_VFS, VFS_CLOSE, VFS_CREATE,
    VFS_LIST, VFS_OPEN, VFS_READ, VFS_READ_BULK, VFS_RING_BENCH, VFS_STAT, VFS_UNLINK, VFS_WRITE,
    VFS_WRITE_BULK,
};
use quark_ipc::ring::SpscShmRing;
use quark_ipc::server::{Answerbox, IpcCallItem, IpcServer, run_event_loop};
use quark_rt::sync::FutexFence;
use quark_rt::syscall::{
    sys_as_area_create, sys_as_area_destroy, sys_futex_wake, sys_ipc_share_out_for_call,
    sys_thread_create, sys_thread_exit,
};
use quark_rt::{print_str, uprintln};

static BENCH_BUSY: AtomicBool = AtomicBool::new(false);
static BENCH_RING_VA: AtomicUsize = AtomicUsize::new(0);
static BENCH_MSG_COUNT: AtomicUsize = AtomicUsize::new(0);
static BENCH_WORKER_START: FutexFence = FutexFence::new(0);

extern "C" fn vfs_ring_bench_worker() -> ! {
    BENCH_WORKER_START.wait_while(0, 0);
    let va = BENCH_RING_VA.swap(0, Ordering::AcqRel);
    let count = BENCH_MSG_COUNT.swap(0, Ordering::AcqRel);
    if va != 0 && count > 0 {
        // SAFETY: Valid 4KB `SpscShmRing` SHM page mapped by VFS bench handler.
        if let Some(ring) = unsafe { SpscShmRing::attach(va as *mut u8, 4096) } {
            let mut sum = 0u64;
            for _ in 0..count {
                if let Some(pair) = ring.pop_blocking_val::<[u64; 2]>(0) {
                    sum = sum.wrapping_add(pair[0] ^ pair[1]);
                } else {
                    break;
                }
            }
            let hdr = ring.header();
            hdr.fence_word.store((sum as u32) | 1, Ordering::Release);
            let _ = sys_futex_wake(&hdr.fence_word, usize::MAX);
        }
        let _ = sys_as_area_destroy(VirtAddr(va));
    }
    BENCH_BUSY.store(false, Ordering::Release);
    sys_thread_exit(0);
}

struct FileNode {
    path_hash: usize,
    name: &'static [u8],
    content: &'static [u8],
}

const STATIC_FILES: [FileNode; 3] = [
    FileNode {
        path_hash: 1,
        name: b"/README.txt",
        content: b"Welcome to QuarkOS multiserver operating system!\n",
    },
    FileNode {
        path_hash: 2,
        name: b"/etc/version",
        content: b"QuarkOS 0.1.0 (arm64, riscv64)\n",
    },
    FileNode {
        path_hash: 3,
        name: b"/dev/console",
        content: b"",
    },
];

const MAX_FDS: usize = 64;
const MAX_TMPFS_FILES: usize = 32;
const MAX_TMPFS_FILE_SIZE: usize = 64 * 1024;
const MAX_TMPFS_TOTAL_BYTES: usize = 512 * 1024;
const MAX_TMPFS_PATH_LEN: usize = 128;

struct TmpFile {
    id: u64,
    owner_task_id: TaskId,
    path: Vec<u8>,
    data: Vec<u8>,
}

struct TmpFs {
    files: Vec<TmpFile>,
    total_bytes: usize,
    next_id: u64,
}

impl TmpFs {
    const fn new() -> Self {
        Self {
            files: Vec::new(),
            total_bytes: 0,
            next_id: 1,
        }
    }

    fn validate_tmp_path(path: &[u8]) -> Result<&[u8], Errno> {
        if !path.starts_with(b"/tmp/") {
            return Err(Errno::EPerm);
        }
        if path.len() <= 5 || path.len() > MAX_TMPFS_PATH_LEN {
            return Err(Errno::EInval);
        }
        if path.contains(&0) || core::str::from_utf8(path).is_err() {
            return Err(Errno::EInval);
        }
        let suffix = &path[5..];
        if suffix.split(|&b| b == b'/').any(|seg| seg.is_empty() || seg == b"." || seg == b"..") {
            return Err(Errno::EInval);
        }
        Ok(path)
    }

    fn create_or_truncate(&mut self, path: &[u8], caller: TaskId) -> Result<u64, Errno> {
        let valid = Self::validate_tmp_path(path)?;
        if let Some(existing) = self.files.iter_mut().find(|f| f.path.as_slice() == valid) {
            if existing.owner_task_id != caller && caller.as_u64() > 2 {
                return Err(Errno::EPerm);
            }
            self.total_bytes = self.total_bytes.saturating_sub(existing.data.len());
            existing.data.clear();
            return Ok(existing.id);
        }
        if self.files.len() >= MAX_TMPFS_FILES {
            return Err(Errno::ENoMem);
        }
        let mut path_vec = Vec::new();
        path_vec.try_reserve_exact(valid.len()).map_err(|_| Errno::ENoMem)?;
        path_vec.extend_from_slice(valid);
        self.files.try_reserve(1).map_err(|_| Errno::ENoMem)?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.files.push(TmpFile {
            id,
            owner_task_id: caller,
            path: path_vec,
            data: Vec::new(),
        });
        Ok(id)
    }

    fn open(&self, path: &[u8]) -> Result<u64, Errno> {
        let valid = Self::validate_tmp_path(path)?;
        self.files
            .iter()
            .find(|f| f.path.as_slice() == valid)
            .map(|f| f.id)
            .ok_or(Errno::ENoEnt)
    }

    fn write_at(&mut self, file_id: u64, offset: usize, src: &[u8], caller: TaskId) -> Result<usize, Errno> {
        let end = offset.checked_add(src.len()).ok_or(Errno::EInval)?;
        if end > MAX_TMPFS_FILE_SIZE {
            return Err(Errno::ENoMem);
        }
        let file = self
            .files
            .iter_mut()
            .find(|f| f.id == file_id)
            .ok_or(Errno::ENoEnt)?;
        if file.owner_task_id != caller && caller.as_u64() > 2 {
            return Err(Errno::EPerm);
        }
        let old_len = file.data.len();
        let new_len = old_len.max(end);
        let growth = new_len.saturating_sub(old_len);
        if self.total_bytes.checked_add(growth).ok_or(Errno::ENoMem)? > MAX_TMPFS_TOTAL_BYTES {
            return Err(Errno::ENoMem);
        }
        if growth > 0 {
            file.data.try_reserve_exact(growth).map_err(|_| Errno::ENoMem)?;
            file.data.resize(new_len, 0);
            self.total_bytes += growth;
        }
        file.data[offset..end].copy_from_slice(src);
        Ok(src.len())
    }

    fn read_at(&self, file_id: u64, offset: usize, dst: &mut [u8]) -> Result<usize, Errno> {
        let file = self
            .files
            .iter()
            .find(|f| f.id == file_id)
            .ok_or(Errno::ENoEnt)?;
        if offset >= file.data.len() || dst.is_empty() {
            return Ok(0);
        }
        let n = (file.data.len() - offset).min(dst.len());
        dst[..n].copy_from_slice(&file.data[offset..offset + n]);
        Ok(n)
    }

    fn unlink(&mut self, path: &[u8], caller: TaskId) -> Result<(), Errno> {
        let valid = Self::validate_tmp_path(path)?;
        let pos = self
            .files
            .iter()
            .position(|f| f.path.as_slice() == valid)
            .ok_or(Errno::ENoEnt)?;
        if self.files[pos].owner_task_id != caller && caller.as_u64() > 2 {
            return Err(Errno::EPerm);
        }
        let removed = self.files.swap_remove(pos);
        self.total_bytes = self.total_bytes.saturating_sub(removed.data.len());
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FdKind {
    Static(usize),
    Blk,
    Tmp(u64),
}

#[derive(Clone, Copy)]
struct FileDescriptor {
    owner_task_id: TaskId,
    kind: FdKind,
    offset: usize,
    active: bool,
}

struct VfsServer {
    fds: [FileDescriptor; MAX_FDS],
    tmpfs: TmpFs,
    blk_phone: Option<Phone>,
    blk_shm: Option<*const u8>,
    blk_sectors: u64,
}

impl VfsServer {
    const fn new() -> Self {
        const EMPTY_FD: FileDescriptor = FileDescriptor {
            owner_task_id: TaskId(0),
            kind: FdKind::Static(0),
            offset: 0,
            active: false,
        };
        Self {
            fds: [EMPTY_FD; MAX_FDS],
            tmpfs: TmpFs::new(),
            blk_phone: None,
            blk_shm: None,
            blk_sectors: 0,
        }
    }

    fn alloc_fd(&mut self, kind: FdKind, owner_task_id: TaskId) -> Result<usize, Errno> {
        for (fd, entry) in self.fds.iter_mut().enumerate() {
            if !entry.active {
                *entry = FileDescriptor {
                    owner_task_id,
                    kind,
                    offset: 0,
                    active: true,
                };
                return Ok(fd);
            }
        }
        Err(Errno::ENoMem)
    }

    fn validate_fd(&self, fd: usize, caller: TaskId) -> Result<&FileDescriptor, Errno> {
        if fd >= MAX_FDS || !self.fds[fd].active || self.fds[fd].owner_task_id != caller {
            return Err(Errno::EBadF);
        }
        Ok(&self.fds[fd])
    }

    fn ensure_blk(&mut self) -> Option<(Phone, *const u8, u64)> {
        if let (Some(p), Some(ptr)) = (self.blk_phone, self.blk_shm) {
            return Some((p, ptr, self.blk_sectors));
        }
        let ans = Phone::ns()
            .call_sync(IPC_M_CONNECT_ME_TO, SERVICE_BLK, 0, 0, 0)
            .ok()?;
        if ans.retval != Errno::EOk {
            return None;
        }
        let blk = Phone::new(CapHandle(ans.args[0] as u32));
        let info = blk.call_sync(BLK_GET_INFO, 0, 0, 0, 0).ok()?;
        let shm_ans = blk.call_sync(BLK_GET_SHM, 0, 0, 0, 0).ok()?;
        let va = blk.share_in(VirtAddr(0), shm_ans.args[0]).ok()?;
        self.blk_phone = Some(blk);
        self.blk_shm = Some(va as *const u8);
        self.blk_sectors = info.args[0] as u64;
        Some((blk, va as *const u8, self.blk_sectors))
    }

    fn open(&mut self, path_hash: usize, owner_task_id: TaskId) -> Result<usize, Errno> {
        for (idx, file) in STATIC_FILES.iter().enumerate() {
            if file.path_hash == path_hash {
                return self.alloc_fd(FdKind::Static(idx), owner_task_id);
            }
        }
        if path_hash == 4 && self.ensure_blk().is_some() {
            return self.alloc_fd(FdKind::Blk, owner_task_id);
        }
        Err(Errno::ENoEnt)
    }

    fn open_path(&mut self, path: &[u8], owner_task_id: TaskId) -> Result<usize, Errno> {
        if path.starts_with(b"/tmp/") {
            let file_id = self.tmpfs.open(path)?;
            return self.alloc_fd(FdKind::Tmp(file_id), owner_task_id);
        }
        for (idx, file) in STATIC_FILES.iter().enumerate() {
            if file.name == path {
                return self.alloc_fd(FdKind::Static(idx), owner_task_id);
            }
        }
        if path == b"/dev/blk0" && self.ensure_blk().is_some() {
            return self.alloc_fd(FdKind::Blk, owner_task_id);
        }
        Err(Errno::ENoEnt)
    }

    fn read_bulk(&mut self, fd: usize, dst: &mut [u8], caller: TaskId) -> Result<usize, Errno> {
        let desc = *self.validate_fd(fd, caller)?;
        match desc.kind {
            FdKind::Static(f_idx) => {
                let file = &STATIC_FILES[f_idx];
                if desc.offset >= file.content.len() || dst.is_empty() {
                    return Ok(0);
                }
                let n = (file.content.len() - desc.offset).min(dst.len());
                dst[..n].copy_from_slice(&file.content[desc.offset..desc.offset + n]);
                self.fds[fd].offset += n;
                Ok(n)
            }
            FdKind::Tmp(file_id) => {
                let n = self.tmpfs.read_at(file_id, desc.offset, dst)?;
                self.fds[fd].offset += n;
                Ok(n)
            }
            FdKind::Blk => {
                let Some((blk_phone, shm_ptr, sectors)) = self.ensure_blk() else {
                    return Err(Errno::ENoEnt);
                };
                let total_bytes = (sectors as usize).saturating_mul(512);
                let mut offset = desc.offset;
                let mut total_read = 0usize;
                while total_read < dst.len() && offset < total_bytes {
                    let lba = offset / 512;
                    let in_sec = offset % 512;
                    let ans = blk_phone.call_sync(BLK_READ_SECTOR, lba, 1, 0, 0)?;
                    if ans.retval != Errno::EOk {
                        return Err(ans.retval);
                    }
                    let avail = (512 - in_sec).min(total_bytes - offset).min(dst.len() - total_read);
                    for i in 0..avail {
                        // SAFETY: `shm_ptr` maps `64 KB` shared block buffer (`in_sec + i < 512`).
                        dst[total_read + i] = unsafe { core::ptr::read_volatile(shm_ptr.add(in_sec + i)) };
                    }
                    offset += avail;
                    total_read += avail;
                }
                self.fds[fd].offset = offset;
                Ok(total_read)
            }
        }
    }

    fn read(&mut self, fd: usize, max_len: usize, caller: TaskId) -> Result<(usize, usize), Errno> {
        let mut buf = [0u8; 4];
        let to_read = max_len.min(4);
        let n = self.read_bulk(fd, &mut buf[..to_read], caller)?;
        let mut packed: usize = 0;
        for (i, &b) in buf[..n].iter().enumerate() {
            packed |= (b as usize) << (i * 8);
        }
        Ok((n, packed))
    }

    fn write_bulk(&mut self, fd: usize, src: &[u8], caller: TaskId) -> Result<usize, Errno> {
        let desc = *self.validate_fd(fd, caller)?;
        match desc.kind {
            FdKind::Static(f_idx) if STATIC_FILES[f_idx].path_hash == 3 => {
                if let Ok(s) = core::str::from_utf8(src) {
                    print_str(s);
                }
                Ok(src.len())
            }
            FdKind::Tmp(file_id) => {
                let n = self.tmpfs.write_at(file_id, desc.offset, src, caller)?;
                self.fds[fd].offset += n;
                Ok(n)
            }
            _ => Err(Errno::EPerm),
        }
    }

    fn write(&mut self, fd: usize, packed_data: usize, len: usize, caller: TaskId) -> Result<usize, Errno> {
        let bytes_to_write = len.min(4);
        let mut buf = [0u8; 4];
        for (i, b) in buf[..bytes_to_write].iter_mut().enumerate() {
            *b = ((packed_data >> (i * 8)) & 0xFF) as u8;
        }
        self.write_bulk(fd, &buf[..bytes_to_write], caller)
    }

    fn close(&mut self, fd: usize, caller: TaskId) -> Result<(), Errno> {
        let _ = self.validate_fd(fd, caller)?;
        self.fds[fd].active = false;
        self.fds[fd].owner_task_id = TaskId(0);
        Ok(())
    }

    fn cleanup_task(&mut self, task_id: TaskId) {
        if task_id.as_u64() == 0 {
            return;
        }
        for entry in self.fds.iter_mut() {
            if entry.active && entry.owner_task_id == task_id {
                entry.active = false;
                entry.owner_task_id = TaskId(0);
            }
        }
    }
}

fn encode_dir_entry(name: &[u8], size: usize) -> (usize, [usize; 3]) {
    let nlen = name.len().min(24);
    let clamped_sz = size.min(0xFFFF_FFFF);
    let meta = (clamped_sz << 16) | nlen;
    let mut w = [0usize; 3];
    for (i, &b) in name[..nlen].iter().enumerate() {
        w[i / 8] |= (b as usize) << ((i % 8) * 8);
    }
    (meta, w)
}

impl IpcServer for VfsServer {
    fn handle_call(&mut self, call: &IpcCallItem, answerbox: &Answerbox) -> Result<(), Errno> {
        match call.method {
            VFS_OPEN => {
                let path_hash = call.args[0];
                match self.open(path_hash, call.task_id) {
                    Ok(fd) => {
                        uprintln!("[vfs] Opened file hash: {} -> FD: {}", path_hash, fd);
                        answerbox.answer_ok(call.call_id, fd, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            VFS_READ => {
                let fd = call.args[0];
                let max_len = call.args[1];
                match self.read(fd, max_len, call.task_id) {
                    Ok((bytes_read, packed)) => {
                        answerbox.answer_ok(call.call_id, bytes_read, packed);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            VFS_WRITE => {
                let fd = call.args[0];
                let packed_data = call.args[1];
                let len = call.args[2];
                match self.write(fd, packed_data, len, call.task_id) {
                    Ok(bytes_written) => {
                        answerbox.answer_ok(call.call_id, bytes_written, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            VFS_CLOSE => {
                let fd = call.args[0];
                match self.close(fd, call.task_id) {
                    Ok(()) => {
                        answerbox.answer_ok(call.call_id, 0, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            VFS_STAT => {
                let path_hash = call.args[0];
                if path_hash == 4 {
                    if let Some((_, _, sectors)) = self.ensure_blk() {
                        answerbox.answer_ok(call.call_id, (sectors as usize).saturating_mul(512), 0);
                        return Ok(());
                    }
                }
                for file in STATIC_FILES.iter() {
                    if file.path_hash == path_hash {
                        answerbox.answer_ok(call.call_id, file.content.len(), 0);
                        return Ok(());
                    }
                }
                answerbox.answer_err(call.call_id, Errno::ENoEnt);
                Err(Errno::ENoEnt)
            }
            IPC_M_DATA_WRITE => {
                let req_len = call.args[1];
                if req_len > DATA_XFER_LIMIT {
                    answerbox.answer_err(call.call_id, Errno::EInval);
                    return Err(Errno::EInval);
                }
                let mut rx: Vec<u8> = Vec::new();
                if req_len > 0 {
                    if rx.try_reserve_exact(req_len).is_err() {
                        answerbox.answer_err(call.call_id, Errno::ENoMem);
                        return Err(Errno::ENoMem);
                    }
                    rx.resize(req_len, 0);
                }
                let actual_len = match answerbox.read_call_data(call.call_id, &mut rx[..req_len]) {
                    Ok(n) => n,
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        return Err(err);
                    }
                };
                let payload = &rx[..actual_len];
                let sub_op = call.args[3];
                let res = match sub_op {
                    VFS_CREATE => self
                        .tmpfs
                        .create_or_truncate(payload, call.task_id)
                        .and_then(|fid| self.alloc_fd(FdKind::Tmp(fid), call.task_id)),
                    VFS_OPEN => self.open_path(payload, call.task_id),
                    VFS_UNLINK => self.tmpfs.unlink(payload, call.task_id).map(|()| 0),
                    0 | VFS_WRITE_BULK => self.write_bulk(call.args[2], payload, call.task_id),
                    _ => Err(Errno::ENotSup),
                };
                match res {
                    Ok(val) => {
                        answerbox.answer_ok(call.call_id, val, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            IPC_M_DATA_READ => {
                let sub_op = call.args[3];
                if sub_op != 0 && sub_op != VFS_READ_BULK {
                    answerbox.answer_err(call.call_id, Errno::ENotSup);
                    return Err(Errno::ENotSup);
                }
                let fd = call.args[2];
                let max_len = call.args[1].min(DATA_XFER_LIMIT);
                let mut tx: Vec<u8> = Vec::new();
                if max_len > 0 {
                    if tx.try_reserve_exact(max_len).is_err() {
                        answerbox.answer_err(call.call_id, Errno::ENoMem);
                        return Err(Errno::ENoMem);
                    }
                    tx.resize(max_len, 0);
                }
                match self.read_bulk(fd, &mut tx[..max_len], call.task_id) {
                    Ok(n) => {
                        answerbox.answer_data(call.call_id, &tx[..n]);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            VFS_LIST => {
                let idx = call.args[0];
                if let Some(file) = STATIC_FILES.get(idx) {
                    let (meta, w) = encode_dir_entry(file.name, file.content.len());
                    answerbox.answer(call.call_id, Errno::EOk, meta, w[0], w[1], w[2]);
                    return Ok(());
                }
                let mut tmp_idx = idx - STATIC_FILES.len();
                if let Some((_, _, sectors)) = self.ensure_blk() {
                    if tmp_idx == 0 {
                        let sz = (sectors as usize).saturating_mul(512);
                        let (meta, w) = encode_dir_entry(b"/dev/blk0", sz);
                        answerbox.answer(call.call_id, Errno::EOk, meta, w[0], w[1], w[2]);
                        return Ok(());
                    }
                    tmp_idx -= 1;
                }
                if let Some(tf) = self.tmpfs.files.get(tmp_idx) {
                    let (meta, w) = encode_dir_entry(&tf.path, tf.data.len());
                    answerbox.answer(call.call_id, Errno::EOk, meta, w[0], w[1], w[2]);
                    return Ok(());
                }
                answerbox.answer_err(call.call_id, Errno::ENoEnt);
                Err(Errno::ENoEnt)
            }
            VFS_RING_BENCH => {
                if BENCH_BUSY
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    answerbox.answer_err(call.call_id, Errno::EBusy);
                    return Err(Errno::EBusy);
                }
                let count = call.args[0].max(1).min(200_000);
                let Ok(va) = sys_as_area_create(VirtAddr(0), 4096, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER) else {
                    BENCH_BUSY.store(false, Ordering::Release);
                    answerbox.answer_err(call.call_id, Errno::ENoMem);
                    return Err(Errno::ENoMem);
                };
                // SAFETY: `va` is a fresh 4KB RW page; `16`-byte `[u64; 2]` slots -> capacity 128.
                let ok = unsafe { SpscShmRing::init_in_place(va.0 as *mut u8, 4096, 16).is_some() };
                if !ok {
                    let _ = sys_as_area_destroy(va);
                    BENCH_BUSY.store(false, Ordering::Release);
                    answerbox.answer_err(call.call_id, Errno::EInval);
                    return Err(Errno::EInval);
                }
                match sys_ipc_share_out_for_call(call.call_id, va, 4096) {
                    Ok(token) => {
                        BENCH_WORKER_START.reset(0);
                        BENCH_RING_VA.store(va.0, Ordering::Release);
                        BENCH_MSG_COUNT.store(count, Ordering::Release);
                        if sys_thread_create(vfs_ring_bench_worker as *const () as usize, 0).is_err() {
                            BENCH_RING_VA.store(0, Ordering::Release);
                            BENCH_MSG_COUNT.store(0, Ordering::Release);
                            let _ = sys_as_area_destroy(va);
                            BENCH_BUSY.store(false, Ordering::Release);
                            answerbox.answer_err(call.call_id, Errno::ENoMem);
                            return Err(Errno::ENoMem);
                        }
                        BENCH_WORKER_START.signal(1);
                        answerbox.answer(call.call_id, Errno::EOk, token, 4096, count, 0);
                        Ok(())
                    }
                    Err(err) => {
                        let _ = sys_as_area_destroy(va);
                        BENCH_BUSY.store(false, Ordering::Release);
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            IPC_M_PHONE_HUNGUP => {
                if call.task_id.as_u64() != 0 {
                    self.cleanup_task(call.task_id);
                }
                if !call.is_notification {
                    answerbox.answer_ok(call.call_id, 0, 0);
                }
                Ok(())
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
    uprintln!("[vfs] QuarkOS Virtual File System started (Service: {})", SERVICE_VFS);
    uprintln!("=======================================================");

    let ns_phone = Phone::ns();
    let _ = ns_phone.register_service(SERVICE_VFS);

    let vfs = VfsServer::new();
    run_event_loop(vfs);
}

quark_rt::entry!(main);
