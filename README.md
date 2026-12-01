# HelenOS Rust Port (Pure 64-Bit: ARM64 / RISC-V 64)

Dự án port hệ điều hành microkernel **HelenOS** sang **Rust Bare-Metal** thuần 64-bit, hỗ trợ đồng thời 2 kiến trúc:
- **ARM64**: `aarch64-unknown-none-softfloat` (Cortex-A53 / AArch64 4-level paging, GICv2, ARM64 Linux Image + ELF64)
- **RISC-V 64**: `riscv64imac-unknown-none-elf` (QEMU `virt` / RV64IMAC Sv39 paging, OpenSBI S-mode `0x80200000`, PLIC)

---

## 1. Cấu Trúc 2 Dự Án Độc Lập (Mô Hình Kernel + UAPI)

Hệ thống gồm đúng **2 dự án Cargo độc lập hoàn toàn**:
```text
<workspace-root>/
├── kernel/                      # [REPO 1] Lõi Microkernel độc lập + hợp đồng ABI
│   ├── Cargo.toml               # Workspace chỉ chứa ["abi", "kernel"]
│   ├── abi/                     # Crate hợp đồng (#![no_std]) — UAPI chuẩn #[repr(C)]
│   └── kernel/                  # Lõi Microkernel (#![no_std], #![no_main]) — gồm cả early boot entry
│
└── uspace/                      # [REPO 2] Toàn bộ Userspace, Drivers & Công cụ build/test
    ├── Cargo.toml               # Workspace độc lập, CHỈ phụ thuộc `../kernel/abi`
    ├── distro.toml              # Cấu hình module đóng gói initrd.tar (minimal / desktop)
    ├── libs/                    # helen-rt, helen-ipc, helen-drv, helen-gui
    ├── servers/                 # ns, init, devman, vfs, display
    ├── drivers/                 # uart-drv, fb-drv, input-drv
    ├── apps/                    # hsh, desktop
    └── xtask/                   # CLI build kernel + uspace, đóng gói initrd.tar và chạy QEMU CI
```

---

## 2. Hướng Dẫn Sử Dụng Nhanh

### Yêu Cầu Môi Trường
- Rust toolchain với 2 target 64-bit:
  ```powershell
  rustup target add aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf
  ```
- QEMU: `qemu-system-aarch64`, `qemu-system-riscv64` (và `rust-objcopy` từ `cargo-binutils` / `llvm-tools` cho ARM64 image).

### Đóng Gói Artifacts (`dist/arm64/` và `dist/riscv64/`)
Từ thư mục `uspace/`:
```powershell
cargo xtask build --arch all
```
(Hoặc `--profile minimal` để build cấu hình headless không GUI.)

Các artifact xuất ra tại:
- `dist/arm64/`: `kernel.elf`, `helenos.img`, `initrd.tar`
- `dist/riscv64/`: `kernel.elf`, `helenos.img`, `initrd.tar`

### Khởi Chạy Tương Tác QEMU
Từ thư mục `uspace/`:
```powershell
# Chạy ARM64 với giao diện Symbian S60 GUI (ramfb + VirtIO input)
cargo xtask run --arch arm64 --gui

# Chạy ARM64 chỉ terminal serial
cargo xtask run --arch arm64

# Chạy RISC-V 64 với GUI / serial
cargo xtask run --arch riscv64 --gui
cargo xtask run --arch riscv64
```

### Chạy Kiểm Thử Tự Động QEMU CI Matrix (2 Kiến Trúc)
Từ thư mục `uspace/`:
```powershell
cargo xtask test --arch all
```
Kịch bản kiểm thử 4 dấu mốc sinh tồn trên cả `arm64` và `riscv64`:
1. **Milestone 1**: Early Boot (`[kernel] Entered early kernel entry`) -> Kernel Init & MMU + Hardening Self-Tests
2. **Milestone 2**: User-Space ELF Load & User Mode Entry (`ns`, `init`)
3. **Milestone 3**: Microkernel IPC & DDI (`ns`, `devman`, `uart-drv`)
4. **Milestone 4**: Architecture-Specific User Shell (`hsh`) Verification

### Kiểm Tra Toàn Bộ 2 Repo
```powershell
powershell -ExecutionPolicy Bypass -File uspace/xtask/scripts/ci_test_all.ps1
```

---

## 3. Tài Liệu Chi Tiết
- Chi tiết kiến trúc 2 repo và hướng dẫn phát triển: xem [ARCHITECTURE.md](file:///c:/Users/ydung/OneDrive/M%C3%A1y%20t%C3%ADnh/CellOS/kernel/ARCHITECTURE.md).
- Bản đồ đối chiếu từ HelenOS C sang Rust: xem [PORTING_MAP.md](file:///c:/Users/ydung/OneDrive/M%C3%A1y%20t%C3%ADnh/CellOS/kernel/PORTING_MAP.md).
