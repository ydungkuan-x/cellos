# Kiến Trúc Hệ Điều Hành Microkernel HelenOS Rust (Pure 64-Bit)
**Đích hỗ trợ:** ARM64 (`aarch64-unknown-none-softfloat`), RISC-V 64 (`riscv64imac-unknown-none-elf`)  
**Tham chiếu C:** `reference/helenos-master/` (Bảo toàn tuyệt đối, không chỉnh sửa)

---

## 1. Cấu Trúc 2 Dự Án Độc Lập (Mô Hình Kernel + UAPI)

Hệ thống gồm đúng **2 Cargo workspace độc lập** (không gộp kernel và userspace vào một workspace ở root):

```text
<workspace-root>/
├── kernel/                      # [REPO 1] Lõi Microkernel độc lập + hợp đồng ABI
│   ├── Cargo.toml               # Workspace chỉ chứa ["abi", "kernel"]
│   ├── abi/                     # Crate hợp đồng (#![no_std]) — UAPI chuẩn #[repr(C)]
│   └── kernel/                  # Lõi Microkernel (#![no_std], #![no_main]) — gồm cả early boot entry
│
└── uspace/                      # [REPO 2] Toàn bộ Userspace, Drivers & Công cụ build/test
    ├── Cargo.toml               # Workspace độc lập, CHỈ phụ thuộc `../kernel/abi`
    ├── distro.toml              # Cấu hình đóng gói server/driver vào initrd.tar (minimal / desktop)
    ├── libs/                    # helen-rt, helen-ipc, helen-drv, helen-gui
    ├── servers/                 # ns, init, devman, vfs, display
    ├── drivers/                 # uart-drv, fb-drv, input-drv
    ├── apps/                    # hsh, desktop
    └── xtask/                   # CLI build kernel + uspace, đóng gói initrd.tar và chạy QEMU CI
```

- **Quy tắc cô lập**: Mọi crate trong `uspace/` CHỈ được phép phụ thuộc `kernel/abi` (`helenos-abi`), tuyệt đối không chạm mã nguồn `kernel/kernel/`.
- **Boot hợp nhất vào Kernel**: `kernel/kernel` tích hợp sẵn entry boot cho cả 2 kiến trúc (`ARM64` với 64-byte Linux `Image` header + ELF64 tại `0x4008_0000`; `RISC-V 64` trực tiếp từ OpenSBI tại `0x8020_0000`), phân tích DTB + `initrd.tar` trực tiếp qua `early_boot_handoff` và không cần bootloader trung gian tách rời.

---

## 2. Ma Trận Khác Biệt Giữa 2 Kiến Trúc 64-Bit

| Đặc tính | ARM64 (`aarch64-unknown-none-softfloat`) | RISC-V 64 (`riscv64imac-unknown-none-elf`) |
| :--- | :--- | :--- |
| **Word Size** | 64-bit (`usize = u64`) | 64-bit (`usize = u64`) |
| **Load / Boot Entry** | `0x4008_0000` (ARM64 Linux `Image` + ELF64) | `0x8020_0000` (OpenSBI S-mode ELF64) |
| **Paging / MMU** | 4-level paging (L0..L3, `TTBR0_EL1`) | Sv39 3 cấp (VPN2..VPN0, `satp`) |
| **Privilege Levels** | EL0 (User), EL1 (Kernel) | U-mode (User), S-mode (Kernel) |
| **Syscall Trap** | `svc #0` | `ecall` |
| **Syscall Registers** | `id: x8`, `args: x0..x5`, `ret: x0` | `id: a7`, `args: a0..a5`, `ret: a0` |
| **Interrupt Controller** | GICv2 (Distributor + CPU IF, định tuyến SPI về CPU0) | PLIC + OpenSBI Timer (ACLINT) |
| **Default UART MMIO** | PL011 tại `0x0900_0000`, IRQ 33 | NS16550A tại `0x1000_0000`, IRQ 10 |

---

## 3. Cơ Chế Microkernel & DDI Cốt Lõi

### A. Hardware Abstraction Layer (HAL)
Toàn bộ phần cứng được trừu tượng hóa tại `kernel/kernel/src/hal/mod.rs`:
- `ConsoleHal`, `CpuHal`, `MmuHal`, `InterruptHal`, `ContextHal`.

### B. Cách ly bộ nhớ, Capability & IPC Blocking
- Mỗi `Task` có `AddressSpace` tách biệt (ARM64 L0..L3 / RISC-V Sv39) với kiểm tra chồng lấn vùng nhớ và refcount frame vật lý cho `IPC_M_SHARE_OUT` / `IPC_M_SHARE_IN`.
- `WaitQueue` thực hiện chuyển trạng thái `Blocked <-> Ready` thật qua scheduler (`wfi` khi idle).
- `sys_ipc_wait` tách riêng chế độ chờ call/IRQ (`wait_for_call`) và chờ reply khớp `call_id` (`wait_for_answer`).

### C. Driver & GUI Hoàn Toàn Ở User-Space (`uspace/`)
- Kernel không chứa driver đồ họa hay xử lý chuột/phím; chỉ cung cấp DDI primitives (`SYS_PHYS_MEM_MAP`, `SYS_DMAMEM_ALLOC`, `SYS_IRQ_REGISTER`, `SYS_IRQ_ACK`, `SYS_SYSINFO_GET`).
- `fb-drv` cấu hình QEMU `etc/ramfb` (480x640 XRGB8888) từ user space; `input-drv` xử lý VirtIO-input qua IRQ forwarding; `display` tổng hợp khung hình & con trỏ qua IPC shared memory; `desktop` dựng giao diện Symbian S60 hoàn toàn ở Ring 3/EL0/U-mode.

---

## 4. Quy Trình Phát Triển & Kiểm Thử

### Kiểm thử Repo 1 (`kernel/`)
```powershell
Set-Location kernel
cargo test -p helenos-abi
cargo check --workspace --target aarch64-unknown-none-softfloat
cargo check --workspace --target riscv64imac-unknown-none-elf
```

### Phát triển & Kiểm thử Repo 2 (`uspace/`)
```powershell
Set-Location uspace
cargo check --workspace --exclude xtask --target aarch64-unknown-none-softfloat
cargo check --workspace --exclude xtask --target riscv64imac-unknown-none-elf
cargo xtask build --arch all
cargo xtask test --arch all
```
Để thêm server hoặc driver mới: tạo crate trong `uspace/servers/` hoặc `uspace/drivers/`, chỉ khai báo `helenos-abi = { path = "../../../kernel/abi" }`, thêm vào `uspace/Cargo.toml` (`members` & `default-members`), và bật tên binary trong `uspace/distro.toml`.
