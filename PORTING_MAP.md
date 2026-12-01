# HELENOS TO RUST PORTING MAP & ARCHITECTURAL AUDIT
**Targets (Pure 64-Bit):** ARM64 (`aarch64-unknown-none-softfloat`), RISC-V 64 (`riscv64imac-unknown-none-elf`)  
**Reference Source:** `reference/helenos-master/`

---

## 1. Phân hệ HelenOS C và Cấu Trúc 2 Repo Rust Đích

| Phân hệ mã nguồn C (`reference/helenos-master/`) | Vị trí Rust đích | Mục đích & Trách nhiệm |
| :--- | :--- | :--- |
| **`abi/include/abi/`** & **`abi/arch/{arm64,riscv64}/`** | **`kernel/abi/`** (`#![no_std]`) | **Crate Hợp đồng ABI (UAPI)**:<br>- Newtypes `PhysAddr(u64)`, `VirtAddr(usize)`, `CapHandle(u32)`, `TaskId(u64)`, `ThreadId(u64)`, `Asid(u16)`.<br>- `Errno`, `SyscallId`, `IpcCall`/`IpcAnswer`/`IpcData`, `BootInfo`, `AreaFlags`, hằng số ELF64 kiến trúc (`BOOT_OFFSET`: `0x4008_0000` / `0x8020_0000`). |
| **`kernel/generic/src/`**, **`kernel/arch/{arm64,riscv64}/`** & **`boot/{generic,arch}/`** | **`kernel/kernel/`** (`#![no_std]`, `#![no_main]`) | **Microkernel Hợp Nhất Early Boot**:<br>- Early boot trực tiếp (`ARM64` Linux `Image` + ELF64; `RISC-V 64` OpenSBI S-mode `0x8020_0000`), phân tích FDT + initrd USTAR qua `early_boot_handoff`.<br>- Quản lý không gian địa chỉ, Sv39 & ARM64 4-level paging, bộ lập lịch blocking `WaitQueue`, IPC `Answerbox`/`Phone`, DDI IRQ/MMIO/DMA/SHM. |
| **`uspace/lib/c/`** | **`uspace/libs/`** (`helen-rt`, `helen-ipc`, `helen-drv`, `helen-gui`) | **Thư viện Nền User-Space**:<br>- Entry `_start`, allocator 4 MiB gộp block chống phân mảnh, syscall wrappers (`svc #0`/`ecall`), IPC client/server, DDI driver helpers, đồ họa 2D. |
| **`uspace/srv/{ns,devman,vfs,hid/display}/`** | **`uspace/servers/`** (`ns`, `init`, `devman`, `vfs`, `display`) | **Hệ Thống Microkernel Multiserver**:<br>- Naming Service, Device Manager, VFS, Init coordinator, Display Compositor qua IPC shared memory. |
| **`uspace/drv/`** (`uart`, `kfb`, `input`) | **`uspace/drivers/`** (`uart-drv`, `fb-drv`, `input-drv`) | **Driver Phần Cứng Cách Ly User Mode**:<br>- UART PL011/NS16550A, Framebuffer QEMU `etc/ramfb`, VirtIO-input (`virtio-keyboard`/`virtio-tablet`) nhận IRQ qua DDI IPC notification. |
| **`uspace/app/`** (`bdsh`, desktop apps) | **`uspace/apps/`** (`hsh`, `desktop`) | **Ứng Dụng Người Dùng**:<br>- Shell tích hợp `hsh` và Desktop Symbian S60 (480x640) tương tác chuột/phím qua thuần IPC. |
| Build system & QEMU test harness | **`uspace/xtask/`** & **`uspace/distro.toml`** | **CLI Build, Đóng Gói `initrd.tar` & CI**:<br>- Biên dịch độc lập 2 repo (`kernel/kernel` + `uspace`), đóng gói profile `minimal`/`desktop`, tạo `helenos.img` và chạy QEMU CI. |

---

## 2. Bảng Đối Chiếu Kiến Trúc Phần Cứng 64-Bit

| Đặc tính kỹ thuật | ARM64 (`aarch64-unknown-none-softfloat`) | RISC-V 64 (`riscv64imac-unknown-none-elf`) |
| :--- | :--- | :--- |
| **Word size / `PhysAddr`** | 64-bit (`usize = u64`), `PhysAddr(u64)` | 64-bit (`usize = u64`), `PhysAddr(u64)` |
| **Entry vật lý Kernel** | `0x4008_0000` (ARM64 Linux `Image` header + ELF64) | `0x8020_0000` (OpenSBI S-mode direct entry) |
| **MMU / Phân trang** | 4-level paging (`L0..L3`, `TTBR0_EL1`) | 3-level Sv39 (`VPN[2..0]`, `satp`) |
| **Mức đặc quyền** | `EL0` (User), `EL1` (Kernel) | `U-mode` (User), `S-mode` (Kernel) |
| **Bộ điều khiển ngắt** | GICv2 (định tuyến SPI về CPU0 qua `GICD_ITARGETSR`) | PLIC + OpenSBI Timer |
| **Lệnh Syscall & Thanh ghi** | `svc #0` (`x8`: sysno, `x0..x5`: args, `x0`: ret) | `ecall` (`a7`: sysno, `a0..a5`: args, `a0`: ret) |
| **ELF Machine Type** | `EM_AARCH64 = 183` | `EM_RISCV = 243` |
