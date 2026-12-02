# Self-Contained QEMU Runner Script for RISC-V 64
param(
    [switch]$DebugKernel,
    [switch]$Gui
)

$DistroDir = Split-Path -Parent $PSScriptRoot
$RootDir = Split-Path -Parent $DistroDir
$DistArch = Join-Path $RootDir "dist\riscv64"

$KernelImg = if ($DebugKernel) { Join-Path $DistArch "kernel.elf" } else { Join-Path $DistArch "quark.img" }
$Initrd = Join-Path $DistArch "initrd.tar"

$QemuArgs = @("-M", "virt", "-m", "512M", "-bios", "default", "-kernel", $KernelImg, "-initrd", $Initrd)
if ($Gui) {
    $QemuArgs += @("-device", "ramfb", "-device", "virtio-keyboard-device", "-device", "virtio-tablet-device", "-serial", "stdio")
} else {
    $QemuArgs += @("-nographic")
}

Write-Host "Executing: qemu-system-riscv64 $($QemuArgs -join ' ')" -ForegroundColor Cyan
qemu-system-riscv64 @QemuArgs
