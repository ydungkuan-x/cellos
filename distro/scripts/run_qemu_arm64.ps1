# Self-Contained QEMU Runner Script for ARM64 (AArch64)
param(
    [switch]$DebugKernel,
    [switch]$Gui
)

$DistroDir = Split-Path -Parent $PSScriptRoot
$RootDir = Split-Path -Parent $DistroDir
$DistArch = Join-Path $RootDir "dist\arm64"

$KernelImg = if ($DebugKernel) { Join-Path $DistArch "kernel.elf" } else { Join-Path $DistArch "quark.img" }
$Initrd = Join-Path $DistArch "initrd.tar"

$QemuArgs = @("-M", "virt", "-cpu", "cortex-a53", "-m", "512M", "-kernel", $KernelImg, "-initrd", $Initrd)
if ($Gui) {
    $QemuArgs += @("-device", "ramfb", "-device", "virtio-keyboard-device", "-device", "virtio-tablet-device", "-serial", "stdio")
} else {
    $QemuArgs += @("-nographic")
}

Write-Host "Executing: qemu-system-aarch64 $($QemuArgs -join ' ')" -ForegroundColor Cyan
qemu-system-aarch64 @QemuArgs
