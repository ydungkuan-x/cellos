# Self-Contained CI Cross-Compilation & QEMU E2E Verification Script (3-Layer Layout)
$ErrorActionPreference = "Continue"

$DistroDir = Split-Path -Parent $PSScriptRoot
$RootDir = Split-Path -Parent $DistroDir
$AbiDir = Join-Path $RootDir "abi"
$KernelDir = Join-Path $RootDir "kernel"
$UspaceDir = Join-Path $RootDir "uspace"

$ArchPairs = @(
    @{ Kernel = "aarch64-unknown-none-softfloat"; Uspace = "aarch64-unknown-none" },
    @{ Kernel = "riscv64imac-unknown-none-elf"; Uspace = "riscv64gc-unknown-none-elf" }
)

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " QuarkOS 4-Layer CI Matrix (abi | kernel | uspace | distro) " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

Push-Location $RootDir
try {
    Write-Host "`n>>> Running abi host tests..." -ForegroundColor Yellow
    Push-Location $AbiDir
    cargo test
    $abiCode = $LASTEXITCODE
    Pop-Location
    if ($abiCode -ne 0) { exit $abiCode }

    foreach ($pair in $ArchPairs) {
        $kTarget = $pair.Kernel
        $uTarget = $pair.Uspace
        Write-Host "`n>>> PAIR: kernel=$kTarget | uspace=$uTarget <<<" -ForegroundColor Yellow

        Write-Host "  Checking kernel layer ($kTarget)..." -NoNewline
        Push-Location $KernelDir
        cargo check --workspace --target $kTarget 2>&1 | Out-Null
        $ok = ($LASTEXITCODE -eq 0)
        Pop-Location
        if ($ok) { Write-Host " [PASS]" -ForegroundColor Green }
        else { Write-Host " [FAIL]" -ForegroundColor Red; exit 1 }

        Write-Host "  Checking uspace layer ($uTarget)..." -NoNewline
        Push-Location $UspaceDir
        cargo check --workspace --target $uTarget 2>&1 | Out-Null
        $ok = ($LASTEXITCODE -eq 0)
        Pop-Location
        if ($ok) { Write-Host " [PASS]" -ForegroundColor Green }
        else { Write-Host " [FAIL]" -ForegroundColor Red; exit 1 }
    }

    Write-Host "`n>>> Building full distro images (distro xtask build --arch all)..." -ForegroundColor Yellow
    Push-Location $DistroDir
    cargo run --package xtask -- build --arch all
    $buildCode = $LASTEXITCODE
    Pop-Location
    if ($buildCode -ne 0) { exit $buildCode }

    Write-Host "`n>>> Running End-to-End QEMU CI Matrix (debug + release)..." -ForegroundColor Yellow
    Push-Location $DistroDir
    cargo run --package xtask -- test --arch all --profile minimal
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo run --package xtask -- test --arch arm64 --profile minimal --gic-version 3
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo run --package xtask -- test --arch arm64 --profile minimal --gic-version 3 --cpu max
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo run --package xtask -- test --arch arm64 --profile minimal --gic-version 3 --cpu max --iommu smmuv3
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo run --package xtask -- test --arch all --profile desktop
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo run --package xtask -- test --arch all --profile desktop --release
    $testCode = $LASTEXITCODE
    Pop-Location
    exit $testCode
} finally {
    Pop-Location
}
