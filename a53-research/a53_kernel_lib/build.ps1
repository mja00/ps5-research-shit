param(
    [string]$SceSdkRoot = 'E:\SCE_PS5\Prospero SDKs\14.000_comp',
    [string]$PayloadSdkRoot = (Join-Path $PSScriptRoot '..\deps\ps5-payload-sdk-v0.45\ps5-payload-sdk'),
    [string]$Main = 'main.c',
    [string]$OutElf = '',
    [switch]$UseSonyClang   # internal/private builds only — public payloads use the generic clang
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$compiler = Join-Path $SceSdkRoot 'host_tools\bin\prospero-clang.exe'
$archiver = Join-Path $SceSdkRoot 'host_tools\bin\prospero-llvm-ar.exe'
$sysroot = Join-Path $PayloadSdkRoot 'target'
$include = Join-Path $sysroot 'include'
$buildDir = Join-Path $PSScriptRoot '.build'

foreach ($required in @($compiler, $archiver, $include, (Join-Path $include 'ps5\kernel.h'), (Join-Path $include 'ps5\payload.h'))) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Required SDK component not found: $required"
    }
}

New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
# Public payloads: 100% non-official toolchain (the generic LLVM clang).
# -UseSonyClang switches to the SCE compiler for internal/private builds only.
if ($UseSonyClang) {
    $ccompiler = $compiler
    Write-Output "Compiler: Sony prospero-clang (INTERNAL build)"
} else {
    $ccompiler = 'C:\Program Files\LLVM\bin\clang.exe'
    if (-not (Test-Path -LiteralPath $ccompiler)) {
        throw "Generic clang not found: $ccompiler"
    }
    Write-Output "Compiler: generic LLVM clang (PUBLIC build)"
}
$flags = @(
    '-target', 'x86_64-sie-ps5',
    '-std=c11', '-O2',
    '-fno-stack-protector', '-fno-plt', '-femulated-tls',
    '-isysroot', $PayloadSdkRoot,
    '-isystem', $include
)

$librarySources = @('a53_kernel_lib.c', 'a53mm_mapper.c', 'a53_dump_stream.c', 'a53_spec_enum.c')
$objects = @()
foreach ($source in @($librarySources + $Main)) {
    $sourcePath = Join-Path $PSScriptRoot $source
    $objectPath = Join-Path $buildDir ([IO.Path]::GetFileNameWithoutExtension($source) + '.o')
    & $ccompiler @flags -c $sourcePath -o $objectPath
    if ($LASTEXITCODE -ne 0) {
        throw "Compilation failed for $source (exit $LASTEXITCODE)."
    }
    if ($source -ne $Main) { $objects += $objectPath }
}

$archivePath = Join-Path $buildDir 'liba53kernel.a'
& $archiver rcs $archivePath @objects
if ($LASTEXITCODE -ne 0) {
    throw "Archive creation failed (exit $LASTEXITCODE)."
}

$outputPath = Join-Path $PSScriptRoot 'liba53kernel.a'
Copy-Item -LiteralPath $archivePath -Destination $outputPath -Force
Write-Output "Created $outputPath"
Write-Output 'Archive members: a53_kernel_lib.o, a53mm_mapper.o, a53_dump_stream.o, a53_spec_enum.o'
Write-Output "main object was compiled separately and is not part of the library."

if ($OutElf -ne '') {
    $elfPath = Join-Path $PSScriptRoot $OutElf
    # Payload link recipe (matches the *_psd.elf builds): generic LLVM clang with the
    # PS5 target. SCE_PROSPERO_SDK_DIR points at the payload SDK so the driver
    # auto-appends target/lib/crt1.o (do NOT pass crt1.o explicitly — clang >= 20
    # appends it, which duplicates symbols otherwise). Entry must resolve to _start.
    $genericClang = 'C:\Program Files\LLVM\bin\clang.exe'
    if (-not (Test-Path -LiteralPath $genericClang)) {
        throw "Generic clang not found: $genericClang"
    }
    $sdk = $PayloadSdkRoot
    $env:SCE_PROSPERO_SDK_DIR = $sdk
    # The PS5 driver must find the GENERIC lld (SCE prospero-lld is too old for
    # --default-script/-emit-jump-table-sizes-section). LLVM bin dir + SDK win dir first.
    $env:PATH = (Split-Path $genericClang) + ';' + (Join-Path $sdk 'win') + ';' + $env:PATH
    $objs = @((Join-Path $buildDir ([IO.Path]::GetFileNameWithoutExtension($Main) + '.o'))) + $objects
    & $genericClang `
        --start-no-unused-arguments `
        '-target', 'x86_64-sie-ps5' `
        -isysroot $sdk `
        -isystem (Join-Path $sdk 'target\include') `
        -L (Join-Path $sdk 'target\lib') `
        -L (Join-Path $sdk 'target\user\homebrew\lib') `
        -fno-stack-protector -fno-plt -femulated-tls `
        -lc -lkernel_web `
        --end-no-unused-arguments `
        @objs `
        -o $elfPath `
        '-Wl,-e,_start' `
        --start-no-unused-arguments `
        -lSceLibcInternal -lSceNet `
        --end-no-unused-arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Link failed for $OutElf (exit $LASTEXITCODE)."
    }
    Write-Output "Created $elfPath"
}


