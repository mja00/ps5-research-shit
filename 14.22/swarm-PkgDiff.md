# swarm-PkgDiff — Blue Prince (PPSA25009) vs Katamari (PPSA21906) package & SELF diff

Scope: **static, read-only** comparison of the two backup fPKGs to find Blue-Prince-only properties that a
P2/P3 or kernel/SELF path would treat differently. No console contact, no builds, no kstuff edits.

Artifacts/inputs:
* Blue Prince: `/home/matta/Downloads/EP2187-PPSA25009_00-BLUEPRINCE000000-A0201-V0201.pkg` (2,301,575,214 B)
* Katamari: `/home/matta/Downloads/PPSA21906-app0_Once_Upon_A_KATAMARI.pkg` (2,656,015,917 B)
* `pkg-to-anyps5` v0.2.5 only used to decode the NAPS/Kraken inner image and list/extract files; FIH, CNT,
  outer PFS superblock/dinodes/file payloads were parsed directly in Python from the PKGs.
* 14.00 `.data` dump check: `dumps/14.00/kernel_14.00.bin`, file offset = kdata offset + 8 [V, per
  `swarm-PrxPath.md`; note `swarm-PrxPath.md` calls the three fake XO libs "sce_module libs", they are actually
  `fakelib/*.sprx` — see table below].
* Tags: [V] observed via our parse/dump/log; [I] inference.

## 1. Package layout side-by-side

| property | Blue Prince | Katamari |
|---|---|---|
| content ID | `EP2187-PPSA25009_00-BLUEPRINCE000000` | `UP0700-PPSA21906_00-MAINGAME00000000` |
| FIH header | format 3, signed byte 0 (debug/fPKG) | format 3, signed byte 0 (debug/fPKG) |
| FIH PFS image | off `0x10000`, size `0x85c70000` (34,247 × 0x10000 blocks) | off `0x10000`, size `0x9b040000` (39,684 × 0x10000 blocks) |
| outer PFS superblock | block index 34222 (rel. `0x85ae0000`), magic `0x1332a0b`, version 2 | block index 39656 (rel. `0x9ae80000`) |
| outer PFS inode table | block 34223, 5 signed-32 dinodes (`0x2c8` each) | block 39657, 5 dinodes |
| outer PFS seed | `PPRPLAIN-NOAUTH!` [V] | `PPRPLAIN-NOAUTH!` [V] |
| outer PFS storage | plaintext block-by-block (XTS never applied) | same |
| outer files | `uroot/pfs_image.dat` size 2,242,314,240 (34,215 × 64K), `uroot/naps_pkg_layout.dat` 412,608 | `pfs_image.dat` 2,598,436,864 (39,649 × 64K), `naps_pkg_layout.dat` 448,952 |
| inner image format | PS5 data-first NAPS (raw modules + Kraken app data; metadata region at end) | same |
| inner file count | 51 under `uroot`, 3.09 GiB logical (12714 NAPS blocks: 4275 stored, 8439 Kraken) | 203 under `uroot`, 2.89 GiB (11979: 5255 stored, 6724 Kraken) |
| CNT offset / remaining region | `0x85c80000` (57,098,286 B) | `0x9b050000` (55,219,757 B) |
| CNT entry count | 28 | 28 |
| outer PFS flags `0xd` on `pfs_image.dat`/`naps_pkg_layout.dat` | both compressed-flag template (stored raw/Kraken per NAPS, not PFSC) | same |
| P2 mount history | license + mount passed in prior console test | mount passed (boots) |

Both packages are the same debug fPKG + data-first-NOAuth outer PFS + data-first inner NAPS container family;
`P2`'s `verifyImage`/ClearKey/cleanup path sees the same geometry and locks. No structural P2 difference was found.

## 2. Loading-relevant app0 inventory and metadata

### 2.1 Executables / SELF PRXs (all SELF/PRX files in each package)

Blue Prince: 14 SELF files; Katamari: 13. Every SELF was located raw in the inner image by its container magic
(`0F 15 3D 1D` = PS4-style `0x4F153D1D`, or `54 14 F5 EE` = PS5 `0xEEF51454`) and mapped by offset/size to the
package file table; sizes below are the package (`uroot`) sizes, not the SELF header `file_size` field (which is
the end of the segment-data area; actual files have a few extra trailing bytes).

| path | Blue PKG size | Kat PKG size | notes |
|---|---:|---:|---|
| `eboot.bin` | 32,584,825 | 37,197,121 | ET_SCE_EXEC `0xfe10` both; FSELF both |
| `sce_module/libc.prx` | 1,875,018 | 1,875,274 | ET_SCE_DYNEXEC `0xfe18` both |
| `sce_module/libSceNpCppWebApi.prx` | 7,895,047 | 7,895,303 | both |
| `sce_module/libSceJobManager.prx` | — | 74,118 | **Kat only** |
| `sce_module/libScePfs.prx` | — | 1,341,599 | **Kat only** |
| `Media/Modules/Il2CppUserAssemblies.prx` / `Il2cppUserAssemblies.prx` | 69,495,599 | 84,451,260 | IL2CPP core; same path differs only in C/c case |
| `Media/Modules/PS5Util.prx` | 23,924 | 7,285 | **Blue header type C = XO-capable; Kat = normal** |
| `Media/Plugins/CommonDialog.prx` | 39,332 | 39,556 | both |
| `Media/Plugins/PSN.prx` | 482,743 | 509,767 | both |
| `Media/Plugins/SaveData.prx` | 32,954 | 33,178 | both |
| `Media/Plugins/lib_burst_generated.prx` | 5,821 | 241,693 | both |
| `Media/Plugins/PS5AudioSpatializer.prx` | 16,647 | — | **Blue only** |
| `Media/Plugins/cri_ware_unity.prx` | — | 3,553,534 | **Kat only** |
| `fakelib/libSceAgc.sprx` | 326,648 | — | **Blue only; XO-capable FSELF** |
| `fakelib/libSceAgcDriver.sprx` | 122,420 | — | **Blue only; XO-capable FSELF** |
| `fakelib/libScePsml.sprx` | 1,524,318 | — | **Blue only; XO-capable FSELF** |
| `sce_sys/about/right.sprx` | 12,539 | 12,752 | Blue = fake FSELF (`ptype=1`); **Kat = retail encrypted `ptype=5`** |

Both are Unity IL2CPP games: both have `Media/Metadata/global-metadata.dat` (Blue 12,075,032 / Kat 14,497,796),
`Media/ScriptingAssemblies.json`, `Media/RuntimeInitializeOnLoads.json`, `Media/boot.config`,
`Media/globalgamemanagers*`, `Media/Resources/mscorlib.dll-resources.dat`; no Mono `Assembly-CSharp.dll`/managed
tree. `il2cpp` / `mono` is not a Blue-vs-Kat differentiator.

### 2.2 `sce_sys` metadata files (app0/CNT)

| file | Blue size | Kat size | note |
|---|---:|---:|---|
| `sce_sys/param.json` | 2,493 | 1,969 | CNT entry `0x2000` plaintext |
| `sce_sys/keystone` | 96 | 96 | both start `keystone` + LE version 3/magic 1 + two HMACs; contents differ |
| `sce_sys/pfs-version.dat` | 10 | 10 | `02.001.000` / `01.000.000` |
| `sce_sys/playgo-chunk.dat` | 5,376 | 416 | CNT entry size `0x1500` / `0x1a0` |
| `sce_sys/playgo-ficm.dat` | 118 | 422 | |
| `sce_sys/playgo-hash-table.dat` | 464 | 1,680 | |
| `sce_sys/playgo-scenario.json` | 2,293 | 795 | |
| `sce_sys/disc_info.dat` | 6,640 | — | **Blue only**; starts `05 00 00 00`, contains title ID `PPSA25009` |
| `sce_sys/license.dat` (CNT `0x0400`) | 1,024 | 1,024 | protected entry keyidx=3 (f2=0x3000); decrypts with default 32-zero passcode |
| `sce_sys/license.info` (CNT `0x0401`) | 512 | 512 | keyidx=4 (f2=0x4000); same structure; Kat has byte `+0x50=0x09`, Blue `+0x50=0x00` |
| `sce_sys/nptitle.dat` (CNT `0x0402`) | 160 | 160 | keyidx=3; `NPTD`, title `PPSA25009_00` vs `PPSA21906_00`, remaining 136 B hashes differ |
| `sce_sys/uds/npbind.dat` (CNT `0x2020`) | 532 | 532 | keyidx=3; decrypted plaintext contains `NPWR46707_00` / `NPWR43016_00`; same structure/lengths; equals trophy2 npbind within each package |
| `sce_sys/trophy2/npbind.dat` (CNT `0x2021`) | 532 | 532 | keyidx=3; same plaintext as uds npbind in that package |

All five protected CNT entries decrypt cleanly with `content_id` + default passcode `"0"*32`, confirming both are
zero-passcode debug fPKGs. No P3/P2 path consumes `nptitle`/`npbind`; sizes and structures match.

### 2.3 `param.json` side-by-side [V]

| field | Blue Prince | Katamari |
|---|---|---|
| `contentId` / `titleId` | `EP2187-PPSA25009_00-BLUEPRINCE000000` / `PPSA25009` | `UP0700-PPSA21906_00-MAINGAME00000000` / `PPSA21906` |
| `contentVersion` / `masterVersion` | `02.001.000` / `01.00` | `01.000.000` / `01.00` |
| `applicationCategoryType` | 0 | 0 |
| `applicationDrmType` | `standard` | `standard` |
| `attribute`, `attribute2`, `attribute3` | 0, 0, 4194304 (`0x400000`) | 0, 0, 4198468 (`0x401044`) |
| `attributePub` | absent | 0 |
| `conceptId` / `contentBadgeType` | `10012002` / 1 | `10010552` / 1 |
| `downloadDataSize` | 1024 | 0 |
| `kernel.flexibleMemorySize` | `1073741824` (1 GiB) | absent |
| `gameIntent.permittedIntents` | `launchActivity` (1 row) | `launchActivity`, `joinSession` (2 rows) |
| `localizedParameters` | default `en-US`, `en-US` | default `en-US`, `en-US`/`es-ES`/`fr-FR` |
| `requiredSystemSoftwareVersion` | `0x0100000000000000` | `0x1140000000000000` |
| `sdkVersion` | `0x0100000000000000` | `0x1000000000000000` |
| `userDefinedParam1/2/3/4` | 0 / absent / absent / 0 | 3 / 0 / 0 / 3 |
| `pubtools.creationDate`, `toolVersion` | `1970-01-01 00:00:00`, `2.79` | `2026-12-04 22:06:56`, `2.79` |
| savedata / trophy / PSN flags | none in param.json | none in param.json |

Savedata/trophy/PSN presence is carried as files/CNT entries, not param keys: both have `save_data.png`,
`trophy2/trophy00.ucp`, `uds/uds00.ucp`, and both `uds/npbind.dat` + `trophy2/npbind.dat`, same sizes; the only
decrypted difference is the NPWR ID and package content IDs. `boot.config` also differs (Blue: content-id-count=1,
init-flags=0, 1920 output, has `Media/platform_native_link.xml`; Kat: content-id-count=4 incl JP/HP/EP/UP, init-flags=2,
3840 output, `gfx-enable-gfx-jobs=1`, `platform-ps5-gfx-renderer=ps5nggc`), all Unity/userland settings; no kernel
auth/SELF path reads them.

## 3. Every SELF/PRX header and segment summary

Header fields parsed per `parse_header_fself` layout: `magic`; bytes 0x04..0x07 (`b4`); dword at +0x08 (`w`, the
category/program_type + high-attribute byte used by the kernel XO gate); u16 header_size/meta_size at 0x0C/0x0E;
u16 `segment_count` at 0x18; u16 header flags at 0x1A. ELF starts at `0x20 + 0x20*segment_count`; `e_type` is
`0xfe10` for eboot, `0xfe18` for dynlib; `(ABI)` is ELF `e_ident[8]` (2 normal, 3 for `right.sprx` both games).
Extended info is at `align16(elf + e_phoff + 56*e_phnum)`: `ptype` is `ex[1]` (1 = FSELF/fake; 5 = Kat
`right.sprx` non-FSELF retail-encrypted), `PAID` is `ex[0]`. All segment tables have 12 entries: six non-blocked
digest entries (indices 0,2,4,6,8,10, size = block_count×0x20, flags `0x..10004`; Kat `right.sprx` `0x..10006`
with encrypted bit 2) and six blocked data entries (indices 1,3,5,7,9,11, flags `0x..2804`; Kat `right` `0x..2806`).
Block size is **0x4000** (16 KiB) for every blocked segment: `digest_size/0x20 == ceil(data_size/0x4000)` was
verified for all 27 files. `blocks (idx:n)` below are the six data-segment block counts in segment-table order.

### 3.1 Blue Prince

| path | PKG size | SELF magic | b4 | w=+8 | hflags | hsz/msz | ELF e_type (ABI) | ext ptype / PAID | data seg blocks (idx:n) | max seg B (blocks) | total blocks | XO gate |
|---|---:|---|---|---|---|---|---|---|---|---|---:|---:|---|
| `eboot.bin` | 32584825 | `0x4F153D1D` (PS4-style) | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe10` (2) | `ptype=1`, `PAID=0x3100000000000002` | 1:1562, 3:204, 5:40, 7:105, 9:76, 11:1 | 25,582,492 (1562) | 1988 | no |
| `Media/Modules/Il2CppUserAssemblies.prx` | 69495599 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:2853, 3:715, 5:95, 7:130, 9:443, 11:1 | 46,741,106 (2853) | 4237 | no |
| `Media/Modules/PS5Util.prx` | 23924 | `0xEEF51454` (PS5) | `10010112` | **`0x10000101`** | `0x32` | `0x530/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:1, 3:1, 5:1, 7:1, 9:1, 11:1 | 16384 (1) | 6 | **YES (FSELF)** |
| `Media/Plugins/CommonDialog.prx` | 39332 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:2, 3:1, 5:1, 7:1, 9:1, 11:1 | 16528 (2) | 7 | no |
| `Media/Plugins/PS5AudioSpatializer.prx` | 16647 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:1, 3:1, 5:1, 7:1, 9:1, 11:1 | 6752 (1) | 6 | no |
| `Media/Plugins/PSN.prx` | 482743 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:15, 3:3, 5:2, 7:1, 9:12, 11:1 | 240432 (15) | 34 | no |
| `Media/Plugins/SaveData.prx` | 32954 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:1, 3:1, 5:1, 7:1, 9:1, 11:1 | 15600 (1) | 6 | no |
| `Media/Plugins/lib_burst_generated.prx` | 5821 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:1, 3:1, 5:1, 7:1, 9:1, 11:1 | 1688 (1) | 6 | no |
| `fakelib/libSceAgc.sprx` | 326648 | `0xEEF51454` | `10010112` | **`0x10000101`** | `0x32` | `0x530/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:6, 3:4, 5:1, 7:7, 9:4, 11:1 | 106376 (7) | 23 | **YES (FSELF)** |
| `fakelib/libSceAgcDriver.sprx` | 122420 | `0xEEF51454` | `10010112` | **`0x10000101`** | `0x32` | `0x530/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:3, 3:2, 5:1, 7:3, 9:1, 11:1 | 47566 (3) | 11 | **YES (FSELF)** |
| `fakelib/libScePsml.sprx` | 1524318 | `0xEEF51454` | `10010112` | **`0x10000101`** | `0x32` | `0x530/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:23, 3:37, 5:1, 7:31, 9:2, 11:1 | 598703 (37) | 95 | **YES (FSELF)** |
| `sce_module/libSceNpCppWebApi.prx` | 7895047 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:254, 3:99, 5:1, 7:1, 9:128, 11:1 | 4,153,872 (254) | 484 | no |
| `sce_module/libc.prx` | 1875018 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x560/0x510` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:70, 3:29, 5:2, 7:1, 9:14, 11:1 | 1,133,872 (70) | 117 | no |
| `sce_sys/about/right.sprx` | 12539 | `0x4F153D1D` | `00010112` | `0x101` | `0x22` | `0x530/0x510` | `0xfe18` (3) | `ptype=1`, fake PAID | 1:1, 3:1, 5:1, 7:1, 9:1, 11:1 | 4336 (1) | 6 | no |

All 14 Blue files: 0 compressed segments, 0 encrypted segments, all six data segments blocked, data flags
`0x..2804` (`(flags & 0x808) == 0x800` passes the kernel `-35` precheck). Largest single segment = 46,741,106 B
(2,853 blocks) in `Il2CppUserAssemblies.prx`; largest eboot segment = 25,582,492 B (1,562 blocks). Total blocked
blocks across the 14 files = 7,026 (eboot 1,988 + Il2Cpp 4,237 + ...).

### 3.2 Katamari

| path | PKG size | SELF magic | b4 | w=+8 | hflags | hsz/msz | ELF e_type (ABI) | ext ptype / PAID | data seg blocks (idx:n) | max seg B (blocks) | total blocks | XO gate |
|---|---:|---|---|---|---|---|---|---|---|---|---:|---:|---|
| `eboot.bin` | 37197121 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe10` (2) | `ptype=1`, fake PAID | 1:1780, 3:252, 5:43, 7:105, 9:87, 11:1 | 29,152,092 (1780) | 2268 | no |
| `Media/Modules/Il2cppUserAssemblies.prx` | 84451260 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:3107, 3:1009, 5:169, 7:170, 9:692, 11:1 | 50,891,815 (3107) | 5148 | no |
| `Media/Modules/PS5Util.prx` | 7285 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:1, 3:1, 5:1, 7:1, 9:1, 11:1 | 2024 (1) | 6 | no |
| `Media/Plugins/CommonDialog.prx` | 39556 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:2, 3:1, 5:1, 7:1, 9:1, 11:1 | 16528 (2) | 7 | no |
| `Media/Plugins/PSN.prx` | 509767 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:16, 3:3, 5:2, 7:1, 9:12, 11:1 | 251552 (16) | 35 | no |
| `Media/Plugins/SaveData.prx` | 33178 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:1, 3:1, 5:1, 7:1, 9:1, 11:1 | 15600 (1) | 6 | no |
| `Media/Plugins/cri_ware_unity.prx` | 3553534 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:130, 3:41, 5:17, 7:1, 9:30, 11:1 | 2,116,512 (130) | 220 | no |
| `Media/Plugins/lib_burst_generated.prx` | 241693 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:11, 3:1, 5:1, 7:3, 9:1, 11:1 | 173328 (11) | 18 | no |
| `sce_module/libSceJobManager.prx` | 74118 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:3, 3:1, 5:1, 7:1, 9:1, 11:1 | 44944 (3) | 8 | no |
| `sce_module/libSceNpCppWebApi.prx` | 7895303 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:254, 3:99, 5:1, 7:1, 9:128, 11:1 | 4,153,872 (254) | 484 | no |
| `sce_module/libScePfs.prx` | 1341599 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:74, 3:8, 5:1, 7:1, 9:1, 11:1 | 1,209,488 (74) | 86 | no |
| `sce_module/libc.prx` | 1875274 | `0xEEF51454` | `00010112` | `0x101` | `0x22` | `0x560/0x610` | `0xfe18` (2) | `ptype=1`, fake PAID | 1:70, 3:29, 5:2, 7:1, 9:14, 11:1 | 1,133,872 (70) | 117 | no |
| `sce_sys/about/right.sprx` | 12752 | `0xEEF51454` | `10010142` | **`0x10000201`** | `0x52` | `0x500/0x630` | `0xfe18` (3) | **`ptype=5`**, `PAID=0x450000000001869f` | 1:1, 3:1, 5:1, 7:1, 9:1, 11:1 | 4336 (1) | 6 | **YES (native, not FSELF)** |

Katamari's 12 fake FSELF files: 0 compressed, 0 encrypted; for all 12 non-right files the six data entries are
blocked `0x..2804` (unencrypted), and none has a non-blocked data segment. `right.sprx` is different: all 12
entries carry encrypted bit `0x2` (`0x..0006` digest entries, `0x..2806` blocked
data entries), extended `ptype=5` (not FSELF), PAID `0x450000000001869f`. Largest Kat segment = 50,891,815 B
(3,107 blocks) in `Il2cppUserAssemblies.prx`; largest eboot segment = 29,152,092 B (1,780 blocks). Total blocked
blocks across the 13 files = 8,409. Katamari's block counts are **larger** than Blue's, so no P3/P1 size threshold
is Blue-specific.

### 3.3 P3 `/ kernel SELF limits against these files

* `parse_header_fself` (fself.c:107) does **not** test the container magic; it only reads `n_entries` at
  header+0x18, finds the ELF at `0x20+0x20*n`, checks phdr bounds, aligns to ext info, and requires `ex[1] == 1`.
  All 14 Blue and 12 Kat FSELFs have `n=12`, ELF at `0x1a0`, `ex[1]=1`; `parse_header_fself` succeeds for both
  magic families. `is_ps4 = (uint8_t)elf[1] < 2` is false for all (ELF ABI byte 2 or 3), so all take the PS5
  authinfo arrays; no Blue/Kat difference there.
* `copy_decrypted_self_blocks` / `decryptSelfBlock` use fixed **0x4000** blocks; `FSELF_P3_MAX_BLOCKS = 8`
  (fself.c:684) is the per-`decryptMultipleSelfBlocks` list cap. Every data segment is blocked and plain; no
  compressed (`0x8`) or encrypted (`0x2`) data segment, and `digest_size/0x20 == ceil(size/0x4000)` matched all
  segments. Kernel's `0x80bd2530` silent `-35` gate (`(flags & 0x808) != 0x800`) therefore passes for every data
  entry; `fself_p3_emulate_block` compressed rejection (`+0x28 != +0x2c`, >0x4000) and
  `fself_p3_emulate_multi` count>8 rejection (`FAIL_BLOCK=0x40`) are never triggered by these files.
* Large totals (Blue 2,853-block largest segment / 4,237 blocks in Il2Cpp; Kat 3,107 / 5,148; Blue eboot 1,562 /
  Kat eboot 1,780) are just more ≤8-block `decryptMultipleSelfBlocks` calls: ceil(1562/8)=196 (matches Blue's
  `[XO] sbl-load-multiple count=0196` in fself5 log) and ceil(1780/8)=223 (matches Kat's count=0223 in the same
  log). Not a failure mode.
* P3 context table `SHARED_FSELF_P3_CTX_SLOTS=64` (shared_area.h:117) vs kernel's 4 auth slots; 14 vs 13 files
  cannot overflow it. Observed fself lines show `last_fail=0x0 deny=0 alias=0`.

## 4. Ranked differences most likely to explain Blue Prince's hang

### H1 (primary): Blue has four **XO-capable fake FSELF PRXs** that Katamari lacks

Files (all `ex[1]=1`, fake PAID `0x3100000000000002`, all data segments blocked/uncompressed):
1. `Media/Modules/PS5Util.prx` — 23,924 B (Blue), header magic `0xEEF51454`, header bytes0x04
   `10010112`, `w=+8 = 0x10000101`, hflags `0x32`, hsz/msz `0x530/0x510` (header region `0xa40`).
2. `fakelib/libSceAgc.sprx` — 326,648 B, same **type-C** header (`w=0x10000101`, hflags `0x32`, hsz/msz `0x530/0x510`).
3. `fakelib/libSceAgcDriver.sprx` — 122,420 B, same type-C header.
4. `fakelib/libScePsml.sprx` — 1,524,318 B, same type-C header.

Katamari has **no** fake XO-capable FSELF: all 12 ordinary Kat FSELFs have `w=0x101` (including its
`Media/Modules/PS5Util.prx`); Kat's only XO-qualifying header is `sce_sys/about/right.sprx` (`w=0x10000201`)
which is `ptype=5` retail/encrypted and is **not** an FSELF, so P3 leaves it native and SAMU, not P3's FSELF
emulation, owns its loads.

Why the kernel treats Blue differently:
* `sceSblAuthMgrIsPS5Title` (`0x8049b7d0`, called by wire gate `0x8083be50` and pager wrapper `0x8083a490`)
  reads the slot header's dword+8 (`w`) and computes
  `xo = ((w>>8)&0xf) + ((w>>20)&0xf00) - 0x101 <= 1` (14.22 decompile in `swarm-PrxPath.md` §3.3).
  For `w=0x101` → unsigned `−0x100`, false (non-XO). For `w=0x10000101` → `0`, **true** (XO-capable).
  For Kat's `ptype=5` right.sprx `w=0x10000201` → `1`, also true, but not FSELF so P3 does not intercept it.
* Even when `xo` is true, the gate clears it if the SELF extended-info PAID is in the 10-entry fallback list at
  `kdata+0x20a4690`. Checked in the 14.00 `.data` dump (`dumps/14.00/kernel_14.00.bin`, file offset
  `0x20a4698 = kdata+0x20a4690+8`): count=10 and the 10 values are
  `0x4400001084c21638, 0x4500001084c21638, 0x4400001084c20e26, 0x4500001084c20e26, 0x4400000e8626b09f,
  0x4500000e8626b09f, 0x4400001084d81dc9, 0x4500001084d81dc9, 0x4400001084d85a49, 0x4500001084d85a49`.
  **`0x3100000000000002` (Blue's fake PAID) is absent**, so all four Blue modules stay XO=true. (Also absent is
  Kat's right.sprx PAID `0x450000000001869f`, but again right is not FSELF.)

Code path this hits for Blue (once Unity/PS5Util/fakelib loads any of those four prx):
* `dynlib_load_prx`/rtld → `vm_fault_wire_range` / pager wrapper sees XO=true and takes the XO wire branch
  (`vm_fault_wire_xo`): `sceSblAuthMgrLoadMultipleBlocks` (P3 site 6) plus
  `vm_page_iommu_nptxo_load_area_map_and_pin` → `sceSblAuthMgrReserveMemory` (site 9, cmd 0x600) and
  `PinExecutableMemory` (site 10, cmd 0x601), then pins the pages execute-only.
* P3 only emulates sites 1–6 for FSELF contexts; sites 7–11 (`FSELF_P3_OTHER`, including ReserveMemory/
  PinExecutableMemory) are **pass-through to SAMU** (fself.c site table `.kind=FSELF_P3_OTHER`, dispatch
  default → `fself_p3_pass_through`). An FSELF context cannot be served by SAMU (that is the premise of P3), and
  its output pages live in the SAMU load area instead of ordinary pages.
* P3's `decryptMultipleSelfBlocks` emulation copies with CPU `memmove` into the output page PA list; in the XO
  route those are SAMU-reserved/load-area pages that get pinned execute-only. The P3 design doc explicitly lists
  this residual risk: an emulated copy through UELF's direct map into XOM/pinned text can be an NPT violation and
  fatal on 14.xx (`14.22/fself-notf-14.00.md` §7; "P3's emulated copy ... is an NPT violation"). No compressed/
  blocked checks explain this (all segments are plain blocked `0x2804`); the difference is the XO path selected
  by the four headers.
* Expected current-build failure signature: Blue eboot itself is non-XO (`w=0x101`), so its exec still logs
  `verify swapped v=0xa70` and `[XO] sbl-load-multiple count=0196`; the hang happens after a later XO-capable
  FSELF module loads. With no NOXO fix, klog would show `[XO] reserve-memory` / `[XO] pin-exec` /
  `load-area-map` lines for that module's load (not in the fself5 eboot stats), `DIAG P3 fself ... deny=0
  last_fail=0x0 live=1`, and then no further P3 lines (userland relay stalls once the game is foreground); if the
  emulated copy itself is the fault, the last synced `/data/kstuff_p3.log` line has `tries > blk + mblk` per the
  P3 doc. This matches the observed Blue hard-hang after EXEC/GFX/BIG_APP with all P3 counters clean.

Fix target already prototyped by peer `PrxPath`: `KSTUFF_FSELF_P3_NOXO=1` intercepts `verifyHeader` when `w`
is XO-capable and writes the FSELF PAID into the kernel's fallback list (`xo_fallback_list_contains_paid`), so
`IsPS5Title` returns 0 and these modules take the ordinary non-XO pager route that P3 handles. Expected NOXO log:
`DIAG P3 relay start (deny=0 noxo=1 ...)`, for each of the four:
`DIAG P3 ev N verify xo id=2 n=11 v=0x10000101`, then
`DIAG P3 ev N+1 verify swapped id=0 n=0 v=0xa40 [I from hsz+msz; observed logs print hsz+msz for v]`,
`DIAG P3 xo eligible=4 listed=1 present=3` (same PAID shared by all four), followed by ordinary
`segment/block/multi emulated` and no FSELF `[XO] reserve-memory`/`pin-exec` stats. (PrxPath's example says
`v=0x530`; our parse gives header bytes `0x530+0x510=0xa40`, which is the same sum form as observed `0xa70` for
Blue's standard `0x560+0x510` and `0xb70` for Kat's `0x560+0x610` files — [I] `v=0xa40` is expected.)

### H2 (medium/low): Blue uses PS4-style SELF container magic on 10 of 14 files, including eboot; Kat uses PS5 magic on 12/13

* Blue: `0x4F153D1D` on eboot, `Media/Modules/Il2CppUserAssemblies.prx`, `Media/Plugins/{CommonDialog,
  PS5AudioSpatializer,PSN,SaveData,lib_burst_generated}`, `sce_module/{libc,libSceNpCppWebApi}`, and
  `sce_sys/about/right.sprx`; only `PS5Util.prx` + `fakelib/*.sprx` use PS5 magic `0xEEF51454` **with type-C
  header** (`hflags 0x32`). Kat: all 12 fake FSELFs use PS5 magic + standard `0x22` header; only `right.sprx` is
  the type-D encrypted `0x52` header.
* P3 `parse_header_fself` never checks magic and uses the embedded ELF ABI byte (2/3 → not PS4) for authinfo, so
  P3's own FSELF path sees these identically; Blue reached `EXEC`/gfx and P3 emulated its eboot with the PS4
  magic. A kernel-side magic-specific branch outside the authmgr (if any) would be a secondary risk not
  demonstrated by the logs. No `-35`/compressed/nonblocked trigger: all data segments are blocked uncompressed
  `0x2804`, and all digest entries are the normal block-digest lists.
* This difference is correlated with, but not independently causal of, H1: the type-C header is what also sets
  `w=0x10000101`.

### H3 (low, opposite direction): Kat's `right.sprx` is retail-encrypted (`ptype=5`), Blue's is a fake FSELF

Kat `sce_sys/about/right.sprx` (12,752 B): magic `0xEEF51454`, b4 `10010142`, `w=0x10000201`, hflags `0x52`,
hsz/msz `0x500/0x630`, `ptype=5`, PAID `0x450000000001869f`, all 12 segment entries have encrypted bit `0x2`
(`0x..0006`/`0x..2806`). Blue `right.sprx` (12,539 B) is a ordinary fake FSELF `ptype=1`, `w=0x101`,
unencrypted `0x..0004`/`0x..2804`. P3 leaves Kat `right.sprx` native (non-FSELF) and emulates Blue's if loaded;
it is the *opposite* of a Blue-only hang cause, and Kat boots with this file present. Mentioned so the table is
not misread as "encrypted segments = hang".

### H4 (low): extra Blue modules and Unity Configuration, no threshold effect

Blue's extra `fakelib/` 3 libs + `Media/Plugins/PS5AudioSpatializer.prx` (and `sce_sys/disc_info.dat`) vs
Kat's extra `Media/Plugins/cri_ware_unity.prx`, `sce_module/libSceJobManager.prx`, `sce_module/libScePfs.prx`
are the only file-set differences. Both are Unity IL2CPP; their normal modules have identical 12-entry segment
layout, and identical program-header type sets for the ordinary dynlibs (14 phdrs: `0x1` LOAD, `0x6474e550`,
`0x6474e552`, `0x7` TLS, `0x61000002` SCE dynlib data, `0x4` NOTE, `0x2` DYNAMIC, `0x6fffff00` SCE comment,
`0x6fffff01` SCE version; eboot differs only at phdr 6 = `0x61000001` runpath; right.sprx has 13 phdrs of the
same type family). No anomalous segment type, and no compressed or malformed data segments. Kat has **more**
blocks/larger max segments than
Blue, so `FSELF_P3_MAX_BLOCKS=8`/copy-size limits cannot explain a Blue-only hang. If H1 is true, extra module
loads are only what reaches the XO path; there is no separate P3 failure (deny=0, last_fail=0x0).

### H5 (very low): param/PlayGo/install metadata

Blue-only: `kernel.flexibleMemorySize=1073741824`, `disc_info.dat`, `downloadDataSize=1024`, single content ID,
1920 boot-config, `platform-ps5-initialization-flags=0`, `attribute3=0x400000` vs Kat `0x401044` with 4 content
IDs / 3840 / init-flags=2, `requiredSystemSoftwareVersion`/`sdkVersion` `0x01...` vs `0x11.../0x10...`. These
are launch/PlayGo/userland settings; neither a P2 lock nor a P3 SELF-load path reads them. `P2` mount/license
already succeeded on Blue in the console tests (`14.22/swarm-synthesis-nondr.md`), so P2 is not the hang.

## 5. Expected logs and failure signatures (for the next console build)

Baseline / non-XO FSELF success (observed in `elfldr-bootstrap/klogtail/fself5launch_klog.txt.cumulative`,
deduplicated):
```
DIAG P3 ev N   verify swapped id=0 n=0 v=0xa70      # Blue standard/eboot; Kat standard shows v=0xb70
DIAG P3 ev N+1 verify return id=2 n=1 v=0x0
DIAG P3 ev N+2 loadable emulated id=2 n=0 v=0x0
DIAG P3 ev N+3 segment emulated id=2 n=0 v=0x0
DIAG P3 ev N+4 block emulated id=2 n=<blocks>
DIAG P3 ev N+5 multi emulated id=2 n=6|8            # n=6 remainder, n=8 full batches
DIAG P3 fself hdr=<n> auth=<n> seg=<n> blk=<n> mblk=<n> tries=<n> deny=0 last_fail=0x0 live=0
[PlayGo/kernel] [XO] sbl-load-multiple count=0196 (Blue) / 0223 (Kat)
```
`/data/kstuff_p3.log` carries the same `DIAG P3 ...` lines; failing bits appear as `last_fail=0x40` for
`FSELF_P3_FAIL_BLOCK` (compressed/out-of-range or count>8), `0x20` table full (not reachable with 64 slots),
`0x08`/`0x10` header parse/PA mismatch, `0x100` frame error. Kernel's silent `-35` exit from
`0x80bd2530` (`(flags & 0x808) != 0x800`, i.e. a **data** segment not blocked or compressed) logs nothing; it is
not expected for either package because every data segment is blocked/uncompressed.

Blue-specific XO failure (current build, H1): after a module load, kernel/klog shows XO path stats
`[XO] reserve-memory ...`, `[XO] pin-exec ...`, `load-area-map`/`unmap`/`tlb-flush`; P3 line remains
`deny=0 last_fail=0x0` with `live` >=1; if the emulated copy is the fault, `/data/kstuff_p3.log` last line has
`tries > blk + mblk` (fself.c counts `copy_tries` before the memmove); console hard-hangs (no ping/forced power
off), matching the observed Blue run. With `PrxPath`'s `KSTUFF_FSELF_P3_NOXO=1` build, expect
`verify xo id=2 n=11 v=0x10000101` on first of the four, `DIAG P3 xo eligible=4 listed=1 present=3`, ordinary
`segment/block/multi emulated` for them, no FSELF XO reserve/pin stats, and continued boot.

## 6. Panic risks / caveats

* Highest: P3 CPU copy into XO-reserved/pinned-execute-only pages via UELF direct map — NPT violation/fatal on
  14.xx (H1 path); this is a hang/panic after a successful `multi emulated`, not a clean launch error.
* Site 9/10 (`0x600 ReserveMemory` / `0x601 PinExecutableMemory`) pass-through with an FSELF context asks SAMU
  to service a context it never verified; possible SAMU error (`-5`) or worse depending on NPTXO load-area
  state. Sites 7–11 rely on the 14.00/14.22 module-shift [I] (unmatched return falls back to handover); no
  evidence of an unmatched site in the fself5 logs (`deny=0`, `handover_ret=0x0`).
* P3's copy is bounded to 0x4000 and 8 blocks; none of these SELFs exercise the out-of-range/compressed deny
  path, so `last_fail` remains 0 on a pure XO hang — do not read `last_fail=0x0` as "no bug".
* Context table is 64 slots, not a factor; P2 locks/unmount already passed and the P2 clear-key deadlock was
  fixed (`cc68dc8`).
* No file in either package has a non-blocked/compressed data segment, so the kernel `-35` silent-exit branch
  and P3 `FAIL_BLOCK` compressed branch are excluded statically.
