# A53 DRAM dump set — data identity + entropy key-hunt analysis

**Date:** 2026-11-16 · **Updated:** 2026-11-17 (cross-reference and memory-map evidence review)
**Input:** `E:\Download\Nouveau dossier\dump` (a53_pt1 run, 128 files) + `a53-sram-full.bin`
**Tools:** `workbench/entropy_keyhunt/analyze_dumps.py`, `probe2.py`, `probe3.py`, `probe4.py` (report in `workbench/entropy_keyhunt/report.txt`)
**Question:** what is this data, and are keys hidden in the entropy?

---

## 1. Inventory (what was captured)

| Region | PA base | Captured | Content identity |
|---|---|---|---|
| `pagetable` | 0x54000000 | 64 MB (missing 0x0-0x200000 chunk tail?) | A53 mapper page tables + poison + zeros |
| `pagetable2nd` | 0x58000000 | 174 MB (0x1400000-0xC000000; first 20 MB missing) | mix: zeros/poison/PT pages + **~60 MB high-entropy mass** |
| `mmprivate` | 0x06800000 | 6.8 MB (0x200000-0x8080000) | zeros + **live controller counters** + ~2.7 MB high-entropy |
| `mmdriverparam` | 0x47f200000 | 320 KB | 100 % high-entropy blob |
| `rings` | 0x7f800000 | 64 KB | essentially empty (idle) |
| `iommummio` | 0xfdd88000 | 16 KB | near-empty (2 values) |
| `mmtrctail` | 0x0ba00000 | 16 KB | near-empty (1 value) |
| `a53-el3-region` | — | 160 KB | **byte-identical CODE to SRAM[0:160K]** (2 runtime-data runs differ: 0x16b18-0x16fff, 0x27258-0x27fff = 4752 B) |
| `a53-ctrl-*` (3 files) | G6 0x88400000+ | 536 KB | **NOT mapper state — live game-process memory-allocation records** |
| `a53-physmap/physavail.txt` | — | binary | u64 (base,end) pairs (see §5) |

## 2. The high-entropy mass (~67 MB) — the "entropy" question

Measured (proper 0-8 scale): `pagetable2nd` 0x03400000-0x08600000 (PA 0x5b400000-0x61e00000, 60 MB),
`mmprivate` 0x600000-0x8080000 (PA 0x6e00000-0x7000000, 2.7 MB), `mmdriverparam` (320 KB):

- Whole-file entropy **H = 7.996-8.000** (256-byte histogram over 8 MB) — at the strong-encryption/random ceiling.
- Per-1 KB blocks H = 7.74-7.85 (true random 1 KB ≈ 7.90±0.05 — marginal local bias only).
- **All 16-byte aligned blocks unique** (0 dup in 20 480 / 131 072-block chunks).
- No stride autocorrelation (s4/s8/s16/s64 ≈ 0.001-0.004) → not PTEs, not compressed-lookahead tables.
- No container/magic headers (zlib/gzip/lz4/xz/zstd/oodle) anywhere near region starts.
- **No AES-128/256 key schedules** — exhaustive scan, every offset, BOTH byte orders (forward + reversed storage), all 128 files + SRAM, exact schedule-relation verification. Confirms and extends the earlier `aes_keyfind` negative.
- **No keystream reuse**: cross-region aligned-16B dedup found zero repeats between high-entropy regions (the 987,964 repeats are all within the ctrl record tables — same records mirrored across the 3 controllers).

**Verdict: no AES-128/256 expanded key schedule or repeated aligned block was found in the scanned captures.** This does not classify the high-entropy regions as ciphertext, prove that keys exist only in hardware slots/registers, or exclude compressed-then-encrypted data, random fill, or other formats. Entropy and a missing container header cannot distinguish these cases.

## 3. What each region actually is

### 3.1 `pagetable` (PA 0x54000000)
Poison = byte `0x12` (confirmed: 2 MB solid `0x12` at chunk 0x1800000). Real PT pages are the low-entropy
blocks (s16 autocorr 0.25-0.29, the campaign's 356 pages / 29 584 entries). Chunks 0x18-0x26 almost fully
poison; 0x2e-0x3c mixed zeros/PT.

### 3.2 `pagetable2nd` (PA 0x58000000)
- 0x1400000-0x3200000: zeros + poison + some PT pages.
- **0x3400000-0x8600000: the 60 MB high-entropy mass** (values span full u64, bit0=50.0 % exactly, <2^52 = 0 % — pure pseudorandom).
- 0x8800000-0x9000000: poison/zeros; 0x9200000-0xbe00000: more 'm' chunks with partial dup (mixed content).

### 3.3 `mmprivate` (PA 0x06800000)
- 0x200000-0x600000: mostly zeros + sparse poison.
- 0x400000 region pages = **live counters**: 476/512 u64 zero, 42 nonzero small values (0xd8, 0x4, 0xfff, 0xcc0...); page N vs N+1 differ in only ~447 B with slot values advancing by +0xc0/+0x20 strides → a ring of controller records/counters. *This is live A53 state, readable and writable.*
- 0x600000-0x8080000: high-entropy mass (same profile as §2).

### 3.4 `mmdriverparam` (PA 0x47f200000)
100 % high-entropy from byte 0 (head `ef6cf64a1e1cfd0b01ee612e...`, tail random). 100 % unique 16/512/4096-B
blocks. No recognized container header was found. **Content identity and transform are unresolved**: these observations do not prove encryption, scrubbing, or a compressed SRAM image. The association with an A53/ZCN config class also needs a verified pointer/ownership path, not just a similar name or allocation size.

### 3.5 `a53-el3-region`
Code identical to SRAM[0:160K] (same offsets) — the A53 core firmware code we already hold; only two small
runtime-data runs differ vs the older SRAM capture (fresh counters/log). **No new code material.** Its `bl`
targets reach outside the SRAM window (0x18145ec, 0x1871f58 ×40, 0x1877038 ×32, 0x41b09c ×54) → the SRAM core
calls into the larger non-resident firmware image (VA ≈ 0x1871f58 region) that we do NOT have in plaintext —
consistent with "spec table lives outside the readable window".

### 3.6 `a53-ctrl-*` — mislabeled, actually valuable
Record tables, stride **0x178** bytes/record, fields: name string (+0x20), u32 id (0xd409/0xd40e...), u32 0x20,
u64 `0xffff000000000000` mask, u32 0x7a99, **two kernel VAs `0xfffffd0f84403db0`, `0xfffffd0f84401490`**.
Names: `CompositorShmPooledMem`, `SysCore.elf`, `mono local heap (je)`, `hermes-free-heap`, `__vm_gc_heap`,
`yoga heap`, `ScePsmResourceHeap`, `libSceGvMp4Parser.sprx`, `libSceRemotePlayClientIpc.sprx`,
`SceKernelTlsBlkApp20`, `stack guard`, `SUBSCRIPTIONS-FETCH-FROM-ENTITLEMENT`, `pscheckout`...
io_ctrl: 19.4 % of u64 = PA 0x8xxxxxxxxx (game-budget PAs). First u64s: `0xf678000`, `0x1f1624000`,
KVA `0xfffffd0f84400468`.
The files contain structured allocation-record tables with game/module names and kernel-VA/PA-looking fields;
the three captures share records. This supports classifying their *content* as allocation metadata rather than
controller instructions. It does not by itself prove which process/context owns every record, that the listed
PAs are active mapper targets, or that these bytes back the A53 controller DRAM VA ranges.

## 4. `rings` / `iommummio` / `mmtrctail` — idle at capture

- rings @0x7f800000: 6 nonzero u64 (`0xc0000000` ×4, `0xc0010000`, `0x40000001`) — ring descriptors at rest.
- iommummio: `0x1000` @+0x18, `0x10` @+0x2020. mmtrctail: `0x40000000` @0.

## 5. physmap / physavail decoded (x86 side, 13.60, this boot)

- `physmap` (10 pairs): `[0x40000,0x6c000) [0x100000,0x60800000) [0x60c00000,0x64000000) [0x64829000,0x7a200000) [0x7f800000,0x7f9d0000) [0x474600000,0x47f300000) [0x880000000,0x894380000) [0x895040000,0x8e0000000) [0x8e2000000,0x8e3200000) [0x8f4000000,0x900000000)`
- `physavail` (6 pairs): `[0x40000,0x6c000) [0x100000,0x34c00000) [0x60c00000,0x64000000) [0x6482c000,0x7a200000) [0x7f800000,0x7f9d0000) [0x47f200000,0x47f2e8000)`
- **Every A53 allocation we dumped is inside physmap**: MMPrivate 0x06800000, admincmdbuf 0x0a200000,
  MMTrcTail 0x0ba00000, pagetable 0x54000000, pagetable2nd 0x58000000, rings 0x7f800000,
  MMDriverParam 0x47f200000 ∈ [0x474600000,0x47f300000). That is *why* the 238 MB kernel_copyout worked.
- Low candidates **0x88100000 / 0x88400000 are absent from the allocator lists**, but the measured x86
  dmap walk found present identity entries for them; reads returned all `0xFF`. List membership and page-table
  presence are different facts, and the backing source of those bytes remains unknown.
- Note: physavail top = 0x34c00000 while physmap goes to 0x60800000 → 0x34c00000-0x60800000 is mapped-but-reserved (kernel/HV/scratch).
- `MMDriverParam` live physavail free-run: [0x47f200000,0x47f2e8000) = exactly the 320 KB blob's neighborhood.

## 6. Answers

1. **"What is it?"** — pagetable/pagetable2nd contain a mixture of poison, zero, PTE-like pages, and high-entropy
   regions; the active CPU translation root is not identified. mmprivate includes sparse controller-like state
   and high-entropy regions. `mmdriverparam` remains unclassified. `ctrl-*` contain allocation-record tables;
   their relation to A53 controller execution ranges is unresolved. `el3-region` overlaps the SRAM image.
2. **"Are keys hidden in the entropy?"** — No expanded key schedules or repeated aligned blocks were found in
   these scans. That negative result does not identify the high-entropy blobs or prove where keys reside.
3. Remaining key routes (from campaign Plan B + new option + ZCN DWARF analysis):
   - **Crypto-oracle** via the decoded mailbox machinery (A53IO decrypt 0x21 / Kraken 0x28 as oracle).
   ZCN symbol/decompilation notes (§8) describe candidate crypto components (queues, AES-XTS, IDMA/ODMA and
   KMB-related names). These establish neither that the captured regions passed through that pipeline nor that
   keys can never appear in memory; keep this as a separate hypothesis.
   - **NEW — capture-during-use**: the schedule may exist transiently in SRAM during an active decrypt.
     Payload design: loop A53IO-decrypt requests on a scratch buffer, then immediately SDBGP-dump the SRAM
     crypto-driver window (and the `0x229xxxx` globals the SRAM core touches). If the firmware expands keys
     into a stack/heap schedule per op, a burst dump catches it. Worth one payload slot.
   - **NEW — PASID bypass** (S-15, High): ZCN crypto engine command bit 26 overrides PASID field, allowing
     kernel-PASID commands to reach the crypto pipeline. Combined with the KMB enumeration path (S-17),
     this opens a channel to probe key slot contents via chosen-plaintext attacks without needing the
     AES schedule in memory at all. See `A53_SECURITY_FINDINGS_EN.md` S-15/S-17.

## 7. Actionable next steps

1. Re-label `a53-ctrl-*` in docs/campaign as **game memory-map records** (they are the "kernel pointer tables
   (mapper state)" of the campaign doc, misidentified): decode the 0x178-stride record fully (name, id, size,
   mask, KVA×2) — it is a live index of what the mapper maps.
2. mmprivate counter ring @PA 0x6c00000: diff two captures 1 s apart (two payloads or /data dumps) to find the
   "ticking" fields — live heartbeat of the controllers.
3. Capture-during-use experiment (§6.3b) for the transient key schedule.
4. Keep the high-entropy regions **unclassified**. Revisit with a decoded producer/consumer path, matching
   plaintext, or a validated format; entropy alone does not close the compression/encryption question.
5. **NEW** — PASID bypass probe (§8, S-15): craft ZCN commands with bit 26 set + kernel PASID to test whether
   the crypto engine accepts commands from the kernel address space. If confirmed, enumerate accessible KMB
   slots (S-17 path: illegal-access errors are recoverable, enabling slot-by-slot probing).
6. Correlate the `mmdriverparam` allocation with any ZCN `MMDriverParam` class only through a verified address
   or call/data-reference chain. Do not assume the blob is encrypted or that the class owns it.

## 8. ZCN crypto engine — key storage architecture (2026-11-17)

DWARF symbol analysis of `a53_dwarf` and Ghidra decompilation provide candidate ZCN architecture context.
They do not provide a complete content-to-pipeline chain for these host-side dumps:

### 8.1 Hardware architecture

| Component | Detail |
|---|---|
| MMIO base | 0x022E0000 (ZCN register space) |
| Virtual queues | 19 VQs (command submission channels) |
| Crypto pipeline | AES-XTS (disk encryption) + SHA-256 (integrity, despite "SHA-3" in code names) + CMAC + ZLIB |
| DMA engines | IDMA (input) / ODMA (output) — interfaces identified; CPU visibility for every operation is unverified |
| Key storage | **Key Material Blocks (KMBs)** — hardware-slot interface is present; readback behavior is not fully established |
| Class hierarchy | `A53::ZCN::ZcnDriver` → `A53::ZCN::ZcnVq` (per-queue) → PTDMA/IDMA/ODMA engines |

**Scope limit:** the presence of these classes/functions does not show that `mmdriverparam`, the 60 MB
high-entropy interval, or the high-entropy `mmprivate` interval is their input/output. The proposed ownership,
encryption, and key-storage explanations remain hypotheses until a concrete runtime address/data-flow link is
shown.

### 8.2 Why keys don't appear in dumps

1. **KMB interfaces exist**: ZCN symbols and code expose KMB-related interfaces, but these captures do not
   establish complete slot readback behavior or key provenance.
2. **Crypto data path is not tied to these blobs**: IDMA/crypto/ODMA interfaces exist, but the 67 MB
   high-entropy mass has not been identified as their output.
3. **No schedules found in the scanned bytes**: the scan found no matching AES schedules; it does not prove
   that expansion is hardware-only or exclude transient/unobserved state.
4. **Capture timing is limited evidence**: snapshots cannot establish transient state during active crypto
   operations or whether any such state was cleared.

### 8.3 Security implications for the dump set

- The `mmdriverparam` blob and high-entropy ranges are unclassified; no verified address/data-flow link ties
  them to the ZCN classes or proves AES-XTS encryption.
- **Finding S-18 (Informational):** the firmware uses SHA-256 internally despite source code naming conventions
  referencing "SHA-3" — reduces the theoretical security margin from 256-bit to 128-bit collision resistance.

### 8.4 Cross-references

| Document | Relevance |
|---|---|
| `A53_SECURITY_FINDINGS_EN.md` | S-15 (PASID bypass), S-16 (ReqID zeroed), S-17 (KMB enumeration), S-18 (SHA-256) |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` §11 | IOC subsystem, NVMe registers, AUTHID gates |
| `A53_KERNEL_INTERFACE_MAP_EN.md` §3-4 | SDBGP + a53mm transport used to capture these dumps |
| `A53_CROSSREF_EVIDENCE.md` §19 | ZCN crypto engine function catalog (DWARF-confirmed names) |

---
*Scripts: `workbench/entropy_keyhunt/` (`analyze_dumps.py` = classifier+scans, `probe2-4.py` = deep dives).*
*Note: the first-pass 4 KB entropy map in `analyze_dumps.py` used a normalization (`×8/log2(4096)`) that
understates entropy by 33 %; its 'm' class = real H ≥ 7.5. Corrected figures are the ones quoted here.*
*18 security findings documented across all analyses — see `A53_SECURITY_FINDINGS_EN.md` for full catalog.*
*~140 firmware functions named via Ghidra DWARF cross-reference — see `A53_CROSSREF_EVIDENCE.md` for complete list.*
