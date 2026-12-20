# FPKG on 14.00 — A53/SDBGP mechanism, suspect 14.00 values, and a concrete fix plan

Scope: kstuff-ng FPKG install path for 14.00 retail, why `kstuff_1400.elf` panics on
load, and whether the DrSenior 13.60 A53 material lets us fix it. All addresses are
slide-relative; `kdata` = the runtime kdata anchor elfldr passes (KASLR-randomized),
static anchor `0xffffffff80ef0000`. `text_base` = `0xffffffff80210000`.

---

## 0. Headline corrections to the prior verdict

Two load-bearing assumptions in `fpkg-14.00-verdict.md` are wrong:

1. **14.00 does NOT use the SDBGP `WRITE_MEMORY` grouped path.** `install_patch()`
   (`fpkg_manager.c:666`) branches `firmware < 0x11600000 ? install_sdbgp : install_msgbuf`.
   14.00 = `0x14000000` ≥ `0x11600000`, so it takes **`install_msgbuf`** → the
   **GET_MSGBUF / GET_BACKTRACE DMA-coredump path**, not `WRITE_MEMORY`.
   `fpkg_write_enable()` even hard-rejects `firmware > 0x11400000`
   (`fpkg_write_backend.c:154`). The A53 write primitive kstuff uses on 14.00 is the
   MP4 coredump DMA aperture, **not** the SDBGP write that DrSenior found closed.

2. **`14.22/kernel.elf` is NOT a valid proxy for 14.00.** `14_22.h` carries a retail
   SHA-256 (`c2ee77…b17d`) and **38 of 78** core offsets differ in value from `14_00.h`
   (`mov_rax_cr3`, `aslr_fix`, `sysents`, `syscall_cfi_table_jmp_int3`, all `fpkg_pfs_*`,
   `sceSblServiceMailbox`, …). So any "verified against the 14.22 proxy" claim about a
   14.00 value only proves the 14.00 constant disassembles in a *different* kernel — not
   that it is correct for 14.00. The prior static sign-off on event_head/phase3-4/
   worker/mailbox is methodologically void.

Per `CLAUDE.md`, the only ground truth for 14.00 is the live console (elfldr kernel
R/W + the A53 read transport). This document says exactly what to read there.

---

## 1. The 14.00 FPKG mechanism (two independent sides)

FPKG-on-14.00 installs in two separate phases with two separate offset sets. Either
can panic.

### 1A. x86 kernel side — the UELF, installed in `core_main` ON LOAD
`main.c` order: `fpkg_manager_prepare_resume_gate()` (resident probe) → **`core_main()`**
→ shellui patch → `fpkg_manager_start_power_monitor()` (async A53 install).

`core_main()` installs r0gdb + the kstuff UELF: CFI-table hooks, syscall hooks,
debug-register watchpoints, and the `sceSblServiceMailbox` breakpoint, all driven by
the **`14_00.h`** offset table (`set_offsets_1400`). These are **unguarded** kernel
code/IDT/DR writes. A single wrong 14.00 offset here panics on the next syscall —
i.e. "on load," *before any A53/FPKG activity*.

The main-kernel FPKG profile (`fpkg-firmware-profile.h`, key `0x1400`) feeds the UELF's
FPKG logic:
- `mailbox = 0x807acf10` (`sceSblServiceMailbox`) and `worker = 0x80581280` — used only
  via the **delta** `worker−mailbox` in `relocated_worker()` (`fpkg_resume_worker.c:14`):
  `relocated_worker = sceSblServiceMailbox_runtime + (worker − mailbox)`.
  Both `profile.mailbox` and the runtime `sceSblServiceMailbox` symbol come from the
  *same* `-0x7430f0` derivation, so the mailbox term **cancels**; the result depends
  only on `worker`'s offset from kdata (`0x80581280−0x80ef0000 = −0x96ed80`). The
  `mailbox` value matters **independently** for the `try_handle_fpkg_mailbox`
  breakpoint anchor.
- `event_head = 0x83bda778`, `phase3/phase4 = 0x804655a0/a8` (CFI jump-thunks),
  `worker_offset=0x198`, `pending_offset=0x1a0`, `pfs_xts/cmac=0x474/0x478` — consumed
  in `fpkg_manager.c` (resume-worker gating, PFS mount walk).

### 1B. A53 side — the MSGBUF bootstrap, run async by the power monitor
`install_msgbuf → fpkg_msgbuf_enable → msgbuf_install` (`fpkg_msgbuf_backend.c`).
The A53 (Oberon/mm4p security co-processor) is reachable through Channel A =
**SDBGP/DECI5S over `/dev/mp4/dump`**, ZCN BAR2 doorbell `0xf6000..0xf9000`, coredump
command `0x20303000` — the transport in `a53_transport.c` (confirmed identical to
DrSenior's §1/§8/§14 interface map). Steps:

1. `a53_transport_initialize` → find MP4 device, snapshot mailbox layout (read-only).
2. `a53_transport_msgbuf_wait_quiet` → wait for MDSR to stabilize (guarded).
3. **`read_dispatch_window`** (GET_MSGBUF read) → read the live A53 SDBGP dispatch
   table at `dispatch_entry_va` and **validate**: GET_BACKTRACE `{type=0x01050030,
   size=0x28, handler=handler_va(0x1115f4)}`, READ_MEMORY `{0x01040021, …,
   read_memory_handler_va(0x110e20)}`, GET_MSGBUF `{0x01190201, …,
   msgbuf_handler_va(0x111768)}`, terminator `0x01ffffff`. **Mismatch ⇒ clean
   `FPKG_PATCH_FAILURE`, no writes.**
4. `a53_transport_msgbuf_far_write` → **DMA-upload the aarch64 worker blob** to A53 PA
   `worker_va(0x123608) + 0x87f00000` (**unguarded write**).
5. `a53_transport_msgbuf_publish_data` → write the 3 hijacked dispatch fields so
   GET_BACKTRACE points at `worker_va` (**unguarded write**).
6. `a53_transport_msgbuf_invoke_backtrace` → trigger GET_BACKTRACE; the A53 runs the
   worker, which uses `response_va(0x10f740)` and applies the FPKG `records` to A53
   self-auth code in VA ranges `[0x04e00000,0x04f00000)` and `[0x06400000,0x06500000)`
   (`msgbuf_install` validate-ranges; these match DrSenior's A53 IO/controller
   regions). Records carry `expected`/`replacement`; a stock-byte mismatch ⇒ worker
   reports `status` ⇒ **clean bail**, not panic.

### Firmware-specificity of each value (what moves per release)
| Value set | Source | Per-firmware? | 14.00 provenance |
|---|---|---|---|
| UELF core offsets (`14_00.h`, 78 DEFs) | re-derived from 14.00 kernel | yes (38/78 differ vs 14.22) | re-derived, **live-unverified** |
| x86 FPKG profile (`0x1400`) mailbox/worker/event/phase | derived from 14.00 kernel | yes | re-derived, **live-unverified** |
| **A53 MSGBUF profile (`0x1400`)** | **copied verbatim from 13.00 retail** under `#if FPKG_ENABLE_FW_14_PLUS` | **region shifted 11.60→12.00→13.00** | **NOT re-derived** |

---

## 2. Suspect 14.00 values, ranked

### Rank 1 — A53 MSGBUF profile offsets (copied, no re-derivation, no version guard)
`fpkg_msgbuf_profiles.inc:34` (14.00 RETAIL) is **byte-identical** to line 22
(13.00 RETAIL): `stub_pa=0x88011860, worker_va=0x123608, dispatch_entry_va=0x11f258,
handler_va=0x1115f4, msgbuf_handler_va=0x111768, read_memory_handler_va=0x110e20,
response_va=0x10f740`. Evidence this region is NOT stable across majors:
`11.60=0x122608/0x11e250/0x110f3c/…`, `12.00=0x123608/0x11f258/0x1115f0/…`,
`13.00=…/0x1115f4/…` (12→13 shifted the handler by 4 bytes). 14.00 assumes **zero**
shift from 13.00.
`install_msgbuf` has **no A53-version gate** — `a53_transport_get_version`/
`parse_release`/mismatch-check exist **only** in `install_sdbgp` (`fpkg_manager.c:631-639`),
the ≤11.40 branch. So the 14.00 path trusts the copied layout blindly.

*However:* `read_dispatch_window` (step 3) is a read-validate gate on
`dispatch_entry_va/handler_va/read_memory_handler_va/msgbuf_handler_va`. If the SDBG
region shifted, that gate most likely **fails cleanly** (no panic). The genuinely
panic-capable sub-case is a **partial** shift where the dispatch table still validates
but `worker_va`/`response_va`/record targets land on **live** A53 code — then steps
4–6 corrupt/execute wrong A53 memory ⇒ co-processor fault ⇒ the "A53 state may be
modified; reboot required" panic. DrSenior §6 independently recorded that
timing/suspend A53 payloads **crashed 3 consoles** — the A53 is fragile to exactly
this.

### Rank 2 — UELF core offsets installed in `core_main` (unguarded, live-unverified)
38/78 `14_00.h` DEFs differ from 14.22, and none are validated against a real 14.00
image. `core_main` performs many **unguarded** writes (CFI table
`syscall_cfi_table_jmp_int3=-0xa7e300`, IDT, DR watchpoints, syscall hooks, shell_site
`text+0x6a09b0`). Any one wrong ⇒ panic on load, independent of FPKG. This phase runs
*first*, so it is at least as likely as the A53 phase to be the observed panic.

### Rank 3 — x86 FPKG profile mailbox/worker/phase/event (self-consistent, unverified)
`mailbox=-0x7430f0`, `worker=-0x96ed80`, `phase3/4=-0xa8aa60/58`, `event_head=+0x2cea778`.
These are internally self-consistent and the derivation method is validated by the
14.22 analog (below). Lower risk, but still only live-verifiable. Note the mailbox
term cancels in `relocated_worker`, so a wrong mailbox breaks only the
`try_handle_fpkg_mailbox` breakpoint anchor, not the resume jump.

---

## 3. The worker/mailbox question, settled

The main agent saw `worker 0x80581280` = `mov esi,0x1a1` mid-function and
`mailbox 0x807acf10` = a `ret` epilogue in `14.22/kernel.elf`. **Those readings are
artifacts of using the wrong kernel**, not proof the 14.00 values are wrong:

- In **14.22**, `sceSblServiceMailbox` is at **`0x807ad6a0`** — verified: at
  `0x80490a87` the image has `call 0x807ad6a0`, return site `0x80490a8c` = exactly
  `sceSblServiceMailbox_lr_verifySuperBlock` (`kdata−0xa5f574`); `0x807ad6a0` is a clean
  prologue (`push rbp; …; mov rax,0x80008000000006; …`). The 14.00 value `0x807acf10`
  is `0x790` lower and lands mid-`call` inside an unrelated wrapper (`0x807acf00`).
- The `0x790` gap is a **real function relocation**, not an error: across 14.00/14.10/
  14.20/14.22 the *caller* return site `lr_verifySuperBlock` is constant (`−0xa5f574`)
  while the mailbox *entry* moves (`−0x7430f0 / −0x7430f0 / −0x742f50 / −0x742960`).
  A fixed caller + moving callee = the `call` displacement changes, return site
  unchanged. This is the signature of a **carefully per-firmware re-derived** table,
  and it matches the 14.22 image exactly. So the 14.00 mailbox value is *plausibly
  correct*; it simply cannot be checked in a 14.22 image.
- `worker 0x80581280` (= `kdata−0x96ed80`) is the suspended PFS-mount decryption
  worker's resume RIP (gated in `fpkg_resume_worker.c` by `worker_type&0x20`,
  `worker_suspend&1`, `pending==1`). Mid-function is expected for a resume point. Its
  14.22 analog is a different RIP; it is live-unverifiable here.

**Verdict on worker/mailbox: INCONCLUSIVE from static data — not demonstrably wrong.**
They are the *least* likely panic cause among the three ranks and must not be "fixed"
by guessing. Only a live 14.00 read confirms them.

---

## 4. What the DrSenior 13.60 material confirms / provides

Confirmed same target & transport as kstuff (strong cross-validation):
- Channel A SDBGP/DECI5S over `/dev/mp4/dump`, ZCN BAR2 `0xf6000..0xf9000`, coredump
  cmd `0x20303000`, AUTHID gating — identical to `a53_transport.c`.
- SDBGP command numbers: `GET_CONF 0x01010010`, `READ_MEMORY 0x01040021`,
  `GET_BACKTRACE 0x01050030`, `GET_MSGBUF 0x01190201` — all match kstuff's `#define`s.
- Response framing magic `"PD5s"`, 0x44-byte header, scan-locate by result type — the
  same parser kstuff uses.

Directly reusable **read** primitives (all PROVEN on 13.60, `A53_PROVEN_TOOLKIT_BASE`
Path B + `A53_GET_CONF_CONFIG` + `A53_GET_REG_DECODING`):
- `a53_context_init` / `a53_read_raw(ctx,off,dst,len)` over window `[0,0xC0000)`,
  mem_type `PA_TO_EL3 (0x020100)`.
- `GET_CONF` → live A53 build string at `+0xa8` (`"…releases/13.60 229358"`) and
  window bounds `+0x18=0x31000`, `+0x28=0xb6000`.

The **named 13.60 A53 ELF** (`a53-13.60-Senior-named.elf`) maps the SDBG region
(LOAD `0x100000`, size `0x28000`, R-E) and every kstuff MSGBUF VA resolves to valid
aarch64 code there: `0x110e20`(`mov w1,0x9c3`), `0x1115f4`(`bl…`), `0x111768`(`b.eq…`),
`0x11f258`(dispatch cmp/ldr), `0x123608`(worker-blob landing stp/stp), `0x10f740`
(response staging). This elf is the **golden diff reference** for the live 14.00 A53
dump.

What DrSenior does **not** give us: it is **13.60**, and it never cracked the A53
*write* path (all SDBGP write encodings refused; §6). kstuff's write primitive (coredump
DMA) is different and untouched by that finding, so DrSenior helps **recon/validation**,
not the write itself.

---

## 5. Concrete plan toward working 14.00 FPKG

Guiding fact: FPKG has guarded steps (clean-fail) and unguarded steps (panic). The job
is to confirm the unguarded 14.00 inputs with **read-only** primitives before letting
any write run. Everything below is read-only unless stated.

### Step 0 — Localize the panic stage (do this first; no offset work until you have it)
Without stage info we cannot tell Rank-1 (A53) from Rank-2 (UELF core). Options, best
first:
- **Bisect by build:** load a kstuff build with FPKG disabled (UELF/core only). If it
  **still panics**, the fault is Rank-2 (`core_main`/`14_00.h`), not A53. If core-only
  loads clean, the fault is in the FPKG/A53 phase. This needs no klog.
- **Kernel msgbuf ring, not klogsrv:** the `klog_printf` output lives in the kernel
  `msgbuf` ring (readable via elfldr `kernel_copyout`); dumping it after a hang (or
  before an auto-reboot) yields the last stage line ("entering core_main" /
  "core_main returned N" / the per-step A53 lines). This sidesteps the klogsrv `:3232`
  bind failure entirely. (Coordinate with `KlogCapture`, already working this.)
- `notify()` reaches the console UI and is used by `fpkg_notify_critical` /
  per-stage worker-check prints; usable if the panic is a hang, not instant reset.

### Step 1 — A53 read-only recon (reuse DrSenior's proven read lib or kstuff's read path)
Run against the live 14.00 console (safe: reads only):
1. `GET_CONF` → read build string `+0xa8`. Expect `releases/14.00 <build>`. Also read
   window bounds `+0x18`,`+0x28`. **If bounds differ from 13.60's `0x31000`/`0xb6000`,
   the A53 SRAM layout moved → the copied MSGBUF profile is suspect.**
2. `GET_MSGBUF` snapshot the SDBG region (the `read_dispatch_window` already does this
   for the dispatch table; extend it to dump `0x10f000..0x124000`). **Diff byte-for-byte
   against `a53-13.60-Senior-named.elf`** at the same VAs.
   - Dispatch table at `0x11f258` must show `{0x01050030/size0x28/handler=0x1115f4}`,
     `{0x01040021/…/0x110e20}`, `{0x01190201/…/0x111768}`, terminator `0x01ffffff`.
   - If the dispatch validates **and** the worker landing `0x123608` + `response_va
     0x10f740` neighborhoods match 13.60 → the copied A53 profile is correct; A53 is
     **not** the panic.
   - If anything shifted, re-derive the 14.00 A53 VAs from the live dump by matching the
     13.60 function landmarks (prologues of the handlers around `0x110e20/0x1115f4/
     0x111768`, the dispatch-entry shape at `0x11f258`, the worker tail region) and
     patch `fpkg_msgbuf_profiles.inc:34`.

### Step 2 — x86 live offset verification (dump from console per CLAUDE.md)
Using elfldr `kernel_copyout` at `kdata_base + offset`:
- `mailbox`: read `kdata−0x7430f0`; confirm the `sceSblServiceMailbox` prologue
  (`push rbp; …; mov rax,0x8000800000000X`). Cross-check: read `lr_verifySuperBlock`
  (`kdata−0xa5f574`); the 5 bytes before it must be `call` whose target == the mailbox
  address. (This is the exact check that passed for 14.22 at `0x807ad6a0`.)
- `worker`: read `kdata−0x96ed80`; confirm it is inside the PFS worker and is a sane
  resume RIP (an instruction boundary consistent with the `worker_type&0x20` /
  `worker_suspend&1` gate).
- `syscall_cfi_table_jmp_int3` (`kdata−0xa7e300`), `phase3/4` (`kdata−0xa8aa60/58`):
  confirm the `jmp … ; int3` 8-byte CFI-thunk shape.
- `event_head` (`kdata+0x2cea778`): confirm NULL list head.
Any that fail → fix the corresponding `14_00.h` / FPKG-profile value from the live
bytes. This is the sanctioned "dump from the console" verification.

### Step 3 — Fix and re-test with stage capture
Apply only the offsets Steps 1–2 prove wrong (do **not** blind-edit mailbox/worker —
Rank 3 is least likely). Re-run the install with the Step-0 msgbuf-ring capture armed
so the next attempt yields the exact failing stage rather than another blind reboot.

### Step 4 — If x86 is clean and A53 dispatch validates but it still panics
The remaining unguarded surface is the A53 worker execution (steps 4–6): `worker_va`
upload landing on live code, or the FPKG `records` (A53 self-auth patch targets in
`0x04e00000`/`0x06400000`) being 14.00-wrong. Validate the record `expected` bytes
against a live A53 read of those ranges (DrSenior proved these regions are reachable)
before the worker runs; the worker's own `expected`-check will otherwise clean-fail,
so a panic here specifically implicates `worker_va`/`response_va` landing on live code.

---

## 6. Bottom line

- **Verdict:** NEEDS-DATA (live 14.00 reads), with ranked suspects. The panic is most
  likely **(1)** the verbatim-copied, version-unguarded A53 MSGBUF profile executing a
  wrong worker/response landing, or **(2)** an unvalidated `14_00.h` core offset in
  `core_main` panicking on load *before* FPKG. These are distinguishable by a trivial
  FPKG-disabled build bisect (Step 0).
- **Worker/mailbox are NOT demonstrably wrong** and must not be guessed-at; they only
  looked wrong because `14.22/kernel.elf` is a different kernel (38/78 offsets differ;
  mailbox relocated `+0x790`).
- **DrSenior 13.60** confirms the transport/protocol and supplies a proven read path +
  a byte-exact SDBG golden reference to diff the live 14.00 A53 against — it is the
  right tool to settle Rank-1 without risking another A53 write.
- **Decisive next action:** Step 0 bisect (FPKG-off build) + Step 1 `GET_CONF` build
  string, both read-only, to split x86-core from A53 and to confirm the A53 firmware
  version in one shot.
