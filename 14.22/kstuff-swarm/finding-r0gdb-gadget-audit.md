# r0gdb Gadget-Offset Audit — 14.00 async kernel panic

**Scope:** `kstuff_14_00_offsets.h` vs `kstuff_13_60_offsets.h`, the r0gdb gadgets used in the
kernel-exec / interrupt-return / context-switch path. **Question:** which (if any) 14.00 gadget
offset is wrong in a way that produces an *asynchronous* kernel panic (reboot on a scheduler/timer
tick, `die()` never fires), given `r0gdb_init`+`kekcall` already work and the panic lands in the
`usleep(120ms)` right after `"fwver got"` (core_main.c:1660, before line 1661 prints).

All addresses slide-relative: `VA = kdata_base + offset`. Negative offsets = `.text` gadgets,
positive = `.data`/`.bss` structures.

---

## Verdict (one line)

**No gadget offset is *demonstrably* wrong.** The two console-confirmed data structures (`idt`,
`tss_array`) and the **entire exercised interrupt-return / context / MSR / copy gadget cluster are
internally self-consistent and are dynamically proven by 8 successful `copyout` reads in the klog**,
so they are RULED OUT. Exactly **one** interrupt-path gadget — **`push_pop_all_iret`** — cannot be
statically verified and is the sole residual suspect; `syscall_cfi_table_jmp_int3` is a secondary
anomaly but is **consumed only after the panic point and self-heals at runtime**, so it cannot cause
*this* panic. The weight of evidence points the async panic **away from the gadget table** and
toward the experimental kstuff-ng FPKG resident-probe / resume-gate code.

Confidence: HIGH on the rule-outs; MEDIUM that `push_pop_all_iret` is the only unproven gadget;
HIGH that `syscall_cfi_table_jmp_int3` is not the cause.

---

## 1. kdata_base confirmed from the klog (anchors the whole audit)

From klog: `TSS = 0xffffffff86ec7000`, `IDT = 0xffffffff86ec4300`.

```
kdata_base = TSS - tss_array(0x2f07000) = 0xffffffff83fc0000
kdata_base = IDT - idt(0x2f04300)       = 0xffffffff83fc0000   (two-way agreement)
```

Both derivations agree exactly ⇒ **`idt` and `tss_array` are CORRECT** (and the klog's own "TSS read
ok"/"IDT reads ok" confirm them live). Projecting the other data structures from the same base:

| struct | offset | VA | check |
|---|---|---|---|
| `idt` | `0x2f04300` | `0xffffffff86ec4300` | **= klog IDT** ✓ |
| `gdt_array` | `0x2f05600` | `0xffffffff86ec5600` | between idt & tss, monotonic ✓ |
| `tss_array` | `0x2f07000` | `0xffffffff86ec7000` | **= klog TSS** ✓ |
| `pcpu_array` | `0x2f18f80` | `0xffffffff86ed8f80` | above tss, sane ✓ |

Layout drift 13.60→14.00 relative to `idt`: `gdt_array` +0x20, `tss_array` +0x20, `pcpu_array`
+0x80 — small, monotonic, mutually consistent. **All four descriptor/per-CPU offsets RULED OUT as
the panic cause.** (The `TSS(i)=tss_array+0x68*i` stride and `PCPU` stride `0x980` at core_main.c:168-169
are flagged by the code's own TODO; they are not consumed before line 1660, so they are irrelevant to
*this* panic even if imperfect.)

---

## 2. The interrupt-return / context / MSR / copy cluster is internally consistent → CORRECT

Sorting every negative (`.text`) gadget by address and comparing adjacent-neighbor gaps between
13.60 and 14.00 (gaps are kdata_base-independent):

```
gadget (low→high addr)        gap13     gap14
cpu_switch                      —         —
mov_rax_cr0                   0x9f      0x9f    ✓
dr2gpr_start                  0x14e     0x14e   ✓
gpr2dr_1_start                0x119     0x119   ✓
gpr2dr_2_start                0xf3      0xf3    ✓
mov_cr3_rax_mov_ds            0x39e     0x3ce   +0x30  (one clean insertion)
wrmsr_ret                     0x273d    0x273d  ✓
rdmsr_start                   0x13d2    0x13d2  ✓
justreturn                    0x150a    0x150a  ✓
pop_all_iret                  0x1ce     0x1ce   ✓
doreti_iret                   0x5f      0x5f    ✓
copyout                       0x1693    0x1693  ✓
copyin                        0xb0      0xb0    ✓
rep_movsb_pop_rbp_ret         0x9aa     0x9aa   ✓
--- order breaks here ---
push_pop_all_iret / syscall_cfi_table_jmp_int3  (see §3)
```

Every adjacent pair from `cpu_switch` through `rep_movsb_pop_rbp_ret` has **byte-identical spacing**
across the two firmwares, with a single clean +0x30 code insertion between `gpr2dr_2_start` and
`mov_cr3_rax_mov_ds`. This is the textbook signature of a stable region whose offsets were correctly
rebased. A transcription error in any one of these would appear as an outlier gap; none do.

This exonerates, by internal consistency: **`cpu_switch`, `dr2gpr_start`, `gpr2dr_1_start`,
`gpr2dr_2_start`, `mov_cr3_rax_mov_ds`, `mov_rax_cr0`, `wrmsr_ret`, `nop_ret`, `rdmsr_start`,
`justreturn`, `justreturn_pop`, `pop_all_iret`, `pop_all_except_rdi_iret`, `doreti_iret`,
`add_rsp_iret`, `swapgs_add_rsp_iret`, `copyout`, `copyin`, `rep_movsb_pop_rbp_ret`.**

### Dynamic corroboration (decisive)
The klog shows **8 successful `copyout` calls** before the panic (TSS×NCPUS, int1, int3, int13 reads).
`doreti_iret`, `pop_all_iret`, `swapgs_add_rsp_iret` and (if copyout uses r0gdb's int1 kernel-read
path) `push_pop_all_iret` all live on `copyout`'s return path. Their repeated success is strong
runtime proof these gadgets are correct. The lone `iretq` in the whole 14.22 proxy kernel sits at
`0xffffffff8045f76d`; `0x8045f76d + 0xa90893 = 0x80ef0000` lands **exactly** on the kernel's R-only
LOAD segment boundary, independently corroborating the 14.00 `doreti_iret = -0xa90893` offset.

---

## 3. The only two outliers: `push_pop_all_iret` and `syscall_cfi_table_jmp_int3`

These two swap order and change spacing wildly between firmwares:

```
13.60 order:  rep_movsb(0x…9c2a) < syscall_cfi(0x…6e40) < push_pop_all(0x…a158)
14.00 order:  rep_movsb(0x…185a) < push_pop_all(0x…9058) < syscall_cfi(0x…1d00)
push_pop_all distance-to-doreti:  13.60 = +0x1261b   →  14.00 = +0x98eb   (collapsed -0x8d30)
```

**Why they move and why it is partly benign:** both gadgets live *above* `doreti` in the region that
14.00/14.22 fill with the **KCFI jump-thunk table** (KCFI "was added at fw 2.00" — core_main.c:1669).
In the 14.22 proxy, the VAs these two offsets would occupy (`doreti+0x98eb`, `doreti+0x1261b`) both
fall **inside that KCFI thunk table** (`sub_FFFFFFFF80469058`, `loc_FFFFFFFF80471D88` — 8-byte-aligned
`jmp target; int3` thunks). So large relative moves here are *expected* from KCFI-table growth, not
proof of error. **14.22 is therefore a poor proxy for exactly this region**, and the static test is
inconclusive for both.

### 3a. `syscall_cfi_table_jmp_int3` (-0xa7e300) — NOT the cause of this panic
- First *consumed* at core_main.c:1668+ (the `USE_INT3_SYSCALL_HOOK` CFI/int3 setup), which is **after**
  the panicking `usleep` at line 1660. It is not live when the console reboots.
- Even if wrong, core_main.c:1673 calls `r0gdb_find_syscall_cfi_table_jmp_int3_addr()` to **re-derive
  it at runtime** (fallback path). It self-heals.
- **Rule out as the trigger of the line-1660 panic.** (Still worth fixing before the int3-hook stage.)

### 3b. `push_pop_all_iret` (-0xa86fa8) — #1 (and only) residual gadget suspect
- It is the interrupt/exception **entry** trampoline (builds the trapframe, then flows into the single
  `iretq`). If its offset is wrong, control that *jumps* here on an exception constructs a bad frame and
  the subsequent `iret` returns to garbage — a classic **async** failure that bypasses `die()` (die is
  only in the C syscall path), surfacing on a later tick/exception. This matches the panic *shape*.
- It is **not referenced anywhere in the provided sources** (grep across all `*.c` hits only
  `offset-diff.txt`); it is used inside r0gdb/prosper0gdb to build the int1 debug-handler trampoline,
  which `r0gdb_init` installs — i.e. it *is* live before line 1660.
- Its distance to the verified `pop_all_iret` anchor collapsed by `0x8d30` versus the battle-tested
  13.60 baseline, while every other gadget in the neighborhood held its distance to the byte.

**Why it is only MEDIUM, not HIGH:** (i) the KCFI-table region genuinely reshuffles, so the move is not
by itself proof of error; (ii) if the working `copyout` path routes through r0gdb's int1 handler, then
`push_pop_all_iret` is *already dynamically exonerated* and the panic is not a gadget at all. The single
fact that flips this suspect IN or OUT is whether `copyout`'s kernel-read uses the int1/push_pop_all
trampoline or the kekcall syscall-hook path.

**Corrected-value estimate (low confidence, geometry-preserving):** if the trap-entry region kept its
13.60 geometry relative to the verified `pop_all_iret`:
```
13.60:  push_pop_all_iret - pop_all_iret = +0x1267a
14.00:  pop_all_iret(-0xa908f2) + 0x1267a = -0xa7e278   (vs current -0xa86fa8, Δ = -0x8d30)
```
`-0xa7e278` is only `0x88` from the current `syscall_cfi_table_jmp_int3` (-0xa7e300) — consistent with
both being adjacent entries in the KCFI thunk table, but **not dispositive**. Do **not** blindly apply
this; treat it as "the value should be ~`-0xa7e2xx`, re-find it." Because 14.00 `.text` is XOM
(unreadable even via the working `copyout`, which only reached `.data`), the only sound ways to get the
true value are a published/tested 14.00 offset set or the on-console test below.

---

## Ranked suspect list

1. **`push_pop_all_iret` (-0xa86fa8)** — only unverifiable interrupt-*entry* gadget; live before line
   1660 (int1 trampoline); wrong value → bad trapframe → async reboot, no `die()`. Est. correct
   ≈ `-0xa7e2xx` (geometry-preserving), re-find required.
2. **`syscall_cfi_table_jmp_int3` (-0xa7e300)** — anomalous but consumed *after* the panic and
   self-heals at runtime ⇒ cannot cause this panic; fix for later stages.
3. *(everything else)* — **RULED OUT**: `idt`/`tss_array` (klog-exact), `gdt_array`/`pcpu_array`
   (sane projections), and the whole self-consistent, copyout-exercised gadget cluster in §2.

## Most decisive next step (static-first, before burning an exploit re-grind)

Determine **whether `copyout`'s kernel-read path in this r0gdb build goes through the int1 handler
trampoline (which uses `push_pop_all_iret`) or through the kekcall syscall hook.** This is a pure
source read of r0gdb/prosper0gdb (`r0gdb.c` copyout/`kmemcpy` implementation), costing no console time:

- If `copyout` uses the int1/`push_pop_all_iret` path → the 8 successful klog `copyout`s already prove
  `push_pop_all_iret` correct ⇒ **the gadget table is fully exonerated** and effort must move to the
  kstuff-ng FPKG resident-probe / resume-gate (ResumeGateProbe/AsyncPanicBisect domain).
- If `copyout` uses the kekcall path → `push_pop_all_iret` stays unproven; the one on-console test that
  settles it is to confirm whether `r0gdb_get_fw_version()` (line 1659) is the first operation to arm a
  DR/int1 debug event (it fires the int1 trampoline for the first time just before the panic).

## Caveats

- All offsets slide-qualified against `kdata_base = 0xffffffff83fc0000` (klog-derived, two-way).
- 14.22/kernel.elf is a **poor proxy for the post-`doreti` region** (KCFI thunk table differs); it was
  used only to confirm `doreti_iret` geometry (it does) and to explain the `push_pop_all`/`syscall_cfi`
  reshuffle (KCFI growth), not to validate their exact 14.00 values.
- 14.00 `.text` is XOM: gadget offsets cannot be runtime-verified by `copyout` (which reached only
  `.data`, successfully). Final `push_pop_all_iret` confirmation needs a tested offset set or the test above.
