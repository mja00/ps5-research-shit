# Reliable jailbreak — CORRECTED spec (post red-team review, 2026-12-17)

Supersedes the load-bearing claims of `finding-reliable-jailbreak-plan.md` with the three
review verdicts (`review-reclaim-2026-12-17.md`, `review-epilogue-2026-12-17.md`,
`review-unjail-2026-12-17.md`). Authorized Sony HackerOne PS5 14.00 audit. Static RE on
`14.22/kernel.elf` (unslid base `0xffffffff80210000`); running slide `0xB62C8F0`.

The fire already set cap-62 once. The ONE gating defect is the post-fire **delayed hard-lock**;
the **epilogue fix is the real prize**. The "deterministic reclaim" and "un-jail" headline claims
were over-stated and are corrected below.

---

## 1. Reclaim — STAYS A SPRAY+SCAN RACE (determinism claim FAILED)

- The cache-drain (≥160 `select`-parked `thr_new` workers) is still worth doing: it forces the
  victim off the `kstack_cache` LIFO onto the fresh `vm_page_grab` path (necessary — else it pops a
  cached kstack and never touches F). Refill is prevented because ≥160 over-spawn lifts
  `kstacks(0x837C9DD0) > 128` so every background exit DISPOSEs instead of pushing.
- **BUT frame identity is NOT P≈1.** Sub-2MB shm page → no reservation → **buddy** free path:
  `TAILQ_INSERT_TAIL` (0x8081ddc7) + alloc pop-HEAD (0x8081df8b) = **FIFO**. Free→grab returns F
  only if the order-0 list was empty pre-free — never on a live system. So reclaim remains the
  existing **spray(192)+scan(16) race** (which already set cap-62 at ~2/3). Do NOT claim determinism.
- The §1.4 self-check lever (read `0x837C9DD0`) is WRONG (that counter is total live+cached, not
  cache occupancy) and un-actionable in a no-branch batch. DROP it.
- **Harness structure constraint (Q3): `thr_new` in the fire batch HANGS at pass=2** (dce_cap62.js:22,
  TRIG_PRE). The passing path (CREDGROOM) excludes `thr_new`. Keep the spray in a SEPARATE pass from
  the fire; keep plant and wake in SEPARATE passes (dce_cap62.js:~1013). Do NOT cram end-to-end into
  one batch. Only true theoretical determinism would need an order-0 buddy STARVE (= page pressure);
  not pursued — the race works.

## 2. Epilogue — THE FIX (replaces the 0x80e4710c force-jump). PASS with 3 corrections.

Current bug: fire force-jumps to `0x80e4710c` (two frames above S), skipping
`sched_mi_switch_accounting` tail + `sleepq_catch_signals` + the `kern_select` selfd/seltd cleanup →
dangling-selfd UAF → delayed hard-lock. Fix = replay the TRUE wake:

- Frame from S (page-offset `0x4b8`; DMA-buffer offset `0x34b8`): `[S]=0x80e32b24+slide`,
  `[S+8..0x28]`=pristine rbx/r12/r14/r15/rbp (pivot must NOT touch these), **`[S+0x30]`=the sole
  control cell** (`0x80e472c7+slide`, consumed by `ret` @0x80e32b52).
- **CORRECTION A (off-by-one, hard-lock-class):** `[S+0x80]` is ITSELF a live return address
  (`0x80e4710c+slide`, consumed by `ret` @0x80e473ce). Save/restore **11 qwords inclusive
  `[S+0x30 .. S+0x80]`**, OR clamp the DMA plant to never write ≥`[S+0x80]` (offset `0x3538`). The
  plan's "10 qwords / [S+0x30..S+0x80)" leaves `[S+0x80]` clobbered → hard-lock.
- **CORRECTION B (r13, hard-lock-class):** the `jmp 0x80e32b24` path does not go through `cpu_switch`,
  which normally restores r13. ReviewUnjail: `kern_select` resume needs `r13=curthread`; ReviewEpilogue
  argued it is reloaded before use. SAFE RESOLUTION: **restore `r13=TD` in the epilogue** (TD is in
  hand — the body resolves `ucred=*(td+0x140)`). Belt-and-suspenders; costs one gadget.
- **CORRECTION C (firing invariant):** the body + restore loop + resume all run **holding the spin
  thread-lock with IF=0** (td_lock not released until the replay reaches `0x80e4715e`). ANY fault,
  `sti`, or lock-op in the body/restore = immediate hard-lock. The body must be fault-free and
  touch no locks/IF. Enforce as a hard rule.
- Mechanics: pre-fire GPU-DMA SAVE `[S+0x30..S+0x80]` (11 qwords); plant pivot at `[S+0x30]`, chain in
  scratch `C=S-0x400`; after body, restore the 11 saved qwords + `r13=TD`; `RSP=S+8`;
  `jmp 0x80e32b24+slide` → full natural wake, selfd cleanup runs, UAF cured.
- Gadgets (all `.text`, empirically delta-0 — the cap-62 fire used them): `pop rcx 0x804993ba`,
  `pop rax 0x80498da9`, `mov [rax+0x60],rcx 0x8058ea87`, `pop rsp;ret 0x8049974a`.

## 3. ucred body — correct values (PASS with 2 defects fixed)

Offsets instruction-confirmed (14.00): `ucred=*(td+0x140)==*(proc+0x40)`; `cr_uid=+0x04`,
`cr_ruid=+0x08`, `cr_svuid`, `cr_prison=+0x30`, authid=`+0x58`, cap-62=`+0x60` bit62.
- Set uid/ruid/svuid=0; `ucred+0x60 |= 1<<62`.
- **authid = `0x480100000000002c`** (NOT `0x4800000000000010` — that fails the class-range gate
  `0x808116e0`; the live harness already uses the correct value, see finding-cap62-body-validate.md).
- **DO NOT blanket-set caps (`caps[1]=0xFFFF..`)** — it sets `ucred+0x6f` bit `0x20`, the exact term
  the socket-deny predicate ANDs, and would NEWLY break networking. Set only the specific cap bits
  needed (or none beyond cap-62).
- **UN-JAIL IS NOT NEEDED** (and does not lift the socket gate). Dropping it also avoids the
  `prison0 (0x82e36fe0)` data-address deref (a 14.22-vs-14.00 `.rodata` mismatch there → panic).
  Omit the `cr_prison=&prison0` write unless a specific jail-gated path later needs it.
- Keep `r13=TD` preserved through the body (see Correction B).

## 4. Durable R/W — pktopts, ALREADY REACHABLE (no un-jail; native_syscall works in poc_main)

- The socket/network gate: `kern_socket 0x80738910 → 0x80e63080 → predicate 0x80811c30`:
  `deny iff (ucred+0x6f & 0x20) && (ucred+0x82 & 0x80)`. If ever blocked, lift via
  `ucred+0x82 &= ~0xC0` — NOT via un-jail. (We are not blocked today; the harness already issues
  IPv6 setsockopt.)
- pktopts arbitrary R/W (PASS, reachable): `ip6_setpktopt` PKTINFO handler `0x80841c98` has no
  priv/prison check. `inpcb+0x120=outputopts` (`mov %r12,0x120(%r13)` @0x80841184);
  `pktopts+0x10=ip6po_pktinfo` (`mov 0x10(%rcx),%rdi` @0x80841ca6); len=20; byte0=0xFF→EINVAL;
  all-zero→free.
- **native_syscall WORKS in `poc_main`** (boot.js) — the plan's "poc_main cannot native_syscall"
  blocker was inverted. So the durable-R/W pass runs in poc_main AFTER the one-shot.
- Ordering: one-shot kernel R/W (GPU-DMA) → LEAK two kaddrs (the socket's inpcb + a pktopts kaddr) →
  the single static self-reference write (`master->ip6po_pktinfo = &slave_pktopts`) → re-armable
  userland master/slave R/W. Needs two leaked kaddrs; plan the leak first.

## 5. Residual risks before firing

1. **Data-address drift (prison0/sysent/kstack_cache_head)** — `.rodata`/data may differ 14.22→14.00.
   `.text` gadgets are delta-0 (proven). Dropping un-jail removes the prison0 deref. For any remaining
   data address, leak-verify against a kernel read before deref.
2. **IF=0 / spinlock invariant** — body+restore must not fault, `sti`, or touch locks.
3. **Reclaim is a race** — fire ONCE per objective, verify, NEVER loop reload+fire (compounding
   hijacks hard-lock). Confirm the victim kstack landed (saved-RA signature at S) before planting.
4. On-console firing + recovery (ps5nav, WAKEUP packet) is operator-driven; agents write code only.

## 6. Implementation order (lowest-risk first)

1. Epilogue rewrite (Corrections A/B/C): replace the `0x80e4710c` force-jump with the 11-qword
   restore + `r13=TD` + `jmp 0x80e32b24`. Highest value (cures the hard-lock).
2. Body: fix authid to `0x480100000000002c`; remove blanket caps; drop un-jail/prison0.
3. Durable R/W: pktopts self-ref primitive in poc_main (after a kR/W + leak).
4. Fire on-console once; verify survival (no hard-lock) + cap-62 beacon; then the pktopts R/W.
