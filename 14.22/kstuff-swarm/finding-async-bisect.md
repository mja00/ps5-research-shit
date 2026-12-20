# Async-panic bisection plan — kstuff-ng 14.00 (panic during `usleep` after "fwver got")

**Author:** AsyncPanicBisect
**Scope:** `14.22/kstuff-swarm/core_main.c` flow + `klog-trail.txt`, cross-referenced against the
real r0gdb (`kstuff-ng/src/src/core/r0gdb.c`) and loader entry (`kstuff-ng/src/src/main.c`).
**Question:** localize the async kernel panic with the fewest on-console fires (each fire = full exploit re-grind).

---

## Verdict

**INCONCLUSIVE on root cause (needs 1 on-console fire), but the static analysis REFRAMES the
problem and rules OUT all four of Main's candidate agents as the *active* trigger at the fault
point.** The panic is a genuine **time-bomb / async kernel event whose arming happened BEFORE
"fwver got"**, not anything the `fwver` step (or any step near it) did.

Confidence: HIGH on the ruling below (pure source trace); the single decisive test (Variant A) is
designed to confirm/deny it in one fire.

---

## Evidence that collapses the hypothesis space

### 1. `r0gdb_get_fw_version()` is a benign userland `sysctl` — NOT a kernel-exec op
`kstuff-ng/src/src/core/r0gdb.c:881`:
```c
uint32_t r0gdb_get_fw_version(void){
    int mib[2] = {1, 46};
    unsigned int version = 0;
    sysctl(mib, 2, &version, &size, 0, 0);   // pure userland syscall, no kernel R/W, no run_in_kernel
    return version;
}
```
=> The operation immediately before the panicking `usleep` touches **zero** kernel-exec state. The
label "fwver" is incidental. The corruption was already present; the sleep is only *when* it matured.

### 2. Nothing in the pre-panic path installs the "dangerous" trace infrastructure
- `r0gdb_init` (`r0gdb.c:840`) → `r0gdb_init_with_offsets` (`r0gdb.c:809`): only `init_pipe()` +
  resolves `victim_pktopts`. **It never calls `r0gdb_setup()`**, so **no IDT gate rewrite, no TSS/IST
  mutation, no debug registers.**
- The trace gates (IDT int1/9/179 → `add_rsp_iret`, and TSS IST slots `og_tss[*]`) are installed only
  by `r0gdb_setup()` (`r0gdb.c:261`), which is reached lazily via `r0gdb_trace`/`r0gdb_instrument`
  (`r0gdb.c:404/491`). None of those run before "fwver got".
- `copyout`/`kread8` (`r0gdb.c:167`,`:62`) are **pipe + IPv6-pktopts** primitives
  (`kwrite20` = `setsockopt(victim_fd, IPPROTO_IPV6, IPV6_PKTINFO/RTHDR, …)`, `r0gdb.c:88`). They do
  **not** use `run_in_kernel`.
- `r0gdb_wrmsr(0xc0000084, …)` (FMASK), `kmalloc`, and all IDT/TSS writes are in the **post-fwver**
  CFI section (`core_main.c:1663+`, e.g. IDT writes at `:1830-1860`). **Not yet executed.**
- The FPKG resume "resident probe" is just a kekcall probe + event-flag creation
  (`fpkg_manager.c:1225 fpkg_manager_prepare_resume_gate`): `fpkg_kekcall(…,0xffffffff00000027)`
  returned `0x53` (= "not already resident"), then `sceKernelCreateEventFlag`. **No resident kernel
  code and no timer is installed here.** The power-monitor pthread
  (`fpkg_manager.c:1309 pthread_create(power_monitor_main)`) is started **after** `core_main`
  (`main.c:49-53`), and is absent from the klog before the panic — so **no concurrent kstuff thread
  exists during the fault window.**

### 3. Every earlier `usleep` survived — this rules out "fires on every scheduler event"
`klog-trail.txt:1649-1658` shows 8 successful `usleep(120000)` calls (shellcore, TSS, int1, int3×2,
int13×2) before the fatal one. Each `usleep` forces a voluntary context switch that exercises
`cpu_switch`, `pcpu`, and the active `tss`. They all returned. **Therefore any agent that the
scheduler touches on *every* switch would have panicked on sleep #1, not sleep #9.**

### Candidate ruling (Main's list)

| Candidate | Installed before panic? | Fires on every ctx-switch? | Ruling |
|---|---|---|---|
| (a) r0gdb IDT/IST debug handlers | **No** — `r0gdb_setup` not reached | — | **OUT** (not installed) |
| (b) r0gdb `cpu_switch`/context hook | No hook exists; TSS unmodified | would fire on sleep #1 | **OUT** |
| (c) FPKG resume-gate resident worker/timer | **No** — probe only; pthread post-core_main | — | **OUT** (not active) |
| (d) corrupted pcpu/tss used by scheduler | TSS only **read**, not written yet | would fire on sleep #1 | **OUT** |

**What remains** (not yet excludable statically): a time-bomb armed by **pre-core_main state** —
either the **inherited elfldr bootstrap** (it handed us `rwpair=3/4 kpipe=…`, `klog:1644`) or the
**pipe/pktopts R/W primitive itself** leaving the victim pipe's buffer descriptor (`rpipe`) pointed
at a kernel address with a bogus huge `cnt/size` after each `copyout` (`r0gdb.c:167-176`), which a
periodic kernel callout / kqueue-on-fd / reaper later dereferences. The ~1 s-of-accumulated-sleep,
reproducible landing point is most consistent with a **periodic kernel callout** (hardclock/statclock
cadence) reading corrupted state, or a one-shot async free scheduled by the bootstrap.

---

## Minimal test plan (bisects pre-core_main vs core_main copyout-loop in ONE fire)

### Variant A — DECISIVE: early-return heartbeat (fire this first)
**Goal:** does the panic happen with **no copyouts, no IDT reads, no fwver** — i.e. purely from
state present at "kekcall ok"? This splits **r0gdb_init / inherited bootstrap / resume-gate**
(pre-core_main) vs **core_main's copyout/IDT-read loop**.

**Exact edit — `14.22/kstuff-swarm/core_main.c`, insert immediately after line 1620**
(`klog_printf("kstuff-ng: kekcall ok\n");`). Everything below (1621→) is intentionally left
unreached for this build:
```c
    klog_printf("kstuff-ng: kekcall ok\n");

    /* --- ASYNC-BISECT VARIANT A: skip all copyouts/IDT/fwver. --- */
    for(int hb = 0; hb < 30; hb++)
    {
        klog_printf("kstuff-ng: DIAG EARLYRET heartbeat t=%dms\n", hb*100);
        usleep(100000);                 /* 30 * 100ms = 3s window, no kernel-exec in between */
    }
    klog_printf("kstuff-ng: DIAG EARLYRET survived 3s; aborting (nothing else installed)\n");
    return 1;                           /* abort cleanly: no further kstuff install */
    /* --- end Variant A --- */
```

**Interpretation (one fire):**
- **Panics mid-heartbeat (last klog = `EARLYRET heartbeat t=…`)** → time-bomb was armed **before
  core_main** (r0gdb_init pipe setup / inherited elfldr bootstrap / resume-gate). Candidates (a)-(d)
  stay OUT; the culprit is pre-core_main kernel state. The heartbeat `t=` on the last line is the
  **time-to-detonation** (compare to the ~1 s seen in the original trail). → proceed to Variant C.
- **Prints all 30 heartbeats + "survived 3s" then returns** → the trigger **requires the copyout /
  IDT-read sequence**. The pipe-corruption reads (leftover `rpipe` → kernel-addr) are implicated. →
  proceed to Variant B.

This is the single most decisive action; it also yields a wall-clock death time for free.

### Variant B — only if A survives: busy-loop vs `usleep` (time-vs-scheduler split)
**Goal:** is detonation delivered by a **hardware timer/IPI interrupt** (fires even without yielding)
or does it require the thread to **deschedule** (a callout in the idle/scheduler path, or another
thread)? Keep the full diag flow intact; replace **only** the post-fwver `usleep(120000)` on
**line 1660**.

**Exact edit — `14.22/kstuff-swarm/core_main.c` line 1660**, replace:
```c
    klog_printf("kstuff-ng: DIAG fwver got\n"); usleep(120000);
```
with:
```c
    klog_printf("kstuff-ng: DIAG fwver got\n");
    /* --- ASYNC-BISECT VARIANT B: busy phase (no voluntary deschedule) then sleep phase --- */
    for(int s = 0; s < 40; s++) {                 /* ~2s of CPU spin; tune BUSY_SPIN to ~50ms/iter */
        volatile uint64_t x = 0;
        for(uint64_t i = 0; i < 20000000ULL; i++) x += i;   /* no syscall, no yield */
        klog_printf("kstuff-ng: DIAG BUSY heartbeat s=%d x=%lu\n", s, (unsigned long)x);
    }
    for(int s = 0; s < 40; s++) {                 /* ~2s of yielding sleep */
        klog_printf("kstuff-ng: DIAG SLEEP heartbeat s=%d\n", s);
        usleep(50000);
    }
    /* --- end Variant B --- */
```
(The exact inner spin count is non-critical: the heartbeat labels give the time-of-death regardless
of calibration.)

**Interpretation (one fire):**
- **Last klog = `BUSY heartbeat`** → detonation is **interrupt-time** (hardware timer/IPI), fires
  without any yield. Points at a periodic kernel callout reading corrupted state. Scheduler/`cpu_switch`
  path is NOT required.
- **All BUSY heartbeats print; last klog = `SLEEP heartbeat`** → detonation needs the thread
  **off-CPU** (scheduler-path callout, or a sibling thread that only runs when we sleep).

### Variant C — follow-up ONLY if Variant A implicates pre-core_main (splits bootstrap vs resume-gate)
**Goal:** separate the **inherited elfldr bootstrap / r0gdb pipe primitive** from the **FPKG
resume-gate** path. Disable the resume gate so `core_main` runs on bootstrap state alone, then re-run
Variant A.

**Exact edit — `kstuff-ng/src/src/main.c` line 37-45** (the loader entry; its klog strings
`"preparing FPKG resume gate"` appear in the trail, so this file is in the live build). Force the
gate off:
```c
    int fpkg_supported = fpkg_manager_firmware_supported();
    fpkg_supported = 0;                 /* ASYNC-BISECT VARIANT C: disable resume gate */
    if(fpkg_supported)
    { ... }
```
Build this together with Variant A's early-return core_main.
- **Still panics in the heartbeat** → resume-gate is innocent; culprit is the **inherited bootstrap /
  r0gdb pipe primitive**.
- **No panic** → the **FPKG resume-gate prepare path** (event-flag creation / `fpkg_kekcall` probe)
  armed the time-bomb.

---

## Caveats
- **Slide:** all kernel addresses in the trail are post-slide and consistent
  (`TSS=0xffffffff86ec7000`, `IDT=0xffffffff86ec4300`); the reads succeeded, so offsets used before the
  panic are correct — the panic is not an offset-read fault (`die()` would have fired on a short read).
- **klog latency:** the trail ending exactly at a clean `"fwver got"` line (not mid-line), reproducibly,
  argues the fault is after that print flushed, i.e. during the following `usleep`. Variant A/B's
  per-heartbeat klog removes ambiguity by timestamping the last-survived point in one fire.
- The ruling of (a)-(d) is a **source trace of the swarm build**; it assumes the inherited elfldr
  bootstrap did **not** itself pre-install r0gdb trace gates/IST. Variant A empirically covers that
  case (it tests *all* pre-core_main state, whatever installed it).
- Variant B's spin count is uncalibrated across CPU freq scaling; rely on the heartbeat labels, not
  the absolute loop count, to read time-of-death.

## Next step (single most decisive action)
**Fire Variant A.** One build, one re-grind. It tells us pre-core_main vs core_main-copyout-loop AND
hands back the detonation time, which selects B or C with no wasted fire.
