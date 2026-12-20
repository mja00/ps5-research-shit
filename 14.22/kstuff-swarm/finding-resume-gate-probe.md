# Finding: FPKG resume-gate "resident probe" vs. the async kernel panic

**Verdict:** `RULED OUT (high confidence).` The FPKG resume-gate "resident probe"
installs **nothing** into the kernel. It runs with **no kernel-exec primitive**
(it executes entirely *before* `r0gdb_init`), writes no resident code, arms no
timer/callback, and dereferences **zero 14.00-specific kernel offsets**. It is
not a plausible source of the async scheduler/timer panic.

The panic is in the **r0gdb / kernel-exec path inside `core_main`**, not the
resume gate. A one-shot bisect build (edit below) proves this on-console.

---

## 1. What the "resident probe" actually is

Call order (from `../a53-fpkg-14.00-analysis.md:41-42`, confirmed by klog):

```
fpkg_manager_prepare_resume_gate()   <-- "resident probe"  (BEFORE core_main)
  -> core_main()                     <-- r0gdb_init + panic happens here
     -> shellui patch
        -> fpkg_manager_start_power_monitor()   <-- async A53 install (AFTER core_main)
```

`fpkg_manager_prepare_resume_gate` (`fpkg_manager.c:1225-1268`) does exactly
three externally-visible things, all plain userland syscalls:

1. **`resolve_fpkg_kekcall_target()`** (`:122-135`) — reads the already-resolved
   `getpid` GLOB_DAT GOT entry via `libkernel_getpid_trampoline()`. Userland
   data read; comment explicitly avoids `_dynlib_dlsym`. **No kernel write.**
2. **`fpkg_kekcall(0,0,0,0,0,0, 0xffffffff00000027)`** — this is `KEKCALL_CHECK`
   (`core_main.c:298`). At this point kstuff is **not yet resident**, so the
   call is just a **raw `getppid` syscall** (`nr & 0x1ff == 0x27 == 39`) going
   through the libkernel trampoline. It **reads the parent PID and returns it.**
   **No kernel write.**
3. **`sceKernelCreateEventFlag(&g_resume_gate, …, 0x121, FPKG_RESUME_IDLE, NULL)`**
   (`:1259`) — creates one ordinary userland-owned kernel **event flag** object
   (OPENABLE|MULTI|FIFO). An evf is a passive wait/signal primitive; the kernel
   never asynchronously calls user code through it. **No resident code, no
   callback, no timer.**

`detect_console_target` (`:530-551`) only `stat()`s two `.sprx` marker files —
userland, no kernel offset.

### Decoding `return=0x53`

`0x53 = 83`. This is **the parent process's PID**, returned by the raw `getppid`
syscall — **not** a status code and **not** a signature of installed residency.

Proof of the semantics (`core_main.c:1614-1620`):

```c
if(!kekcall(0, 0, 0, 0, 0, 0, 0xffffffff00000027)) {   // KEKCALL_CHECK
    notify("ps5-kstuff is already loaded");
    return 1;                                           // abort: already resident
}
```

and the mirror in the gate (`fpkg_manager.c:1253-1256`):

```c
if(probe_result == 0) {   // 0 == kstuff's hook answered -> already resident
    klog_printf("...kstuff already resident; refusing to replace live core memory\n");
    return -1;
}
```

- **return == 0** → kstuff's installed getppid hook recognised the magic and
  answered 0 ⇒ "already resident".
- **return != 0** (here `0x53`) → no hook present; the raw syscall returned the
  real ppid ⇒ "not resident, proceed".

So "resident probe" means **"probe whether kstuff is already resident"**, not
"a probe that makes code resident." The name is the only thing ominous about it.

---

## 2. 14.00-specific offset dependency: **NONE in this path**

`prepare_resume_gate` uses only `profile->shell_site` (a bool flag) and the
target-type enum. It touches **no** kernel address.

Every 14.00-specific kernel offset in the FPKG machinery
(`worker`, `mailbox`, `event_head`, `data_base`, `text_base`,
`worker_offset`, `pfs_xts_offset`, `pfs_cmac_offset`, `pending_offset`) is
consumed **only** by code that runs **long after** the panic point:

- `try_schedule_fpkg_resume_worker` / `relocated_worker`
  (`fpkg_resume_worker.c:12-15, 20-82`) — fires **only** when the injected
  getppid intercept is hit with `KSTUFF_FPKG_CONTROL_MAGIC` +
  `…_RESUME_WORKER` during an **actual FPKG resume**, which cannot happen until
  core is live and A53 is patched.
- `collect_resume_args` (`fpkg_manager.c:211-233+`) — runs inside
  `power_monitor_main`, started by `fpkg_manager_start_power_monitor`
  **after** `core_main` returns.

A wrong 14.00 offset in any of those would panic during a *resume*, not during
the `usleep` after `fwver got`. The power-monitor thread is **not even created
yet** at the panic point (it is started after `core_main`), so the only other
async candidate in the FPKG code — the userland power-poll thread — is also
excluded.

---

## 3. fpkg_resume_worker.c: does it arm a kernel timer/worker? No.

It does **not** `pthread_create`, arm a callout, or register a kernel callback.
`try_schedule_fpkg_resume_worker` is a **synchronous syscall-intercept handler**
(runs in the UELF at CPL3 inside the getppid hook). It only redirects
`regs[RIP]` to a *relocated native kernel helper* (`relocated_worker`) **when
invoked**, then returns through `syscall_after`. Nothing it does persists as an
asynchronously-fired object. It is inert unless a control-magic getppid call
reaches it, which never occurs before/at the panic.

---

## 4. Why the panic is in `core_main`, not here

- klog shows `fpkg_manager_prepare_resume_gate -> 0` at line 1643, then
  `entering core_main` (1644), then the whole r0gdb/TSS/IDT/fwver DIAG block,
  then the panic in the `usleep(120000)` at `core_main.c:1661`.
- At `prepare_resume_gate` time **r0gdb_init has not run** (`core_main.c:1599`),
  so the gate had **no kernel R/W/exec** with which to corrupt kernel state.
- The real resident/kernel-exec work — `r0gdb_init`, the kekcall copyouts of
  TSS/IDT, and (compiled-out here) the CFI/int3 hook setup — all happen inside
  `core_main`. That is where corrupted state capable of an async
  scheduler/timer panic is introduced. This matches the peers' focus
  (`R0gdbGadgetAudit`, `AsyncPanicBisect`) on the interrupt-return / cpu_switch
  gadget offsets.

---

## 5. Bisect build: disable the resume gate (EXACT edit)

Even though static analysis rules the gate out, this A/B makes it definitive at
the cost of one boot, and leaves `core_main`'s inputs byte-identical (gate
returns success, `g_resume_gate` stays `-1`; the resume gate is only consumed by
the injected ShellCore wrapper during an actual resume, so skipping it is safe).

**File:** `14.22/kstuff-swarm/fpkg_manager.c`
**Edit:** insert a guarded early-return as the first statement of
`fpkg_manager_prepare_resume_gate` (currently opens at line 1225-1226).

```c
int fpkg_manager_prepare_resume_gate(void)
{
#ifdef KSTUFF_BISECT_DISABLE_RESUME_GATE
    klog_printf("kstuff-ng: fpkg-resume: resident probe SKIPPED (bisect build)\n");
    return 0;   /* success: main.c proceeds straight to core_main, no probe, no evf */
#endif
    uint32_t firmware = kernel_get_fw_version() >> 16;
    const struct fpkg_firmware_profile *profile =
        fpkg_firmware_profile_for(firmware);
```

**Build:** add `-DKSTUFF_BISECT_DISABLE_RESUME_GATE` to the kstuff compile flags.

**Interpretation of the single on-console test:**
- **Panic still occurs after `fwver got`** ⇒ resume gate confirmed innocent;
  bug is 100% in the r0gdb / kernel-exec path in `core_main`. (Predicted
  outcome.)
- **Panic disappears** ⇒ resume gate implicated (would contradict the static
  analysis above — specifically would mean the benign `getppid` or
  `sceKernelCreateEventFlag` perturbs later kernel-exec, which is not supported
  by any code path here). Treat as a surprising result worth re-RE.

> Note: skipping the gate means no `g_resume_gate` evf is created. That only
> disables *FPKG resume* functionality for the test boot; it does not affect
> `r0gdb_init`, kekcall, or the DIAG sequence where the panic lives. The build
> is safe to boot for bisection.

---

## Caveats
- All conclusions are from source; the 14.00 kernel `.text` is XOM and not read.
  But the gate's innocence does **not** depend on any kernel offset — it issues
  only plain syscalls before any kernel primitive exists, which is verifiable
  from source alone.
- `0x53` as "parent PID" is inferred from the `getppid` (nr 0x27) semantics plus
  the `probe_result==0 ⇒ already resident` branch; confidence high.

## Next step
Ship the `KSTUFF_BISECT_DISABLE_RESUME_GATE` build; expect the panic to persist,
which frees all remaining effort for the r0gdb interrupt-return / cpu_switch /
TSS-array gadget offsets in `core_main` (the `AsyncPanicBisect` /
`R0gdbGadgetAudit` lane).
