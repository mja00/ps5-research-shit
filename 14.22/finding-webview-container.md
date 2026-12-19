# R2/container: does the User's Guide WebView (WebKit WebProcess) run in container 0?

DB: `kernel_named_next_work.i64` (14.22, idalib + Hex-Rays). Scratch `/tmp/knw_wvc*.i64`. Every function body
was decompiled and the decisive instruction quoted. Parent findings: `finding-gpu-uaf-r4-reclaim.md`,
`finding-gpu-exec-CONFIRMED.md`.

## VERDICT

**The WebView WebProcess is `p_vm_container == 0` (container 0, kernel-reachable). The lane premise holds.**

Confidence: **high.** Two independent lines agree:
- **Static launch-path proof** (below): a process has a non-zero `p_vm_container` *only if* it is itself the single
  mounted foreground bigapp (`gc_fgc_launch_bigapp` → container 1..3), or inherited that from such a parent, or called
  the priv-685 `set_vm_container` syscall. A WebKit content process spawned by the browser/shell is none of these.
- **Runtime measurement** (on-console 14.00, already in hand): ~1.15 GB mlock from the WebProcess fired
  `vm_lowmem → uma_reclaim_all_zones → keg_drain`, which `vm_lowmem_handler` runs **only for the container-0 pageout
  domain**. So the WebProcess's anonymous pages are container 0 → `p_vm_container == 0`.

Having a gvmsw session or an app category does **NOT** imply a bigapp container (proven below) — so "the webview has a
gvmsw session" is fully consistent with container 0.

The only way this flips to bigapp 1..3 is if, in the specific exploit scenario, the User's Guide UI process is *the
single mounted foreground bigapp* and the WebProcess inherits its container. The runtime uma_reclaim measurement rules
that out for the actual target. The exact runtime re-confirmation probe is given at the end.

---

## 1. `p_vm_container` (proc+0x5C0 / +1472) writer-set — full independent instruction scan

Scanned every instruction in the image for a store to `[reg+0x5C0]` (DWORD). Ten hits; after classifying the target
struct of each, **only four touch the `proc` struct**, and only one sets it non-zero for a normal process:

| VA | func | asm | target struct | effect on p_vm_container |
|---|---|---|---|---|
| `0x80744934` | `proc_ctor` | `mov dword [rbx+5C0h], 0` | **proc** | **= 0** (every new proc) |
| `0x80edf270` | `proc_fork_create` | bcopy, see §1a | **proc** (child=a3) | **inherits parent** |
| `0x80c126d2` | `app_load_and_exec_validate_and_start` | `mov [r12+5C0h], eax` | **proc** | **= app->container (1..3)** |
| `0x80ce4050/af` | `vm_mmap_set_thread_mode` | `mov [rcx+5C0h], r14d` | **proc** | `set_vm_container` syscall, priv 685, arg ∈ {-1,0,1} |
| `0x8093043f` | `gc_enter_exit_driver` | `mov dword [r12+5C0h], 3` | **gc ctx** (`gc_find_ctx_by_id`) — NOT proc | n/a |
| `0x8074c131` | `sce_server_queue_table_reset` | `mov dword [rdi+5C0h], -1` | server-queue table — NOT proc | n/a |
| `0x806411b3`,`0x80b35d39`,`0x80e4e5c6`,`0x80edf8e5` | thr_restore / kthread_add / mp4_set_m2_info / (fork, thread a4) | qword stores | thread/other structs | n/a |

Decisive ruling-out of the two look-alikes:
- `gc_enter_exit_driver` writes `*(v20+1472)=3` where `v20 = gc_find_ctx_by_id(a1)` — a GPU-context object with a
  sleepq state machine (`sleepq_wait_timeout_sbt(v20+1472,…,"GCOC",…)`, states 1/2/3, byte `v20+1480`). Same offset,
  different struct. Not `p_vm_container`.
- `sce_server_queue_table_reset` writes `-1` into a server-queue table, not a proc.

### 1a. fork INHERITS, it does not zero (proc_fork_create 0x80edf270)
```c
// a1/v146 = parent proc, a3 = child proc, a4 = child thread (td)
bcopy_overlap_safe((char *)(v146 + 1440), (char *)(a3 + 1440), 0x598u, ...);   // 0x5C0 ∈ [1440, 1440+0x598) → child inherits p_vm_container
...
kmem_bzero_small_buf((char *)(a4 + 228), 0x2CCu, ...);   // a4 = thread, zeroed
*(_QWORD *)(a4 + 1472) = 0;                               // THREAD field, not proc
```
So the child **proc** (a3) inherits the parent's `p_vm_container`; the `a4+1472=0` seen in the scan is the child
**thread**, irrelevant. (r4's claim confirmed.)

**Consequence:** `p_vm_container != 0` requires one of: (i) this proc went through `app_load_and_exec` as the mounted
bigapp, (ii) it inherited non-zero from a bigapp parent, or (iii) it called `set_vm_container(1)` (priv 685). None apply
to a shell-spawned WebKit content process.

---

## 2. The one non-zero writer only runs for the single mounted bigapp

### app_load_and_exec_validate_and_start (0x80c124f0), the write at 0x80c126d2
```c
*(_QWORD *)(v6 + 1400) = v15;          // p->p_application = v15  (v15 = qword_83DEE010, the global current app)
v33 = *(_DWORD *)(v15 + 304);          // app->container
*(_DWORD *)(v6 + 1472) = v33;          // p->p_vm_container  = app->container   <-- 0x80c126d2  mov [r12+5C0h], eax
*(_DWORD *)(v6 + 1476) = v33;          // p->p_dmem_container = app->container
```
`p_application` (proc+1400) and `p_vm_container` (proc+1472) are set **together, in this one function, from the same
global app `qword_83DEE010`.** There is no path that sets one without the other.

### The global app is created only by gc_fgc_launch_bigapp, which only hands out 1..3 (0x80c0a5f0)
```c
_EAX = dword_83DF412C;                      // free-container bitmap, init 0x0E = bits {1,2,3}
if ( dword_83DF412C != 0 ) {
  __asm { tzcnt r15d, eax }                 // _R15D = lowest free container index ∈ {1,2,3}
  dword_83DF412C &= ~(1 << _R15D);
  if ( _R15D != 0 ) {
    // "[KERNEL] INFO: launch bigapp: category 0x%08x, container %d"
    v10 = malloc(... "APP MAP ENTRY" ...);
    *(_DWORD *)(v10 + 304) = _R15D;          // app->container = 1, 2 or 3  (NEVER 0)
    ...
    qword_83DEE010 = v10;                     // becomes the single current app
  }
}
```
`app->container` ∈ {1,2,3}; container **0 is never assigned to an app.**

### gc_fgc_launch_bigapp runs once per mounted app; only ONE exists at a time
Sole caller `app_mgr_begin_app_mount` (0x80c084a0), driven by the `BEGIN_APP_MOUNT_EVENT` from SysCore, calls it
unconditionally on the mount path and **panics if a prior app is still mounted**:
```c
if ( qword_83DEE010 != 0 )
  tailq_bad_link_panic_fmt(208, "SysCore sent BEGIN_APP_MOUNT_EVENT before the last application finishes", ...);
...
test_launcher_mode = gc_fgc_launch_bigapp_setup_memory_table(v149 /*category*/, ...);
```
So at any instant there is **exactly one** `begin_app_mount` app (the foreground bigapp, container 1..3). Every other
process — the shell, system apps, daemons, and any WebKit content process that is not itself that mounted app — keeps
`p_application == 0` and `p_vm_container == 0`. (The special-cased title IDs `NPXS29193/40096/40160` only tune that
one app's dmem; they do not exempt it from a container, nor do they apply to content processes.)

A WebKit content process (`SceWebCore`, see §4) is spawned by the browser/shell via ordinary fork/exec, **not** via a
`BEGIN_APP_MOUNT_EVENT`, so it never calls `gc_fgc_launch_bigapp` and never has `app->container` written onto itself.

---

## 3. gvmsw session / app category do NOT imply a bigapp container

`gbase_gvmsw_open` (0x80bfaea0) gates on the caller process's app category and **still opens a session for a process
with no app struct and for category 0**:
```c
if ( app_mgr_get_app_category(curthread->td_proc, &v28) != 0 )   // fetch FAILED (proc+1400 == 0, i.e. no app struct)
  goto LABEL_3;                                                   // -> still allocates a vmid (478 bitmap), opens the session
v5 = &dword_83DEA47C;
if ( v28 > 66303 ) { if (v28 != 66304 && v28 != 0x20000) { if (v28 != 126976) goto LABEL_3; goto LABEL_17; } }
else if ( v28 != 0 ) { if (v28 != 61440 && v28 != 61696) goto LABEL_3; LABEL_17: v26=2; v27=0; goto LABEL_4; }
v27 = 1; v26 = 2;      // reached for v28 ∈ {0, 0x10300, 0x20000}: category 0 takes the SAME accept path as bigapp cats
LABEL_4: ...           // gbase_alloc_vm_space_internal(...) -> vmid assigned, map+492 set
```
`app_mgr_get_app_category` (0x80c083d0) itself reads the category *through* the app struct:
```c
result = 2;                                  // = failure (no app)
if ( a1 != 0 ) { v3 = *(a1 + 1400);          // proc->p_application
  if ( v3 != 0 ) { result = 0; *a2 = *(_DWORD *)(v3 + 296); } }   // category = app->category
```
So: category fetch succeeds **iff `proc+1400 != 0`**, i.e. iff the proc is the mounted app. If the WebProcess has no
app struct, `gbase_gvmsw_open` takes `LABEL_3` and **still gives it a gvmsw session** — exactly the observed state.
And even when category is read, **category 0 is accepted**. Either way, *a gvmsw session is obtainable at
container 0.* The GPU UAF working from the webview therefore says nothing against container 0.

---

## 4. The kernel recognises the WebKit content process as `SceWebCore`

String `"/SceWebCore/"` (VA `0x819b85f0`) is referenced by `sce_web_core_shm_open_handler` (0x80a1ce60), the handler
backing the exploit's shm:
```c
... strncmp(name, "/SceWebCore/", 12) ...   // WebCore shm names must carry this prefix
```
The WebCore process is a distinct, kernel-recognised content process (the galberik chain's host). It is managed as a
system/webcore process, not as a `begin_app_mount` bigapp. (A separate `"nonsecure WebCore process can't map DMEM"`
string, VA `0x815add29`, shows the kernel further restricts WebCore from DMEM — behaviour of a confined *system*
content process, consistent with container 0, not a bigapp.)

---

## 5. Runtime corroboration (already measured, 14.00) — ties it to 0, not just "not-1..3"

`vm_lowmem_handler` (0x8089faa0) runs the `vm_lowmem` eventhandlers and `uma_reclaim_all_zones()` **only for the
container-0 pageout domain**:
```c
if ( a1 == qword_83FC1780 && a2 > 0 ) {         // a1 = pageout domain; qword_83FC1780 = container-0 domain (index 0 of [72*c])
   ... eventhandler "vm_lowmem" (fires keg_drain subscribers) ...
   uma_reclaim_all_zones();
}
```
Caller is `vm_pageout_container_thread_main` (per-container thread, passes its own domain). A user process's anonymous
map pages take `container = curproc->p_vm_container` (`vm_map_insert_entry_locked`: non-kernel map ⇒ container =
`curproc[1472]`). The observed on-console event — WebProcess mlock pressure firing `vm_lowmem → uma_reclaim →
keg_drain(udpp2p)` — is reachable **only** from container-0 anon pressure. Therefore the WebProcess's anon pages are
container 0 ⇒ `p_vm_container == 0`. This is a direct measurement of the actual target, and it agrees with §1–3.

---

## 6. Residual uncertainty & the one probe that would re-settle it

Statically, the container of *any particular* process depends on a runtime value (`app->category`/mount path) that is
not in the kernel image. What **is** static and proven: container 1..3 requires being/inheriting the single mounted
bigapp; a content process spawned by the shell is container 0; gvmsw/category do not force a container. The runtime
measurement (§5) pins the actual WebProcess to 0.

If ever in doubt on a new firmware/entry, the definitive probe is to read `proc->p_vm_container` (proc+0x5C0) of the
WebProcess once a kernel read exists; before that, the mlock→`vm_lowmem`→`uma_reclaim`/`keg_drain(udpp2p)` test (§5)
is the standalone discriminator — it fires iff the WebProcess is container 0. A negative (no uma_reclaim under GB-scale
WebProcess mlock) would be the signature of a bigapp container 1..3.

**Bottom line: webview = container 0. Kernel-reach premise holds; the swap-pool→kernel bridge work remains the real
blocker, not the container.**
