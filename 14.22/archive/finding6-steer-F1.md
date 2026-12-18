# Finding 6 — /dev/dce create path: why 18 live EOPs panic, and the first race trigger

2026-12-02 · Static RE only, read-only (Sony HackerOne). No code edited outside this file.
**Address convention:** short `0x808a…` form = unslid link address `0xffffffff808a…`
(kernel link base `0xffffffff80210000`). Confirmed with capstone 5.0.7 against
`14.22/kernel.elf`, `13.60/kernel.elf`, and the flat live capture `13.60/kernel-text.bin`
(all 13.60 addresses below were byte-checked against the flat capture at
offset `VA − 0xffffffff80210000`; 74/74 matched). Ghidra was not used.

---

## 0. Answers up front

| item | answer |
|---|---|
| **A: why the 18th simultaneous create panics** | **(i) a deliberate panic on a table limit.** The create *success* path calls the `dce-event` registrar `0x80e755e0`; it registers **five** 0x20-byte entries per live EOP in a **global 166-entry (0xa6) array**. When the scan finds no free entry it returns `0xc`; the handler tests that at `0x808a11c5` and jumps into a `dce-usereop` panic block ending in `ud2` at **`0x808a1247`** (13.60 `0x808a4d57`). 17 live ⇒ 85 entries; the measured console therefore had **85–89 free entries** at run start (77–81 pre-used). **17 is not a literal**: the comparison is the array bound `0xa6`, and the "counter" is the 5-entries-per-EOP consumption. |
| **B: per-EOP allocations** | 0x840 entry (malloc type 0x13, M_WAITOK, no cap), 0x18 sub-object (same, no cap), one **0x200 arena slot out of 32** (`ctx+0x98+0x14..0x33`; exhaustion ⇒ `0xc`, benign), one GPU VA from the fixed 0x4000 app-comm area (32 slots, derived from the arena), a 0x40-capacity ring inside the sub-object, and **5 dce-event table entries out of 166**. No per-EOP GPU page-table or physical-page work. Only the event table can fail at 18. |
| **C: single-id race** | At ≤17 live with a clean arena **only the fast path is reachable** (alloc always succeeds); the error re-walk needs `dce_alloc_eop` to return `0xc`, which needs all 32 occupancy bytes set. Those bytes can be **leaked** by winning the early part of the fast-path window (destroy frees the EOP before the creator marks its slot), so the error path *is* reachable at ≤17 live after 32 leak-wins. Full sequences in §4. |
| **D: observables** | A fresh create's returned VA index is a **non-destructive slot-leak detector** (index = number of leaked slots). Arena-full is observable as create returning `-1` while the entry self-cleans. The destructive step is destroy+reuse inside the error window. Table in §5. |
| **E: 13.60 cross-check** | Every site below is **normalized instruction-identical** 14.22↔13.60 (296/312 instructions across 19 regions; the 16 differences are register allocation in the pool allocator plus `mov eax,0xc` vs `mov ebx,0xc`). All 13.60 addresses match `kernel-text.bin` byte-for-byte. High confidence 14.00 is the same; no 14.00 image exists. |

---

## 1. Result (A): the 18th live create dies in `dce-event`, not in the allocator

### 1.1 The only failure-checked call on the create success path

Create (op 0) parses, allocates, publishes, unlocks, then calls `dce_alloc_eop`
(`0x808a1026`). Two outcomes:

```
0x808a102b  test eax,eax
0x808a102d  je   0x808a11a2        ; alloc OK -> copyout + event registration
0x808a1033  mov  r12d,eax         ; alloc failed -> error re-walk (see §4)
```

On the alloc-OK path the handler does exactly two things after the alloc:

```
0x808a11a2  mov rax,[r15+0x18]   ; UAF-visible field
0x808a11a8  mov [r13+8],rax      ; arg+0x08 = GPU VA
0x808a11ac  mov rax,[r15+0x28]
0x808a11b0  mov [r13+0x10],rax   ; arg+0x10 = 0x170
0x808a11b4  mov edi,[r14+0x80]   ; pid (dce_lookup_by_pid key, see 0x808a1400)
0x808a11bb  call 0x80e755e0      ; dce-event register (5 entries, see §1.2)
0x808a11c0  mov r15d,eax
0x808a11c5  test r15d,r15d
0x808a11c8  je   0x808a1356      ; 0 -> return 0 to ioctl
; ---- nonzero -> deliberate panic ----
0x808a11e8  call 0x80d2c550      ; "%s[%d]:panic:"  + "dce-usereop" (line 0xd7=215)
0x808a1207  call 0x80d2c550      ; "0x%x, pid, id"   (error, [softc+0x80], id)
0x808a120c  call 0x80a01050
0x808a1227  call 0x80a01710
0x808a1242  call 0x80ec8050
0x808a1247  ud2                  ; <-- PANIC SITE (14.22)
```

13.60 is the same block at `0x808a4cb2` / `0x808a4ccb` / `0x808a4cd5` / `0x808a4d57 (ud2)`.
The two format strings resolve to `"%s[%d]:panic:"` (`0xffffffff8195ee63`) and
`"dce-usereop"` (`0xffffffff814d72a9`), so a console-side dmesg would read
`dce-usereop[215]:panic: 0xc, <pid>, <id>`.

**This is the only panic reachable on a sequential create loop.** `dce_alloc_eop`
failure is benign when nothing races (§4.1), and the allocator itself never panics.
The only other `ud2`s in the create path are `0x80a74737` (init-helper failure, taken
once per context) and `0x80e1c2f4` (init stack canary), both skipped after the first
create because of the ready byte `ctx+0x98+0x12`.

### 1.2 The table that fills: `dce-event` registrar `0x80e755e0`

```
0x80e755e0  ... mov r14d,edi (pid) ; mov ebx,esi (eop id)
0x80e75604  lea rax,[rip+0x31bbcc5]        ; table base = 0xffffffff840312d0 (BSS)
0x80e75610  cmp dword [rax],0
0x80e75613  je  0x80e7562a                 ; first zero state dword -> use it
0x80e75615  inc r15                        ; <-- scan "counter"
0x80e75618  add rax,0x20                   ; 0x20-byte entries
0x80e7561c  cmp r15,0xa6                   ; <-- ARRAY BOUND: 166 entries
0x80e75623  jne 0x80e75610
0x80e75625  jmp 0x80e757a4                 ; table full
...
0x80e757a4  (mutex release) ; two logs (line 0x2cf=719) ; mov eax,0xc   -> 0x80e757fd
```

Each call registers **five** entries, each with its own full-table free scan
(state dword = 3 writes):

| # | state store | type/target constant | fields written |
|---|---|---|---|
| 1 | `0x80e75634` | `0x6400000010` | `+0=3, +4=pid, +8=0x10, +0xc=0x64, +0x10=id, +0x14=idx, +0x18=0` |
| 2 | `0x80e75693` | `0x6500000011` | `+8=0x11, +0xc=0x65` |
| 3 | `0x80e756f3` | `0x6600000012` | `+8=0x12, +0xc=0x66` |
| 4 | `0x80e75750` | `0x6000000013` | `+8=0x13, +0xc=0x60` |
| 5 | `0x80e75817` | `0x6700000014` | `+8=0x14, +0xc=0x67` |

Bounds at `0x80e7561c`, `0x80e7567c`, `0x80e756dc`, `0x80e7573c`, `0x80e7579c`
(13.60 `0x80e5821c`, `0x80e5827c`, `0x80e582dc`, `0x80e5833c`, `0x80e5839c`).
Failure return `0xc` at `0x80e757fd` (13.60 `0x80e583fd`).
The source file string at `0xffffffff814f14b3` is `dce-event`.

**Decrement** (the matching "free"): destroy (op 1) tail-calls the unregister
`0x80e75860` from `0x808a134f`; it scans a watermark window and clears **every**
entry with `state==3 && +4==pid && +0x10==id`:

```
0x80e75928  cmp dword [rcx],3
0x80e7592d  cmp dword [rcx+4],r14d      ; pid
0x80e75933  cmp dword [rcx+0x10],ebx    ; eop id
0x80e75938  mov dword [rcx],0           ; <-- entry released
```

13.60: `0x80e58528` / `0x80e5852d` / `0x80e58533` / `0x80e58538`.
Because the match is by `(pid,id)` and not by type/target, one destroy releases all
five entries of that EOP (and any leaked entries with the same pair). Close of the
last fd bulk-clears a pid's entries (`0x80e75960` tail-called from `0x808a0caf`).

### 1.3 Why this produces exactly the measured behaviour

- 17 simultaneous live creates ⇒ 17 × 5 = **85 entries** in use; the 18th needs five
  more and finds none (or runs out part-way through the five) ⇒ `0xc` ⇒ panic.
- Measurement 2 (17 live → destroy → create, 19 allocations total) works because
  destroy releases five entries and the next create consumes five: the ceiling is on
  **outstanding entries**, i.e. effectively on *live EOPs*, exactly as measured.
- Measurement 3 (query after destroy ⇒ `-1`) is the not-found path at `0x808a10d6`
  (`eax=0x16`), unchanged.

**Arithmetic bounds.** Let `F` = free entries at run start. 16 creates OK ⇒ `F ≥ 80`.
17 OK ⇒ `F ≥ 85`. 18 panics ⇒ `F < 90`. So `F ∈ [85,89]`, i.e. **77–81 entries were
already in use** by the rest of the console when the run began. The code contains **no
17/0x11 constant**; the ceiling is `floor(F/5)` and moves if the boot-time occupancy
changes. This baseline is runtime state and cannot be settled statically.

**Consistency check (why the arena is empty but the table is not).** Measurement 1's
first create returned `0xc80004000` = slot 0 of a *fresh* pool, while the event array
was already ~81/166 full. The array is a fixed BSS object
(`0xffffffff840312d0`, beyond the file-backed end `0xffffffff82f71c28`, so zero at
boot) shared by every pid; the pool is per context (`ctx = [softc+0x18]`; our first
create got slot 0, so the arena behind this fd was fresh). Other console clients hold
≈16 live EOPs × 5 entries, while our process's own 32-slot arena starts at zero. This
also explains why the first create's VA is slot 0 despite a nearly half-full event
table.

### 1.4 Rejected alternatives

- **(ii) `dce_alloc_eop` returns NULL/0xc at 18.** Ruled out: at 18 live only 18 of
  the 32 occupancy bytes (`ctx+0x98+0x14..0x33`) are set, so the allocator succeeds.
  Even if it failed, a sequential create's error re-walk finds its own entry at the
  head (`0x808a103f` → `0x808a1249`) and frees it benignly, returning `0xc` to
  userland — the JS beacon would have reported `-1`, not died. The allocator has no
  `panic`; its `0xc` returns are at `0x80e1c5a7` (full) and `0x80e1c562` (size/ready).
  `malloc(0x840)`/`malloc(0x18)` are `M_WAITOK` (`edx=2`, `0x808a0f41`/`0x808a0f79`)
  and cannot fail.
- **(iii) something else.** No other `ud2`/panic is reachable after the first create;
  the GPU-VM translation (`0x80afd680`) and the 0x4000 bzero happen once in the init
  helper (`0x80e1c170`), gated by the ready byte, and succeeded on create #1.

**What I cannot distinguish statically:** the exact boot-time occupancy of the
`dce-event` table (hence whether the 18th create dies on its 1st or 5th registration),
and confirmation that the console panic message is `dce-usereop[215]` — no dmesg from
the run was captured. Every other step is instruction-exact.

---

## 2. Result (B): every per-EOP allocation and its limit

| # | resource | site (14.22 / 13.60) | arguments | limit / comparison | on exhaustion |
|---|---|---|---|---|---|
| 1 | EOP entry | `0x808a0f55` / `0x808a4a65` | `malloc(0x840, M_WAITOK, type 0x13)` | none | cannot fail |
| 2 | sub-object | `0x808a0f8a` / `0x808a4a9a` | `malloc(0x18, M_WAITOK, type 0x13)`; stored at `E+0x830` (`0x808a0f97`) | none | cannot fail |
| 3 | arena slot | `0x80e1c5b1`–`0x80e1c5de` | 0x200 of a 0x4000 region; `ctx+0x98` pool (`0x80a7469b`) | **32** occupancy bytes `[pool+0x14..0x33]` (`cmp byte [rdi+0x14],0` at `0x80e1c325`; `cmp byte [rdi+0x33],1` at `0x80e1c516`; ready `[pool+0x12]==1` at `0x80e1c31b`; size `≤0x200` at `0x80e1c30e`) | `mov eax,0xc` at `0x80e1c5a7` after two logs; **no panic** |
| 4 | GPU VA | `0x80e1c5c6` | `[pool+8] + idx*0x200`, base `0xc80004000` | derived from #3 (32) | — |
| 5 | sub ring | `0x808a0fa3`–`0x808a0fc7` | `sub[0]=0x40` capacity; `sub+4/+8/+0xc/+0x10=0` | 0x40 entries, fixed | — |
| 6 | dce-event entries | `0x80e7562a`–`0x80e7583d` | five 0x20-byte slots per live EOP | **166 (0xa6)**-entry array at `0xffffffff840312d0`; `cmp r15,0xa6` at `0x80e7561c` et al. | `mov eax,0xc` at `0x80e757fd` ⇒ **handler panic** `0x808a1247` |
| 7 | GPU page tables / phys pages / gvmsw | init helper `0x80e1c170` only (`0x80e1c1d9` copyin `0xc80004000`, `0x80e1c287` translate `0x80afd680`, `0x80e1c2bb` bzero 0x4000, stores `0x80e1c2c0`–`0x80e1c2cd`) | once per context, guarded by ready byte `[pool+0x12]` | one 0x4000 region (32×0x200) | init failure ⇒ `ud2 0x80a74737`, first create only |

Structure offsets (verified identical 13.60/14.22): pool `ctx+0x98` =
`{+0x00 DMAP base, +0x08 GPU-VA base, +0x10 u16 length 0x4000, +0x12 u8 ready,
+0x14..+0x33 u8 occupancy[32]}`; EOP entry `{+0x08 softc, +0x10 id, +0x18 GPU VA,
+0x20 DMAP, +0x28 size(0x170), +0x830 sub, +0x838 next}`; list head `softc+0x68`.

**No array, bitmap, counter, PT entry, page pool or malloc zone has a limit of
17 or 18.** The two real limits are 32 (arena) and 166 (event table). The measured
ceiling of 17 is `floor((166 − 77..81)/5)` — the event table, not the arena.

---

## 3. Reachability of the three create outcomes at ≤17 live

The three outcomes from the prior reports are delimited by `0x808a102b`:

- **(a) fast path** — `dce_alloc_eop` returns 0. Reachable at ≤17 live **always**
  (arena has ≥15 free slots). Destroy can still free the EOP inside the publish→init
  window, producing UAF writes/reads.
- **(b) error re-walk, NULL-deref** and **(c) error re-walk, double-free** — require
  `dce_alloc_eop` ≠ 0, i.e. all 32 occupancy bytes set. **Not reachable from live
  count alone** on 14.00: 18 live already panics in §1.

**The bridge: occupancy leaks in the fast-path window.** Destroy reads the EOP's GPU
VA and size *before* calling `dce_free_eop`:

```
0x808a12eb  unlock
0x808a12f0  mov rax,[r15+8]        ; softc
0x808a12f4  mov rsi,[r15+0x18]     ; GPU VA   <-- read here (13.60 0x808a4e04)
0x808a12f8  mov rdx,[r15+0x28]     ; size
0x808a12fc  mov rdi,[rax+0x18]     ; ctx = [softc+0x18]
0x808a1300  call 0x80a74740        ; dce_free_eop -> 0x80e1c600
```

The creator bzeroes the chunk (`0x808a0f65`) and writes `+0x18` only inside the
allocator at `0x80e1c5d6`, and marks the occupancy byte only at `0x80e1c5de`.
`dce_free_eop`'s inner scan only matches **marked** slots (`cmp byte [rax],1` at
`0x80e1c633`; VA compare `0x80e1c63f`; clear `0x80e1c644`). Therefore if destroy's
scan runs before `0x80e1c5d6` (VA still 0) **or** between the VA store and the mark at
`0x80e1c5de` (slot not yet marked), no slot matches and the slot is **never freed**:
`0x80e1c697` logs line 0x2d8 and returns `0xc`, which the destroy path ignores.

Each such win permanently burns one arena occupancy byte while the creator still
returns 0 (with a leaked slot VA). The error path ignores the allocator's return in
the destroy direction, so there is no warning. 32 such wins ⇒ occupancy 32/32 while
live count can be 0..17.

Cost side: each fast-path win also leaves 5 `dce-event` entries for that id (destroy
unregistered before the creator registered). They are recovered in bulk by the next
successful `create(id)`/`destroy(id)` pair on the same id (the unregister matches by
`(pid,id)` and clears all), so run the leak campaign on **one** id and drain between
wins. At occupancy 32 no further create succeeds, so no further entries accumulate.

**Consequence for the prior steering recipe:** "pre-create 32 live EOPs to fill the
pool" is **invalid on 14.00** — the 18th live create panics. The arena must be filled
by leaked occupancy from the race, not by live creates.

---

## 4. Result (C): exact single-id trigger sequences

Common encoding (0x58-byte `_IOWR` arg; only two dwords are read,
`mov ecx,[rsi+4]` at `0x808a0eee`, `mov ecx,[rsi]` at `0x808a0f0f`):

```
CREATE(id) : dword0 = 0 ; dword1 = id<<8 ; rest zero   (id in 0x10..0x3f)
DESTROY(id): dword0 = 1 ; dword1 = id<<8
QUERY(id)  : dword0 = 2 ; dword1 = id<<8
e.g. id 0x21: CREATE = 00 00 00 00 00 21 00 00 ... ; DESTROY = 01 00 00 00 00 21 00 00 ...
```

### 4.1 Fast path (reachable now at ≤17 live) — UAF write + UAF read-back

Threads, one shared fd:

- **C** loops `CREATE(X)`.
- **D** loops `DESTROY(X)`.

Program-point interleaving required:

```
C: 0x808a0fcd  E+0x08 = softc
   0x808a0f97  E+0x830 = S (fresh 0x18 sub, S[0]=0x40)
   0x808a0ff5  E+0x10 = id          (under lock)
   0x808a0ffd  E+0x838 = head
   0x808a1004  head = E             (PUBLISH)
   0x808a1008  unlock               <-- window opens
D: 0x808a1072  lock ; 0x808a1090 cmp [E+0x10],id ; 0x808a1094 je match
   0x808a1146 (or 0x808a12e7) unlink ; 0x808a12eb unlock
   0x808a12f4/0x808a12f8 read +0x18/+0x28 ; 0x808a1300 dce_free_eop
   0x808a1326 free(S, 0x18) ; 0x808a1341 free(E, 0x840)     <-- E is free
C: 0x808a100d  E+0x28 = 0x170    (UAF write)
   0x80e1c5d6  E+0x18 = GPU VA  ; 0x80e1c5d9 E+0x20 = DMAP ptr  (UAF writes)
   0x80e1c5de  mark slot busy
   0x808a11a2  arg+0x08 = [E+0x18] ; 0x808a11b0 arg+0x10 = [E+0x28]
   0x808a11bb  event_register(pid, X)     ; leaks 5 entries
C returns 0 with a valid-looking VA even though the EOP no longer exists.
```

What the winning create writes into the freed chunk: **`+0x28 = 0x170`,
`+0x18 = 0xc80004000 + idx*0x200` (a GPU VA), `+0x20 = kernel DMAP pointer`**.
It does **not** touch `+0x830` or `+0x838` after the publish — those were written
before the unlock (`0x808a0f97`, `0x808a0ffd`). Copy-back: `arg+0x08 = +0x18`,
`arg+0x10 = +0x28` (16 bytes read from the freed chunk).

Two sub-cases:

- **D before the alloc's stores (early win).** The 24-byte write lands in a freed
  0x840 chunk. If a controlled 4096-bucket object reclaims the chunk first, C
  overwrites its `+0x18/+0x20/+0x28` — the `+0x20` DMAP pointer is the useful
  value (kernel-address leak via the holder's read interface, plus corruption).
  The same interleaving leaks one arena occupancy byte (§3), detectable as in §5.
- **D after the VA store but before the copyout (late win).** The slot is freed
  correctly (VA matches, `0x80e1c644`), and C's copyout at `0x808a11a2`/`0x808a11ac`
  may read a chunk already reallocated by a third party ⇒ 16-byte UAF read at fixed
  offsets. The window here is a few instructions, so it is much narrower.

The fast path is **not** a double free (destroy is the only free of E, and the entry
is unlinked), and it never enters the re-walk.

### 4.2 Saturation by leak (needed for the error path)

On one id `X` (e.g. 0x21), per round while occupancy < 32:

1. race `CREATE(X)` vs `DESTROY(X)` (threads C and D as above);
2. if the round was an early win, occupancy +1;
3. drain the event table: `CREATE(X)` (must succeed while a slot is free) then
   `DESTROY(X)` (clears all `(pid,X)` entries, including the leaked ones).

Repeat until 32 early wins. Non-destructive verification between rounds: with zero
live EOPs, `CREATE(probe)` returns `0xc80004000 + m*0x200` where `m` is the number of
leaked slots; `DESTROY(probe)` releases slot `m` and the index stays. At `m=32` the
probe create returns `-1` and the error path is armed.

### 4.3 Error path (armed only after §4.2) — double free on one id

With occupancy 32/32, `CREATE(X)` always takes:

```
0x808a1026  call dce_alloc_eop
0x808a102b  test eax,eax ; jne 0x808a1033
0x808a1033  mov r12d,eax            ; 0xc
; inside 0x80e1c300: two log calls 0x80e1c554 / 0x80e1c5a2, then 0x80e1c5a7 mov eax,0xc
0x808a1036  call spin_lock          <-- window closes here
0x808a103b  mov rax,[r14+0x68]      ; head
0x808a103f  cmp rax,r15             ; address equality
0x808a1042  je 0x808a1249           ; head case
0x808a1050  mov rcx,rax
0x808a1053  mov rax,[rax+0x838]     ; <-- (b) NULL-deref panic if rax==0
```

Required interleaving (all inside `0x808a1008` → `0x808a1036`, widened by the two
log calls):

```
T1 CREATE(X): publish E, unlock, E+0x28=0x170, alloc fails, enters window
T2 DESTROY(X): lock, match, unlink, unlock, read +0x18 (=0 or a stale slot),
               dce_free_eop (no slot matched; the slot was never allocated),
               free(S), free(E)                       <-- first free
T2 CREATE(X): malloc(0x840) -> E (same-CPU 4096-bucket LIFO), bzero,
               E+0x830=S2, E+0x10=X, E+0x838=head, head=E   (publish, 0x808a1004)
               alloc fails again, enters its own window
T1 relock: head == E (address equality, cmp rax,r15 at 0x808a103f) -> je 0x808a1249
T1: 0x808a1249 rax=[E+0x838] ; 0x808a1250 head=rax ; unlock 0x808a1254
    0x808a127a free([E+0x830]=S2, 0x18)
    0x808a1295 free(E, 0x840)                          <-- SECOND free of E
    0x808a129a return 0xc (T1's create returns -1 to userland)
```

- **Fields the reuse create writes:** `+0x10=id`, `+0x838=old head`, `+0x830=S2`
  (with `S2[0]=0x40`), `+0x28=0x170`; `+0x18/+0x20` are **not** written (the alloc
  failed) and remain 0. It copies **nothing** back (the copyout at `0x808a11a2` is
  only on the `0` branch).
- **Relink is automatic.** The re-walk matches by *address equality* against T1's
  unchanged `r15`; a dce create that `malloc`s the same address writes `+0x838` and
  the head under the lock, so no coordination with T1 is needed. What is *not*
  automatic is the timing: the reuse must publish before T1's walk reaches the tail,
  and the malloc must return the same address (same-CPU 4096-bucket reuse; a
  cross-CPU magazine miss yields a different chunk and therefore (b), not (c)).
- **What follows.** T2's own re-walk now looks for E, which T1 unlinked. If no further
  create relinked E, that walk runs off the tail and panics at `0x808a1053` reading
  `[0+0x838]` (fault at linear 0x838). A continuous stream of `CREATE(X)` keeps
  relinking E, turning the event into repeated frees of the same chunk while a
  creator still holds `r15==E` — the UAF/double-free window the reclaim needs.
- **Two failure modes to keep straight.** If `DESTROY` does *not* race, T1's entry is
  still at the head, so T1 self-cleans at the head case (`0x808a1249`) and returns
  `0xc` — this is the safe mode used to prove the error path was reached (§5). If
  `DESTROY` ran but no create reclaimed the address before T1's walk, T1 cannot find
  E and panics at `0x808a1053`; only the "destroy + same-address reuse" interleaving
  yields the double free.

**Which path is reachable at ≤17 live:** only the fast path (§4.1) and the leak
primitive (§4.2) until 32 occupancy bytes are leaked; the error re-walk (§4.3)
becomes reachable at ≤17 live only after that. The double-free is therefore *not*
reachable by live count alone.

---

## 5. Result (D): observables per mechanism

| mechanism | non-destructive observable | minimal destructive step |
|---|---|---|
| 18-live ceiling (event table) | `CREATE` returns 0 for N consecutive distinct ids; N=17 survives, N=18 kills the machine. There is no in-kernel probe: the failure is a panic. Count live creates in JS. | the 18th simultaneous live create (DoS panic at `0x808a1247`) |
| fast-path window hit (general) | after `CREATE(X)` returns 0, a concurrent `DESTROY(X)` also returns 0 and an immediate `QUERY(X)` returns `-1` (not found, `0x808a10d6`) — the "window_hits" signal used by v1/v2 | none by itself: without a reclaim the writes land in free memory |
| **arena slot leak (early win)** | with **zero live EOPs**, a fresh `CREATE(probe)` returns VA `0xc80004000 + m*0x200`, where `m` is the leaked-slot count; a normal create/destroy cycle returns index 0. This distinguishes early wins from late wins and is fully non-destructive | reclaim the freed 0x840 chunk with a controlled 4096-bucket object (zlib ioctl copyin or a socket option) before the creator's `+0x18/+0x20/+0x28` stores, then read the holder back (DMAP pointer leak) |
| arena full (error path armed) | `CREATE(probe)` returns `-1` (0xc) while no live count change occurs; a following `QUERY(probe)` returns `-1` (the re-walk self-freed the entry). Probing with no concurrent destroy is safe. | none in this step |
| error re-walk + destroy (b) | cannot be proven without dying: the observable is the kernel panic at `0x808a1053` (read fault at 0x838) | `DESTROY(X)` inside the `0x808a1008`→`0x808a1036` window, with no reuse create |
| error re-walk + reuse (c) double free | T1's create returns `-1`, T2's destroy returns 0, T2's create returns `-1`, and the same 0x840 address is freed twice; without a further relink this ends in the same panic, so the only clean proof is an allocator/dmesg trace or a subsequent controlled reclaim | `DESTROY(X); CREATE(X)` back-to-back on the same thread inside T1's window (same-CPU malloc reuse) |

Notes: `QUERY` (op 2) frees nothing and is the safe probe; the slot-leak detector also
works as a *win-rate* metric for the early sub-window, which the v1/v2 harness could
not measure. The fast-path UAF writes at `+0x18/+0x20/+0x28` do not overlap the first
8 bytes of the freed chunk where uma/malloc stores its free-list link, so a hit
without reclaim should not corrupt the allocator — [INFERENCE], allocator internals
not verified here.

---

## 6. Result (E): 13.60 cross-check

Method: for each cited 13.60 address, bytes were read from `13.60/kernel-text.bin` at
`VA − 0xffffffff80210000` and compared with `13.60/kernel.elf`; **74/74 addresses
matched byte-for-byte**. Instruction streams were then compared 14.22↔13.60 with
rip-relative and absolute targets normalized (call/lea displacements differ because of
link layout).

| region | 14.22 | 13.60 | normalized-identical |
|---|---|---|---|
| arg parse + id + opcode | `0x808a0eee` | `0x808a49fe` | 14/14 |
| malloc 0x840 + sub 0x18 | `0x808a0f2b` | `0x808a4a3b` | 38/38 |
| publish / unlock / window | `0x808a0fcd` | `0x808a4add` | 17/17 |
| copyout + event call | `0x808a11a2` | `0x808a4cb2` | 9/9 |
| event-fail panic block (`ud2`) | `0x808a11ce` | `0x808a4cde` | 28/28 |
| error re-walk + NULL-deref | `0x808a1033` | `0x808a4b43` | 13/13 |
| head-case unlink | `0x808a1249` | `0x808a4d59` | 4/4 |
| create-error frees | `0x808a1254` | `0x808a4d64` | 14/14 |
| destroy head | `0x808a1072` | `0x808a4b82` | 9/9 |
| destroy free path (+unregister) | `0x808a12eb` | `0x808a4dfb` | 25/25 |
| `dce_alloc_eop` wrapper | `0x80a74680` | `0x80a74820` | 23/23 |
| pool init helper (whole) | `0x80e1c170` | `0x80e00400` | 106/106 |
| pool allocator head | `0x80e1c300` | `0x80e00590` | 11/18 (register allocation only) |
| pool found path | `0x80e1c5b1` | `0x80e00847` | 5/13 (register allocation only) |
| pool free inner | `0x80e1c600` | `0x80e00890` | 18/18 |
| event register head | `0x80e755e0` | `0x80e581e0` | 16/16 |
| event entry write | `0x80e7562a` | `0x80e5822a` | 9/9 |
| event fail path | `0x80e757a4` | `0x80e583a4` | 21/22 (`eax` vs `ebx` for 0xc) |
| event unregister head | `0x80e75860` | `0x80e58460` | 14/14 |
| event clear | `0x80e75928` | `0x80e58528` | 8/8 |

Totals: **296/312 instructions identical**. The 16 differences are:
`r12/r15` index and `rbx/r14` base register allocation in the 32-slot scan / found path
(`0x80e1c5b1`–`0x80e1c5de` vs `0x80e00847`–`0x80e00876`), and `mov eax,0xc` vs
`mov ebx,0xc` on the event-table-full return (`0x80e757fd` vs `0x80e583fd`).
No behavioural divergence. Key constants are identical in both: `0x840`, `0x18`,
`0x170`, `0x200`, `0x4000`, 32 occupancy bytes, `0xa6` entries, `0x3000` gate,
`0x608` bextr, `0x13` malloc type, `0x2be`/`0x2cf`/`0x2d8`/`0xcd`/`0xce` line tags.

13.60 addresses used above (all flat-text verified): handler `0x808a49f0`, publish
`0x808a4b05/0x4b0d/0x4b14/0x4b18`, `+0x28` `0x808a4b1d`, alloc call `0x808a4b36`,
error `0x808a4b43`, NULL-deref `0x808a4b63`, panic `ud2` `0x808a4d57`, destroy
`0x808a4b82`, VA read `0x808a4e04`, `dce_free_eop` `0x808a4e10`, frees
`0x808a4e36/0x808a4e51`, unregister `0x808a4e5f`, allocator `0x80e00590`
(full `0x80e0083d`, found `0x80e00847`, stores `0x80e00870/0x73/0x76`), free inner
`0x80e00890`, init `0x80e00400` (stores `0x80e00550/0x54/0x58/0x5d`, canary
`ud2 0x80e00584`), event register `0x80e581e0` (bounds `0x80e5821c/0x7c/0xdc/0x33c/0x39c`,
`0xc` at `0x80e583fd`), unregister `0x80e58460` (clear `0x80e58538`).

**Conclusion:** the create path and the dce-event registrar are byte-for-byte
structurally identical in 13.60 and 14.22; 14.00 runs the same code (no 14.00 image
exists to prove it). All trigger logic uses only firmware-stable constants.

---

## 7. Confidence and open items

| claim | confidence | basis |
|---|---|---|
| 18th live create panics in the dce-event registrar via `0x808a1247` | **high** | only failure-checked call on the success path; only reachable panic; 166-entry scan with 5 entries/EOP; matches both measurements (up to 17 live, and ≤17 live with destroy) |
| 17 = `floor(free/5)`, free ∈ [85,89] at run start | **high** for the arithmetic, **medium** for the boot baseline | arithmetic is exact; the baseline is runtime state (other console processes' entries) |
| arena is 32 slots and cannot fail at ≤17 live | **high** | 32 unrolled compares, `0x4000/0x200`, identical both kernels |
| early fast-path win leaks one arena occupancy byte | **high** (code path), **medium** (hit rate) | destroy reads `+0x18` before the alloc writes it / the free scan skips unmarked slots; both static |
| error path reachable at ≤17 live after 32 leak-wins | **medium** | static argument is complete; needs 32 early-window wins on retail SMP |
| re-walk match is automatic on address reuse | **high** | `cmp rax,r15` with r15 unchanged; new create writes `+0x838` and head under the lock |
| double-free needs same-CPU 4096-bucket reuse | **medium** | free is on the destroyer's CPU; cross-CPU magazine miss ⇒ different chunk ⇒ (b) panic; allocator internals not verified here |
| 14.00 identical | **high** (inference) | 296/312 normalized-identical 13.60↔14.22, all constants equal; no 14.00 image |

**Not verifiable statically:** the dce-event table's boot-time occupancy (hence the
exact 17 and whether the 18th dies on its 1st or 5th registration); the console dmesg
for the panic (expected `dce-usereop[215]:panic: 0xc, pid, id`); the early-window hit
rate and whether 32 leak-wins are achievable before the process's fd lifetime ends;
FreeBSD malloc/uma per-CPU magazine behaviour for the 0x840 chunk (decides (c) vs (b));
whether the sandbox can hold the reclaimed 4096-bucket object across the window; and
all 14.00 RVAs (self-dump needed — the static images are 13.60 and 14.22 only).
