# Finding 6 — `/dev/dce` create path: why the 18th live EOP panics, and the first race trigger

2026-12-02 · Static RE only, read-only (Sony HackerOne). Addresses are **unslid link addresses**
(base `0xffffffff80210000`); short `0x808a....` form = `0xffffffff808a....`.
Verified with capstone 5.0.7 + pyelftools against `14.22/kernel.elf` and `13.60/kernel.elf`
only — no 14.00 image exists. Ghidra NOT opened (project lock).

Method for the 13.60 cross-check (§6): both images were disassembled symbol‑window by window and
compared by normalised instruction stream (mnemonic + operands, with call/jump/lea targets masked).
This is a stronger statement than "same shape": the byte streams are shown to be instruction‑identical
where recorded, and every deviation is listed.

---

## 0. Executive answer

The on‑console observations are explained by **(i) a deliberate fatal check**, but **not** the one
hypothesised: there is **no live‑count counter and no `17`/`0x11` constant** anywhere in the create
path. The 18th simultaneous create panics because the success path appends **5 records per EOP** into
a **global, 166‑entry `dce-event` table**, and the create handler treats failure of that append as
fatal: it logs `dce-usereop[215]:panic:12, 0,21` (err, unit, id) and executes **`ud2` at `0x808a1247`**
(13.60: `0x808a4d57`). 166/5 = 33 live EOPs system‑wide; the console already holds **16** of them
(80 records), so exactly **17** more can be created. `17` is therefore `floor(166/5) − 16`, not an
array bound of 17.

* (ii) is **refuted** at 18 live: the per‑open slot pool has 32 slots (`ctx+0xAC..0xCB`,
  region `0x4000`, stride `0x200`), slot index 17 is in range and its memory was already zeroed by
  the one‑time init `bzero(…,0x4000)`, and — decisively — a `dce_alloc_eop` failure on a
  single‑threaded create takes the *head‑case* error branch and self‑cleans, returning `0xc`
  **without panicking**.
* (iii) is excluded: no per‑EOP GPU page‑table entry, physical page, or other 17/18‑bounded resource
  exists on the path (§3).
* Consequence for weaponisation: **at ≤17 live the `dce_alloc_eop` error re‑walk `(b)/(c)` is
  unreachable**; the only reachable first primitive is the post‑unlock destroy‑wins window (a).
  The prior "pool‑exhaust at 32, then race the re‑walk" recipe is reachable **only after resetting the
  global event table**, which userland can do non‑destructively by `open()`+`close("/dev/dce")`
  (§5).

**Confidence summary**

| claim | confidence | basis |
|---|---|---|
| The 18th‑live panic is the event‑append `ud2` at `0x808a1247`, not the re‑walk NULL deref and not a pool failure | **high** | only reachable panic in a destroy‑free create sequence; pool is 32 and head‑case self‑cleans |
| One EOP costs exactly 5 records in a 166‑entry global table; ceiling 33 EOPs system‑wide | **high** | 5 scan+insert sites, `cmp …0xa6`, single call site, cleanup frees 5 |
| The console had exactly 16 pre‑existing live EOPs (`U = 80`) | **medium** | arithmetic forces a multiple of 5 in `[77,81]`; ownership not statically visible |
| The slot pool is per‑open, 32 slots, lowest‑index‑free; VAs `0xc80004000+k*0x200` | **high** | 32 unrolled compares, `0x4000` bound, init bases; matches measurement 2 |
| At ≤17 live the error re‑walk (b)/(c) is unreachable | **high** | allocator fails only on size/ready/32‑busy; all fixed at ≤17 |
| `close()` clears every record for the device unit (usable reset) | **high** (code) / **medium** (no side effects on the system) | `0x80e75960` compares only `[rec+4]==unit` |
| Fast path (a) is reachable and yields UAF writes/reads of `+0x18/+0x20/+0x28` and a 16‑byte copyout | **high** (code) / **medium** (hit rate) | writes are all post‑unlock; winner needs preemption after `0x808a1008` |
| The `+0x838` relink is automatic given address reuse | **medium** | address‑only compare; malloc‑zone reuse not verified |
| 13.60 code identity for every cited site | **high** | normalised instruction‑stream comparison, deviations listed (§6) |
| 14.00 identity | **medium** | no image; inferred from 13.60⇄14.22 |


---

## 1. The create path, exact (14.22)

`d_ioctl` dispatcher `0x808a1cf0` (13.60 `0x808a5800`) calls `devfs_get_cdevpriv` (`0x806a4c60`) at
`0x808a1d20`; the `0x58`‑byte `_IOWR` `0xc0588212` argument reaches the handler at
`0x808a1ea5..0x808a1eac` → `call 0x808a0ee0` (13.60 `call 0x808a49f0` at `0x808a59bc`).

Handler `0x808a0ee0` (r14 = softc):

| step | 14.22 | 13.60 | what |
|---|---|---|---|
| gate | `0x808a0ef6` `test ecx,0x3000` / `je 0x808a1356` | `0x808a4a06` | `dword[arg+4] & 0x3000` required, else `0x16` |
| id | `0x808a0f0a` `bextr ebx,ecx,0x608` | `0x808a4a1a` | id = bits [8..13], start 8 len 6 |
| opcode | `0x808a0f11/0x808a0f1a/0x808a0f23` | `0x808a4a21/…` | 2=query, 1=destroy, 0=create |
| malloc entry | `0x808a0f3c` edi=`0x840`, edx=2 (M_WAITOK), r8d=`0x13`, r9d=`0xa6`; `call 0x808a0f55` | `0x808a4a4c`/`0x808a4a65` | `malloc(0x840)`; `0x13` is the same constant the frees pass, `0xa6` is the source line |
| bzero | `0x808a0f65` `call 0x80460c20` | `0x808a4a75` | zero 0x840 |
| malloc sub | `0x808a0f8a` edi=`0x18`, line 0xa9 | `0x808a4a9a` | `malloc(0x18)` M_WAITOK |
| sub init | `0x808a0f97` store at `[r15+0x830]`; `0x808a0faa..0x808a0fbf` zero +4/+8/+0xc/+0x10; `0x808a0fc7` `[sub]=0x40` | idem | ring capacity 0x40 |
| back‑ptr | `0x808a0fcd` `[r15+8]=r14` | idem | softc |
| lock | `0x808a0fd1` `call 0x808a13b0` | `0x808a4ae1` | global mutex (`0xffffffff83b44428`) |
| dup check | `0x808a0fe0` `cmp [rax+0x10],ebx` → `je 0x808a1152` | idem | on match: unlock, `free(sub,0x18)` `0x808a1178`, `free(E,0x840)` `0x808a1193`, return **`0x10` EBUSY** |
| id store | `0x808a0ff5` `[r15+0x10]=ebx` | `0x808a4b05` | under lock |
| publish | `0x808a0ffd` `[r15+0x838]=[r14+0x68]`; `0x808a1004` `[r14+0x68]=r15` | `0x808a4b0d/14` | list head = entry |
| **unlock** | `0x808a1008` `call 0x808a13d0` | `0x808a4b18` | **window opens** |
| size | `0x808a100d` `qword[r15+0x28]=0x170` | `0x808a4b1d` | first post‑unlock write |
| alloc | `0x808a1022` rdi=`[r14+0x18]`; `0x808a1026` `call 0x80a74680` | `0x808a4b36` | `dce_alloc_eop`; writes `[E+0x18]`,`[E+0x20]` |
| test | `0x808a102b` `test eax,eax; je 0x808a11a2` | `0x808a4b3b` | failure → re‑walk §1.2 |
| copyout | `0x808a11a2` rax=`[r15+0x18]`; `0x808a11a8` `[r13+8]=rax`; `0x808a11ac` rax=`[r15+0x28]`; `0x808a11b0` `[r13+0x10]=rax` | `0x808a4cb2..c0` | arg+8 = GPU VA, arg+0x10 = 0x170 |
| event | `0x808a11b4` edi=`[r14+0x80]`; `0x808a11bb` `call 0x80e755e0` (esi=id) | `0x808a4ccb` | 5 records; **fatal on failure** |
| fatal | `0x808a11c5 test` / `0x808a11c8 je 0x808a1356` → else logs `0x808a11e8`,`0x808a1207`; backtrace `0x808a120c`; `0x808a1242 call 0x80ec8050`; **`0x808a1247 ud2`** | `0x808a4cd5/…/0x808a4d52/0x808a4d57` | return 0 only if event rc==0 |

Entry layout (all offsets verified in both kernels): `+0x08` softc · `+0x10` id (dword) · `+0x18` GPU VA ·
`+0x20` DMAP ptr · `+0x28` size `0x170` · `+0x830` 0x18‑byte sub‑object · `+0x838` list next.
List head = `softc+0x68`; softc = 0x98‑byte per‑open object (`0x808a1b2d`); `softc+0x18` = per‑open ctx
(0x108 bytes, allocator `0x80a74920`, stores at `0x808a1c14`); `softc+0x80` = unit tag copied from
`[dev+0xbc]` (`0x808a1bdf`).

### 1.1 `dce_alloc_eop` (`0x80a74680`; 13.60 `0x80a74820`)

```
0x80a7469b add r12,0x98                 ; pool = ctx+0x98
0x80a746a5 call 0x80e1c170              ; one-time init; NONZERO -> log + ud2 0x80a74737
0x80a746c2 jmp   0x80e1c300             ; real slot allocator (tail call)
```
Init helper `0x80e1c170` (13.60 `0x80e00400`): if `byte[pool+0x12] == 0` → `bzero(pool,0x38)`
(`0x80e1c1a7`), `copyin 4 bytes` from the fixed VA **`0xc80004000`** (`0x80e1c1bc/0x80e1c1d9`, page‑faultable),
optionally `0x80bfaea0` gvmsw open (`0x80e1c224`), resolve the DMAP address via `0x80afd680`
(`0x80e1c287`), `bzero(base,0x4000)` (`0x80e1c2bb`), then
`pool+0x00 = DMAP base` (`0x80e1c2c4`), `pool+0x08 = 0xc80004000` (`0x80e1c2c0`),
`pool+0x12 = 1` (`0x80e1c2c8`), `word[pool+0x10] = 0x4000` (`0x80e1c2cd`).
**One‑time per ctx**, i.e. per `open()`.

Allocator `0x80e1c300` (13.60 `0x80e00590`): `cmp rcx,0x200; ja err` (`0x80e1c30e`);
`cmp byte[pool+0x12],1; jne err` (`0x80e1c31b`); then **32 unrolled occupancy compares**
`cmp byte[pool+0x14..0x33]` (`0x80e1c325 … 0x80e1c526`), each `jne` to the found path; index in
`r12d`. Found (`0x80e1c5b1`): `rbx = DMAP base + idx*0x200`, `r13 = 0xc80004000 + idx*0x200`,
`bzero(rbx,0x200)` (`0x80e1c5cd`), `*(E+0x18) = r13` (`0x80e1c5d6`), `*(E+0x20) = rbx` (`0x80e1c5d9`),
`byte[pool+0x14+idx] = 1` (`0x80e1c5de`), return 0. Exhaustion/not‑ready/size>0x200 →
two logs (lines `0x2be`/`0x2ac`) and **`mov eax,0xc` at `0x80e1c5a7`**.

Free inner `0x80e1c600` (13.60 `0x80e00890`, reached by tail‑jmp from `dce_free_eop` `0x80a74740`):
`cmp rdx,0x200; ja err` (`0x80e1c604`), ready check (`0x80e1c60d`), loop `rcx = 0..0x4000` step `0x200`
matching `rsi == pool_base+rcx` (`0x80e1c633/0x80e1c63f`), then `byte[rax] = 0`
(`0x80e1c644`). Not found → log line `0x2c3` + `0xc`. **No ownership check**: it frees any slot whose
VA matches. The destroy path *discards* this return value (`0x808a1300` call, no test).

### 1.2 Error re‑walk (`0x808a1033`, 13.60 `0x808a4b43`)

```
0x808a1033 mov r12d,eax            ; save err (0xc)
0x808a1036 call spin_lock
0x808a103b mov rax,[r14+0x68]      ; head
0x808a103f cmp rax,r15 ; je 0x808a1249        ; head case
0x808a1050 mov rcx,rax                          ; loop top (predecessor)
0x808a1053 mov rax,[rax+0x838]     ; <<< NULL deref if rax==0
0x808a105a cmp rax,r15 ; jne 0x808a1050
0x808a105f mov rax,[rax+0x838] ; 0x808a1066 mov [rcx+0x838],rax   ; splice
0x808a1249 mov rax,[rax+0x838] ; 0x808a1250 mov [r14+0x68],rax    ; head unlink
0x808a1254 call spin_unlock
0x808a1259 mov rdi,[r15+0x830] ; 0x808a127a call free(0x18)  (line 0xcd)
0x808a1284 edx=0x840           ; 0x808a1295 call free(0x840) (line 0xce)
0x808a129a mov eax,r12d        ; return 0xc
```

### 1.3 Destroy (`0x808a1072`, 13.60 `0x808a4b82`)

lookup `0x808a1090` (`cmp [r15+0x10],ebx`); not found → `0x808a10d1` unlock, `0x808a10d6 eax=0x16`.
Unlink head `0x808a12e0`/`0x808a12e7`, mid‑list `0x808a113f`/`0x808a1146`;
unlock `0x808a12eb`; read `[E+8]`,`[E+0x18]`,`[E+0x28]` at `0x808a12f0/0x808a12f4/0x808a12f8`;
`0x808a1300 call dce_free_eop`; `0x808a1326 free([E+0x830],0x18)`; `0x808a1341 free(E,0x840)`;
`0x808a134f call 0x80e75860(unit,id)` (event cleanup); return 0 (`0x808a1354 xor eax,eax`).
That is measurement 3 exactly: destroy on a live id returns 0, and a later `query` (or a second
`destroy`) on the same id falls into the not‑found branch `0x808a10d1/0x808a10d6 eax=0x16` → userland
sees `−1` with errno 22. Query's successful variants are at `0x808a10e0..0x808a10f8` (ring empty →
zeros in arg+8..+0x20) and `0x808a12a2..0x808a12de` (copy a 0x20‑byte row).

---

## 2. A — why the 18th simultaneous create panics

### 2.1 Only three create‑path panic sites exist

1. `0x80a74737 ud2` — init helper returned nonzero (`jne 0x80a746c7`, log `%s[%d]:panic:` with
   `"dce-proc"`). Reachable **only on the first create of an open**, and the first 17 succeed ⇒
   init succeeded and `pool+0x12 == 1` forever after. **Not this.**
2. `0x808a1053 mov rax,[rax+0x838]` with `rax=0` — error re‑walk ran off the list. Requires
   (a) `dce_alloc_eop` **returned nonzero** *and* (b) the caller's own entry is no longer in the list.
   In a pure create sequence there are no destroys, so the entry is the list head and
   `0x808a103f` matches → head‑case self‑clean → returns `0xc`. **Structurally impossible here.**
3. `0x808a1247 ud2` after `0x808a1242 call 0x80ec8050` — the event‑registration call
   `0x808a11bb → 0x80e755e0` returned nonzero. Logs `dce-usereop`‑scoped panic with
   `(error, unit, id)` = `(0xc, 0, 0x21)`.

### 2.2 Why (2) cannot fire at 18, and why the slot pool is not the guard

* The pool is **per `open()`** (`ctx` = fresh 0x108 object from `0x80a74920`, stored at
  `softc+0x18`), has **32** slots (`0x4000/0x200`), and its occupancy bytes live at
  `ctx+0xAC..0xCB`. At 17 live it is 17/32 busy, not full. No `cmp` against 17/18 exists.
* Slot index 17 is inside the region the init helper already zeroed: `bzero(DMAP(comm),0x4000)`
  at `0x80e1c2bb` runs *before* create #1, so slot‑17's page (`base+0x2200`) had already been written
  without faulting. Therefore (iii) "the 17th slot is unmapped/poisoned" is also refuted — the write
  would have to fault during init.
* Measurement 2 confirms the pool is per‑open and index‑ordered: after 17 creates (slots 0..16),
  `destroy(0x10)` frees slot 0 and the next create returns **`0xc80004000`**; `destroy(0x11)` frees
  slot 1 → next create returns **`0xc80004200`**. That is the allocator's *lowest‑index‑free* policy
  (`0x80e1c325` scans `+0x14,+0x15,…`), **not** a LIFO stack — see §4.1.

### 2.3 The actual guard: the global `dce-event` record table

`0x80e755e0` (13.60 `0x80e581e0`), entered only from create success (`0x808a11bb` is its **only**
call site in the kernel — verified by scanning every `e8 rel32` in `.text`):

* locks a global mutex (`0x806cf8d0`, mutex at `0xffffffff84032848`),
* performs **five independent first‑free scans + inserts** into a global table:
  scans at `0x80e75604/0x80e75664/0x80e756bf/0x80e7571f/0x80e7577c`, each testing
  `cmp dword [rax],0` and bounded by an index compare against **`0xa6`** (`cmp r15,0xa6` at
  `0x80e7561c` for the first scan; `cmp rax,0xa6` at `0x80e7567c`, `0x80e756dc`, `0x80e7573c`,
  `0x80e7579c`) → **166 entries**; inserts at `0x80e7562a`, `0x80e75689`, `0x80e756e9`, `0x80e75746`,
  `0x80e7580d`;
* table base **`0xffffffff840312d0`** (13.60 `0xffffffff84001180`), stride `0x20`, size `0xA6*0x20 =
  0x14C0`; entry: `+0x00` state (0 free / 3 used), `+0x04` unit, `+0x08` tag qword
  (`0x6400000010`, `0x6500000011`, `0x6600000012`, `0x6000000013`, `0x6700000014`), `+0x10` id,
  `+0x14` index, `+0x18` zero;
* per‑tag high‑water counters at `0xffffffff840328d0..e0` (bumped at `0x80e7565d`, `0x80e756b9`,
  `0x80e75719`, `0x80e75776`, `0x80e7583d`);
* any scan that exhausts the table jumps to `0x80e757a4` → unlock, two logs (`dce-event`, line
  `0x2cf`), **`mov eax,0xc` at `0x80e757fd`**, return.

So **one EOP = 5 records**, the table is **global** (fixed address + one global mutex), and the live
ceiling is `floor(166/5) = 33` EOPs system‑wide.

Destroy removes them again: `0x80e75860` (13.60 `0x80e58460`) clears every entry with `state==3 &&
[+4]==unit && [+0x10]==id` (`0x80e75928/0x80e7592d/0x80e75933/0x80e75938`), scanning
`[min(low‑water), max(high‑water))`. `close()` runs the whole‑unit variant `0x80e75960`
(`0x80e75a18/0x80e75a1d/0x80e75a22`) which clears **every** record for the device unit — see §5.

### 2.4 Arithmetic of the measurement

Let `U` be records in use before our process starts. Our k‑th create costs 5. 17 succeed, the 18th
fails ⇒ `U + 85 ≤ 166 < U + 90` ⇒ **`U ∈ [77,81]`**. Since every consumer is a create
(5 records each, single call site) and `U` must therefore be a multiple of 5, **`U = 80`**, i.e.
**the console already had exactly 16 live EOPs** (system compositor or a still‑open earlier fd).
Check against measurement 2: 17 live (80+85 = 165 used, 1 free) → destroy frees 5 (160) →
create (165) OK → destroy (160) → create (165) OK. ✔

The 18th create therefore *does* allocate a slot and *does* write `arg+0x08 = 0xc80006200` — then dies
in the event append. Userland never sees the ioctl return, hence "no beacon at all".

**Confidence:** panic site and mechanism **high**; `U = 80` / "16 system EOPs" **medium** (it is the
only multiple of 5 in the interval, but the source of those 16 EOPs cannot be seen statically).

### 2.5 The experiment that separates this from "slot 17 is poisoned"

Both models — event‑table exhaustion and a hypothetical bad slot index 17 — predict "17 live OK,
18th create panics", because the 18th live EOP is also the first to take slot index 17
(`cmp byte[pool+0x25],1` / `mov r12d,0x11` at `0x80e1c436`; 13.60 `cmp`/`mov r15d,0x11` at
`0x80e006cc`/`0x80e006d0`). They are separated by the §5 reset:

1. `open("/dev/dce")`; `open`+`close` a second fd (clears every `(unit)` record, `0x80e75960`);
2. on the first fd create ids `0x10..0x2f` (32 creates ⇒ slots 0..31, 160 records).

* event‑table model → **all 32 succeed**, the 33rd fails in the pool (`−1`/ENOMEM, self‑clean);
* poisoned‑slot model → the 18th create (slot index 17) panics again.

Static evidence already favours the first: the init `bzero(base,0x4000)` at `0x80e1c2bb` writes
slot‑17's page during create #1, so any unmapped/poisoned state there would detonate then.
Confidence in this prediction: **high**; it is the cheapest way to close the one remaining static gap.


---

## 3. B — every allocation the create path performs per EOP

| # | resource | instruction | size / limit | failure behaviour |
|---|---|---|---|---|
| 1 | EOP entry | `0x808a0f55 call 0x80e1c6e0`, size `0x840`, flags `edx=2` (M_WAITOK), const `0x13`, line `0xa6` | 4096 zone; **no limit** | cannot fail (M_WAITOK); no NULL check in code |
| 2 | sub‑object | `0x808a0f8a call 0x80e1c6e0`, size `0x18`, line `0xa9` | 32 zone; **no limit** | cannot fail |
| 3 | slot | allocator `0x80e1c300`: `cmp byte[pool+0x14..0x33]` (`0x80e1c325…0x80e1c526`), stride `0x200`, region `word[pool+0x10]=0x4000` (`0x80e1c2cd`) | **32 per open(ctx)**; VA `0xc80004000+idx*0x200`; DMAP `pool[0]+idx*0x200`; lowest free index wins | **`0xc` at `0x80e1c5a7`** → error re‑walk (self‑cleans; no panic single‑threaded) |
| 4 | 5 event records | `0x80e755e0`: scans bounded by `0xa6`, 5 inserts | **166 entries global ≡ 33 EOPs system‑wide**; **5 per EOP** | **`0xc` at `0x80e757fd`** → handler **panics** `0x808a1247` |
| 5 | list membership | link at `0x808a0ffd/0x808a1004`; dup walk `0x808a0fe0` | 48 usable ids (`0x10..0x3f`), dup‑checked, **no count cap** | dup → `0x10` EBUSY, temp entry freed (`0x808a1178/0x808a1193`) |
| 6 | comm‑area mapping (~one‑time) | init helper `0x80e1c170`: copyin `0xc80004000` `0x80e1c1d9`, `0x80afd680` `0x80e1c287`, `bzero 0x4000` `0x80e1c2bb` | once per ctx (per open) | failure → wrapper panic `0x80a74737` |

Not present on the path: **no GPU page‑table entries, no per‑EOP physical pages, no per‑EOP gvmsw
object, no dce counter/bitmap other than the 32 occupancy bytes.** (`gvmsw` is touched only by the
one‑time init helper.) The `sys_ioctl` IOC_INOUT buffer for the 0x58‑byte arg is allocated per
*ioctl*, not per EOP.

**Conclusion for B:** the only per‑EOP resource whose limit is anywhere near 17/18 is #4; #3 is 32,
#1/#2/#5 are unbounded, #6 is not per‑EOP.

Two scoping details that matter when reading the measurements: the ctx (and therefore the 32‑slot
occupancy bitmap at `ctx+0xAC`) is **per `open()`**, while the 0x4000 comm area it maps is
**per process** (`[ctx+0x10] = proc`, stored by `0x80a749e3`; `[ctx+0x08] = pid`, `0x80a749d1`), so two
fds in one process have independent bitmaps over the *same* VAs (slot aliasing across fds). The
`dce-event` records, by contrast, carry only `(unit,id)` — `[rec+4] = [dev+0xbc]`, `[rec+0x10] = id`,
no pid — so a destroy/close in one process clears matching records belonging to any process.

---

## 4. C — byte‑level trigger sequences

Preliminaries that change the prior recipe:

* **Slot policy is lowest‑index‑free, not LIFO.** The scans run `+0x14, +0x15, …, +0x33`
  (`0x80e1c325…0x80e1c526`). Freeing slot *k* while slots `<k` are still busy looks LIFO because *k*
  is then the lowest free; free two slots (e.g. 0 and 1) and the next two creates take **0 then 1**
  (FIFO by index). Make reuse deterministic by destroying **one** id at a time, and the id you destroy
  must be the one owning the lowest busy slot.
* **`dce_alloc_eop` cannot fail at ≤17 live** (pool 17/32; size and ready flag fixed). So the error
  re‑walk `(b)/(c)` — the previously proposed double‑free steering — is **unreachable** on this
  console in that state. It becomes reachable only after the §5 reset.
* A create returns **0** (with VA at `arg+0x08`, size `0x170` at `arg+0x10`), **−1/EBUSY(0x10)** for a
  duplicate id, or **−1/EINVAL(0x16)** for not‑found (destroy/query) / bad gate.

Common arg bytes (little endian, 0x58 bytes, `ioctl(fd, 0xc0588212, &arg)`):

```
create  X : 00 00 00 00 | (X<<8) as u32 | 50×00      e.g. X=0x30 -> 00 00 00 00 00 30 00 00 …
destroy X : 01 00 00 00 | (X<<8)        | 50×00
query   X : 02 00 00 00 | (X<<8)        | 50×00
```

`X<<8` automatically sets bit 12 or 13 for `X ∈ [0x10,0x3f]`, satisfying `test F,0x3000`.

### 4.1 Fast path (a) — destroy wins the post‑unlock window. **Reachable at ≤17 live** (2 is enough)

Setup: `open("/dev/dce")` → `fd`; one warm create+destroy on any id (runs the init helper outside the
race, leaving 0 live and the pool initialised).

Threads (same `fd`, same id `X`):

* **C**: loop `create(X)`; save `arg+0x08/0x10`; then `destroy(X)` to reset.
* **D**: loop `destroy(X)`, several instances.
* Optional **C'** (reclaim): loop `create(Y)` with a *free* id, to reuse the freed 0x840 chunk.

Required interleaving: D must complete *unlink → `dce_free_eop` → free(sub) → free(E)*
(`0x808a12e0…0x808a1341`) while C is between `0x808a1008` (unlock) and `0x808a11b0` (copyout).
In practice C must be **preempted right after the unlock** — the remaining C path is only a handful of
instructions (`0x808a100d`, `0x808a1026`, `0x808a11a2..0x808a11b0`), so the winner is a scheduler
race, not a spin race; many D threads + a reclaim thread raise the hit rate.

What the winning create writes into the freed 0x840 chunk, in order:

| field | write | 14.22 | 13.60 |
|---|---|---|---|
| `+0x28` | `0x170` | `0x808a100d` | `0x808a4b1d` |
| `+0x18` | GPU VA `0xc80004000+idx*0x200` | `0x80e1c5d6` | `0x80e00870` |
| `+0x20` | **DMAP kernel pointer** of the slot | `0x80e1c5d9` | `0x80e00873` |
| (slot) | `bzero(slot,0x200)` + mark busy | `0x80e1c5cd`, `0x80e1c5de` | `0x80e00863`, `0x80e00876` |
| `+0x830` | **not touched after the free** | — | — |
| `+0x838` | **not touched after the free** | — | — |

Copied back to userland from the (possibly freed/reclaimed) chunk:
`arg+0x08 = [E+0x18]`, `arg+0x10 = [E+0x28]` (`0x808a11a2…0x808a11b0`) — a 16‑byte UAF **read**, and
the `+0x20` DMAP store is a 8‑byte UAF **write of a kernel pointer**.

Destroy timing sub‑cases (all decided by what D reads at `0x808a12f4`/`0x808a12f8`):

* D reads `[E+0x18] == 0` (freed before C's alloc store): `dce_free_eop(ctx, 0, 0x170)` matches no
  slot → **slot leaked**; C then takes the next free slot and writes it into the freed chunk.
* D reads the VA (freed after C's alloc store): the slot is freed **and** C still returns that VA to
  userland (`create`=0, `query/destroy`=−1) — the "same VA owned by nobody" state.

`+0x838` relink (`cmp rax,r15`): it is an **address‑only** comparison (`0x808a103f`/`0x808a105a`), so
if a reclaiming create's `malloc(0x840)` returns the same address, that create's publish
(`0x808a0ffd`/`0x808a1004`) makes the match automatic with **no ownership check**. But it matters
only in the error re‑walk; in the fast path there is no walk. Holding it as *automatic given address
reuse* — the LIFO behaviour of the 4096 malloc zone is not verified here (§7).

### 4.2 Error re‑walk path (b)/(c) — needs `dce_alloc_eop` to fail ⇒ need **32 live**

Preconditions: pool full (32 slots busy on this ctx) and at least one create attempt in flight.
On this console that requires the §5 reset first, otherwise the event table panics at 18.

1. Reset table (§5): `open` fd2, `close` fd2.
2. On `fd`: warm init; then 32 creates on ids `0x10..0x2f` → VAs `0xc80004000..0xc80007e00`
   (slots 0..31), 160 records used.
3. Probe (safe): `create(0x30)` → publishes, `dce_alloc_eop` returns `0xc` (`0x80e1c5a7`), head‑case
   unlink (`0x808a1249/0x808a1250`), frees entry+sub (`0x808a127a/0x808a1295`), returns
   **−1/ENOMEM**. No panic. This proves pool exhaustion.
4. Threads on id `0x30` (plus periodic destroy of a holder id to free one slot):
   **T_stall** loops `create(0x30)` (always fails alloc);
   **T_destroy** loops `destroy(0x30)`; **T_reuse** loops `create(0x30)`.
5. Winning interleaving for (c): T_stall publishes E(X) and unlocks `0x808a1008`;
   T_destroy unlinks+frees E (`0x808a12e0/0x1326/0x1341`);
   **T_reuse** `malloc(0x840)` returns E's address, its dup‑check passes (X is no longer in the list),
   and it publishes (`0x808a0ffd/0x808a1004`).
   Then T_stall relocks (`0x808a1036`), matches the head by address (`0x808a103f`), unlinks
   (`0x808a1249/0x808a1250`), unlocks (`0x808a1254`) and **frees T_reuse's entry**
   (`0x808a127a`, `0x808a1295`), returning `0xc`.
   Two sub‑orderings, both wins:
   (i) T_stall's free lands before T_reuse's own alloc/copyout → T_reuse's `0x808a100d`,
   `0x80e1c5d6`, `0x80e1c5d9` and `0x808a11a2..b0` are UAF write/read on the freed chunk;
   (ii) it lands after → T_reuse returns a VA for an unlinked EOP (slot still busy ⇒ leak).
   Result: a live EOP freed under its owner with no unlink of *its* ownership record, its slot still
   marked busy, and (in (i)) the creator's kernel‑chosen values written into free memory.
6. If nothing relinked the address before T_stall relocks, the walk reaches the tail and
   `0x808a1053` dereferences NULL → **kernel panic**. That is outcome (b).

So: **(a) is free and always available; (b) is the panic; (c) is a free‑of‑live (UAF write/read)
requiring the table reset.** A literal freelist double‑free is *not* produced by this path: the walk
always unlinks before freeing, so the same address cannot be re‑freed without an intervening
re‑linking malloc — which consumes the freelist entry. (This corrects the "double‑free" label used in
`finding6-alloc-eop-and-steering.md`; the exploitable property is overlapping live/free ownership, not
two entries in the freelist.)

---

## 5. D — non‑destructive observables and the minimal destructive step

| mechanism | non‑destructive proof the window/limit was hit | minimal destructive step |
|---|---|---|
| fast path (a) | `create(X)`=0, `destroy(X)`=0, `query(X)`=**−1**, and the VA the raced create returned is **never handed out again** (its busy byte is stuck at 1 because D read `[E+0x18]==0`). Opposite signal: if D freed *after* C's alloc store, that same VA *is* returned by the next create (and the next create's VA advances past it). Third (interleaving evidence, not UAF evidence): if the destroy completes before the creator's event append, the next 5 records are inserted for an id with no live EOP — the table drifts by +5 with no live EOP, and only `close()` clears them. | reclaim the freed `0x840` chunk (setsockopt `IPV6_RTHDR`/sticky option buffer) inside the preemption gap; read the buffer back → `+0x20` is a **kernel DMAP pointer** ⇒ first kernel read. |
| events/limit (A) | deterministic arithmetic: success count before panic = 17 ⇒ 16 pre‑existing EOPs; after `close()` reset a single fd can create **32** (see below), proving the counter is the table, not the pool. | deliberately create the 18th live EOP (console reboot). |
| error re‑walk (b) | with 32 live, `create` returns **−1/ENOMEM** and `query` on that id returns −1 (self‑clean), repeatedly — no panic. | race a `destroy` into the re‑walk window and *don't* relink ⇒ NULL deref `0x808a1053`. |
| error re‑walk (c) | with 32 live and a racer, afterwards `create(X)` returned 0 earlier but `query(X)/destroy(X)` return −1, and the slot VA that T_reuse received is leaked (next creates skip it). | reclaim the freed chunk with user‑readable kernel memory and read back the UAF‑written fields; then use the slot/entry aliasing for overlapping allocations. |

**Table reset (non‑destructive, and the key to reaching the error path):**
`close()` on any `/dev/dce` fd → `0x808a1f3e dec [softc+0x28]` → 0 → `0x808a1f51 call 0x808a0c00`
(destroy‑all list walk, `0x808a0c30…0x808a0c8e`) → tail‑jmp `0x80e75960(unit)` which clears **every**
`state==3` record with `[+4]==unit` (`0x80e75a18/0x80e75a1d/0x80e75a22`). One `open()`+`close()` from
userland therefore resets the global counter for unit 0 — including the records of the 16 pre‑existing
EOPs (their owners keep their own list entries; only the shared accounting is wiped).
After the reset: create 32 (160 records ≤166) — all succeed; the 33rd fails in the **pool**, not the
table, and self‑cleans. That two‑step is itself the non‑destructive discriminator between #3 and #4.

**Duplicate‑id probe (cheapest list probe):** with no live id X, `create(X)` returns 0; with X live,
the dup path (`0x808a0fe0 → 0x808a1152`) returns **−1/EBUSY(0x10)** and frees only the temporary entry
(no slot, no records). Use it to test whether a raced id is still linked before/after a race without
consuming resources. (One such probe on a free id *does* consume a slot+5 records, so pair it with
`destroy`.)

---

## 6. E — 13.60 cross‑check (every cited address)

Compared by normalised instruction stream. "identical" = same mnemonic/operand sequence with only
call/jmp/lea targets and rip displacements differing (link layout), or register‑allocation differences
where noted.

| 14.22 | 13.60 | verdict |
|---|---|---|
| handler `0x808a0ee0` | `0x808a49f0` | **identical**, 286 instructions (`0x808a0ee0..0x808a1390`, i.e. gate, create, dup, destroy, query, error re‑walk, panic, frees) — 0 diffs after masking targets |
| gate `0x808a0ef6` / bextr `0x808a0f0a` | `0x808a4a06` / `0x808a4a1a` | identical |
| malloc entry/sub `0x808a0f55`/`0x808a0f8a` | `0x808a4a65`/`0x808a4a9a` | identical |
| publish `0x808a0ffd/0x808a1004`, unlock `0x808a1008`, `+0x28` `0x808a100d` | `0x808a4b0d/14`, `0x808a4b18`, `0x808a4b1d` | identical |
| alloc call/test `0x808a1026/0x808a102b` | `0x808a4b36/0x808a4b3b` | identical |
| copyout `0x808a11a2..0x808a11b0` | `0x808a4cb2..0x808a4cc0` | identical |
| event call `0x808a11bb` | `0x808a4ccb` | identical; **only call site of `0x80e755e0`/`0x80e581e0` in each kernel** (full `.text` `e8` scan) |
| fatal `0x808a1242`/`ud2 0x808a1247` | `0x808a4d52`/`ud2 0x808a4d57` | identical |
| re‑walk `0x808a1033/0x1053/0x105f/0x1066` | `0x808a4b43/0x4b63/0x4b6f/0x4b76` | identical |
| head unlink `0x808a1249/0x1250`; error frees `0x808a127a/0x1295` | `0x808a4d59/0x4d60`; `0x808a4d8a/0x4da5` | identical |
| destroy `0x808a1090`, unlink `0x808a12e0/0x12e7`, unlock `0x808a12eb`, `0x808a1300/0x1326/0x1341/0x134f` | `0x808a4ba0`, `0x808a4bf0/0x4bf7`, `0x808a4bfb`, `0x808a4e10/0x4e36/0x4e51/0x4e5f` | identical |
| dispatcher `0x808a1cf0`, cmd `0x808a1d9a`, handler call `0x808a1eac` | `0x808a5800`, `0x808a58aa`, `0x808a59bc` | identical |
| wrapper `0x80a74680`, panic `ud2 0x80a74737` | `0x80a74820`, `ud2 0x80a748d7` | identical (60 insns) |
| init helper `0x80e1c170` (bzero `0x80e1c1a7`, copyin `0x80e1c1d9`, `0x80afd680` `0x80e1c287`, bzero 0x4000 `0x80e1c2bb`, bases `0x80e1c2c0/c2c4/c2c8/c2cd`) | `0x80e00400` | identical except 2 rip displacements (the two global constants OR'd into the direct‑map base) |
| allocator `0x80e1c300` | `0x80e00590` | **same structure and constants**: 33 `cmp byte[rdi+…]` (ready `+0x12`, slots `+0x14..+0x33`, offsets identical in order), `0x200` size check, `0x4000` bound, `0xc` error (13.60 `mov ebx,0xc` `0x80e0083d`), same source lines `0x2ac/0x2be`; differs only in register allocation (`r12d` vs `r15d`) and stack slots |
| free inner `0x80e1c600` (`0x80e1c604/60d/62a/63f/644`) | `0x80e00890` (`0x80e00894/89d/8ba/8cf/8d4`) | identical (43 insns, 0 diffs) |
| event register `0x80e755e0` (5 scans, bound `0xa6`, failure `0x80e757fd`) | `0x80e581e0` (failure `0x80e583fd`) | identical structure; table base `0x840312d0` ↔ `0x84001180`, 166×0x20, same tags `0x10..0x14`; diffs are only rip displacements and the error‑return register |
| event cleanup `0x80e75860` / `0x80e75960` | `0x80e58460` / `0x80e58560` | identical modulo rip displacements |
| close `0x808a1ec0` (`0x808a1f3e/0x808a1f51/0x808a1f5a`), destroy‑all `0x808a0c00` | `0x808a59d0` (`0x808a5a4e/0x808a5a61/0x808a5a6a`), `0x808a4710` | identical (close: 5 rip‑disp diffs of 70 insns) |
| open body `0x808a1b99` (`softc+0x80` `0x808a1bdf`, ctx store `0x808a1c14`), ctx alloc `0x80a74920` | `0x808a56a9` (`0x808a56ef`, `0x808a5724`), `0x80a74ac0` | identical |

### 6.1 Callees and data addresses

Callee entry points cited in the text, at their 13.60 addresses (each verified by decoding the call at
the twinned site):

| callee | 14.22 | 13.60 |
|---|---|---|
| `devfs_get_cdevpriv` | `0x806a4c60` | `0x806abb00` (call at `0x808a5830`) |
| bzero | `0x80460c20` | `0x80468ff0` (call at `0x808a4a75`) |
| malloc wrapper | `0x80e1c6e0` | `0x80e00970` (call at `0x808a4a65`) |
| free wrapper | `0x80e1c6f0` | `0x80e00980` (call at `0x808a4e36`) |
| log/printf | `0x80d2c550` | `0x80d144d0` (calls at `0x80e00838`, `0x80e00909`, `0x80e583e4`, `0x80e583f8`) |
| fatal/panic helper | `0x80ec8050` | `0x80eaaa10` (call at `0x808a4d52`) |
| panic backtrace helpers | `0x80a01050`, `0x80a01710` | `0x80a01950`, `0x80a02010` (calls at `0x808a4d1c`/`0x808a4d37`) |
| mtx lock / unlock | `0x806d0060` / `0x806d03f0` | `0x806d7190` / `0x806d7520` |
| event mutex lock / unlock | `0x806cf8d0` / `0x806cfe70` | `0x806d6a00` / `0x806d6fa0` |
| init's VA‑resolution callee | `0x80afd680` | `0x80afd620` (call at `0x80e00517`) |
| init's gvmsw‑open callee | `0x80bfaea0` | `0x80bfba00` (call at `0x80e004b4`) |
| ctx kmalloc | `0x80e1c0f0` | `0x80e00380` (call at `0x80a74b0d`) |
| ctx free | `0x80a74a80` | `0x80a74c20` (call at `0x808a5a6a`) |

Data/symbol addresses are build‑specific by nature: the dce mutex is `0xffffffff83b44428` (14.22) vs
`0xffffffff83b13698` (13.60) — verified from the `lea` in `0x808a13b4`/`0x808a4ec4` — and the
event‑table/mutex/high‑water globals (`0xffffffff840312d0`, `…32848`, `…328d0..e0`, `…32930..40`) and the
log format strings (`0xffffffff819c1970`, `0xffffffff8195ee71`, …) are quoted for 14.22 only.

**Verdict:** every *code* byte cited above is the same instruction sequence in 13.60 and 14.22; no
behavioural divergence was found. Two caveats:
(a) `13.60/kernel.elf` is rebuilt from a live RAM capture, so **its file‑backed data is not a reliable
initializer** (e.g. the event‑table symbol contains a `01/06` pattern while the 13.60 code provably
writes state `3`); data‑content claims in this report come from 14.22 `.bss` (zero) and the console
measurements only. (b) There is **no 14.00 image**, so 14.00 identity is inferred, not proven.

---

## 7. What remains unverifiable statically

1. **`U = 80` / 16 pre‑existing EOPs.** Arithmetic forces a multiple of 5 in `[77,81]`, but who owns
   those EOPs cannot be known from the images. Test: after `open`+`close` reset, count creates until
   the *pool* error (`−1`/ENOMEM) instead of a panic.
2. **14.00 text identity.** No image. Everything above is 13.60⇄14.22-verified only.
3. **Malloc‑zone reuse of the freed `0x840` chunk** (LIFO vs. other policy, and whether any other
   4096‑bucket consumer steals it) — the relink argument depends on it; not examined here.
4. **If and when the low‑water globals `0xffffffff84032930..40` get raised** (writes exist at
   `0x80e75e93/e7/…` in an unrelated trim routine). If they can exceed the index of a live record,
   `destroy`'s cleanup range (`0x80e75860`) would miss it and records would leak; the measurements
   suggest this does not happen in steady state, but it is a long‑run risk.
5. **Window width on retail SMP** for (a) — i.e. how often a creator is preempted after `0x808a1008`.
6. Whether the console's `0xc80004000` process mapping is ≥0x4000 (implied: the init `copyin` and
   `bzero 0x4000` succeed before create #1, and slot 17 is inside that range).

---

## 8. Appendix — panic strings and codes (14.22)

* wrapper (`dce-proc`): `"%s[%d]:panic:"` at `0xffffffff819c1970`, `"0x%x\n"` at `0xffffffff819c197e`,
  code logged = the init‑helper return; then `0x80a74737 ud2`.
* create (`dce-usereop`): `"%s[%d]:panic:"` `0xffffffff8195ee63`, `"%d, %d,%x\n"` `0xffffffff8195ee71`,
  args `ecx = event rc (0xc)`, `r8d = [softc+0x80] (unit)`, `r9d = id`; then `0x808a1247 ud2`.
* event table full (`dce-event`): line `0x2cf` in `0x80e757c3..`, returns `0xc` at `0x80e757fd`.
* pool exhaustion / not‑ready / oversize (`dce-md`): lines `0x2be` / `0x2ac` in `0x80e1c526` /
  `0x80e1c562`, `mov eax,0xc` `0x80e1c5a7`; free not‑found line `0x2c3`, `0xc` at `0x80e1c690`.
* errno seen by userland: `0x16` EINVAL (not found / bad gate), `0x10` EBUSY (duplicate id),
  `0xc` ENOMEM (pool full) — ioctl returns `−1` with that errno.
