# Finding 6 — how dce USES the EOP fields after creation (read/exec gadget map)

2026-12-02 · Static RE only, read-only, authorized Sony HackerOne audit. Addresses are **unslid
link addresses** (base `0xffffffff80210000`). Verified with capstone 5.0.7 against
`14.22/kernel.elf` and `13.60/kernel.elf` only (Ghidra NOT opened — parallel agent holds the lock).
Short `0x808a…` = `0xffffffff808a…`. No 14.00 image exists; 14.00 console text RVAs unknown.

## CONCLUSION (first)

- **One real kernel-read gadget exists, and it is the query op (op 2).** Forge a single EOP field —
  `[EOP+0x830]` (the sub-object pointer) — and call `ioctl(fd, 0xc0588212, {op=2, id})`. The handler
  then does a **relative read of 0x20 bytes from the EOP body at `EOP + (idx<<5) + 0x30`** and copies
  those 4 qwords straight out to the user arg, where `idx = (int32)[SUB+8]` is a **fully controlled
  signed 32-bit** value (because `SUB = [EOP+0x830]` is a pointer we control, into memory we control).
  Range ≈ **±64 GiB from the EOP base, step 0x20, 0x20 bytes per call, repeatable, frees nothing.**
- **It is a true deref/copyout gadget, not an echo** (Q3): the copied-out bytes are
  `mov reg,[rax+rdx+0x30]` with `rax = EOP base` and `rdx = idx<<5`. Only with `idx==0` does it echo
  the EOP's own `+0x30` bytes; with controlled `idx` it reads attacker-chosen memory and copies it out.
- **The base is the EOP's own (kernel-chosen) heap address — not a field we set.** So on its own the
  gadget is a *relative* read around the EOP. To make it an **arbitrary absolute** read you additionally
  need a **heap-address leak of the EOP** (then `idx = (target - EOP - 0x30) / 0x20`). Finding 12 leaks
  KASLR+canary; whether it (or the create-op OUT) yields the EOP's heap address is the one open gap.
- **No EOP operation calls through an EOP field** (Q2). Every call in the create/destroy/query handler
  is a direct `call imm` (malloc/bzero/dce_alloc_eop/dce_free_eop/event-register/knote-cleanup, all
  fixed targets). There is **no vtable/fnptr dispatch off any forgeable EOP field**, so dce gives no
  exec gadget on the 0x840 EOP. The CFI-checked indirect call (`call rdi` at `0x80658702`, guarded by
  `0x80658740`) belongs to **Finding 7** and fires off a *different* object (the 0x98-byte per-open
  cdevpriv object's dangling `knlist` kl_lock/kl_unlock), not the EOP — see §5.
- **The three sibling ioctls `0xc0188213 / 0x40d08214 / 0x9ce88211` never touch the EOP list** (Q,
  §4). They take the raw user arg (not softc), operate on global GPU-submission / dce-event tables, and
  are each `priv_check_cred`-gated at `0x80811680` (`td+0x140`) — which WebKit fails. Dead ends for EOP.
- **Firmware stability:** the entire query-op path (sub-object deref + ring read + copyout) is
  **byte-identical** in 13.60 and 14.22; only call targets / rip-relative displacements differ. High
  confidence identical on 14.00.

---

## 1. The gadget: query op 2 ring read — exact instructions

Handler `0x808a0ee0` (14.22) / `0x808a49f0` (13.60), op selector `[arg+0]==2`. `rsi/r15` = the kernel
copy of the 0x58-byte ioctl arg (sys_ioctl copies all 0x58 bytes back out on this `_IOWR` cmd).

Lookup + sub-object gate (14.22 `0x808a10e0` / 13.60 `0x808a4bf0`, **byte-identical**):
```
mov  rcx, [rax+0x830]   ; rax = matched EOP (its +0x10 == id);  SUB = [EOP+0x830]  <-- WE CONTROL
mov  edx, [rcx+4]       ; head = [SUB+4]
cmp  edx, [rcx+8]       ; vs tail = [SUB+8]
jne  <ring read>        ; head != tail  -> read path ; equal -> zero out & return 0
```

Ring read (14.22 `0x808a12a2` / 13.60 `0x808a4db2`, **byte-identical**):
```
movsxd rdx, dword [rcx+8]      ; idx = (int32)[SUB+8]           <-- CONTROLLED signed 32-bit
shl    rdx, 5                  ; idx << 5  (idx * 0x20)
mov    rbx, [rax+rdx+0x30]     ; slot+0x00   ; rax = EOP BASE (kernel-chosen, not a field)
mov    r14, [rax+rdx+0x38]     ; slot+0x08
mov    r12, [rax+rdx+0x40]     ; slot+0x10
mov    r13, [rax+rdx+0x48]     ; slot+0x18
mov    eax, dword [rcx+8]      ; tail
inc    eax
cdq
idiv   dword [rcx]             ; (tail+1) / capacity=[SUB+0]    ; #DE if [SUB+0]==0 (or INT_MIN/-1)
mov    dword [rcx+8], edx      ; [SUB+8] = (tail+1) % cap       ; WRITE to SUB -> SUB must be RW
call   spin_unlock
mov    [r15+8],  r13           ; user arg +0x08 <- slot+0x18
mov    [r15+0x10], rbx         ; user arg +0x10 <- slot+0x00
mov    [r15+0x18], r14         ; user arg +0x18 <- slot+0x08
mov    [r15+0x20], r12         ; user arg +0x20 <- slot+0x10
```
So the whole 0x20-byte window `[EOP + (idx<<5) + 0x30 .. +0x4f]` is copied out (reordered) to user
arg `+0x08..+0x27`. `idx` is sign-extended → **negative idx reads below the EOP**; positive reads above.

### What you must forge (single field + its target)
- `[EOP+0x10] = id` so the list walk matches your chosen id (id ∈ [0x10,0x3f], see arg-layout report).
- `[EOP+0x830] = SUB`, a pointer to **readable+writable kernel memory you control**, laid out as:
  - `[SUB+0x00]` = capacity, **nonzero** (e.g. `0x40000000`; avoid 0 → `#DE`, and the INT_MIN/-1 corner).
  - `[SUB+0x04]` = head, `[SUB+0x08]` = tail = **idx** (your read index); require `head != tail`.
- Everything else in the EOP is irrelevant to this gadget.

The simplest self-contained layout points `SUB` back into the forged EOP body
(`[EOP+0x830] = EOP_addr + K`, sub fields at `EOP+K`) — which needs `EOP_addr`. Any controlled chunk
at a known address works equally. **Either way a heap-address leak is the missing ingredient** to aim
the base; without it you still get a useful relative read of the EOP's heap neighbourhood.

### Reachability / safety
- ioctl `0xc0588212`, op 2, on `/dev/dce`. **No cred gate** (handler reached via dispatcher
  `0x808a1cf0` → `0x808a0ee0` with no `priv_check`). `open("/dev/dce")` console-confirmed (v0).
- **Frees nothing** — pure read + one 4-byte write to `[SUB+8]`. Repeatable, re-aimable per call by
  re-forging `[SUB+8]`. Ideal getter once the EOP bytes are controlled.

---

## 2. Other EOP field uses (not read gadgets, for completeness)

### create-success copyout (op 0) — 16-byte read-back, kernel-chosen, weak
`0x808a11a2`: `mov rax,[r15+0x18]; mov [r13+8],rax` (GPU VA) and `mov rax,[r15+0x28]; mov [r13+0x10],rax`
(size). Reads `EOP+0x18` and `EOP+0x28` back to user. On the normal path these were just written by
`dce_alloc_eop` with **kernel-chosen** values, so not attacker-aimed. Only in the race-UAF do these
reflect freed memory, and even then the creator overwrites them first. Not a controllable read.

### destroy (op 1) — controlled-pointer deref + GPU-VM free, no copyout
`0x808a12f0`: `mov rax,[r15+8]` (backptr `EOP+0x08`) → `mov rdi,[rax+0x18]` → `dce_free_eop(rdi,
rsi=[EOP+0x18], rdx=[EOP+0x28])` → `0x80a74740` does `add rdi,0x98; jmp 0x80e1c600`. So a forged
`EOP+0x08` is **dereferenced** (`[ptr+0x18]`) and the result, plus a controlled GPU VA and size, is
handed to the GPU-VM free `0x80e1c600`. This is a **controlled-pointer-chain deref feeding an
unmap/free**, i.e. a corruption/destabilisation lever, **not a copyout** → no read, and destroy also
frees the object. Avoid for a read primitive.

### sub-object `[EOP+0x830]` elsewhere
Only read-by-value for free/zero on destroy (`free([EOP+0x830],0x18)`) and the query deref above. No
call-through.

---

## 3. Q2 — call-through-EOP-field (exec): NONE on the EOP

Every `call` in `0x808a0ee0` / `0x808a49f0` is a direct immediate call. Confirmed no `call reg` /
`call [mem]` anywhere in the handler. `dce_free_eop`, `dce_alloc_eop`, the event-register
(`0x80e755e0`) and knote-cleanup (`0x80e75860`) are all fixed targets, and event-register/cleanup are
invoked with `edi=[softc+0x80]`, `esi=id` — **softc + id, never an EOP pointer**. The 0x840 EOP yields
no exec gadget.

---

## 4. Q — sibling dce ioctls do not touch the EOP

Dispatcher `0x808a1cf0` routing (14.22):

| cmd | target | cred gate `0x80811680`? | touches EOP list (softc+0x68)? |
|---|---|---|---|
| `0xc0588212` (op 0/1/2) | `0x808a0ee0` | no | **yes** (the create/destroy/query handler) |
| `0xc0188213` | `0x80a777c0(user_arg)` | **yes** | no — reads `arg[0]` as an event id, validates via `0x80baf3e0`, sleeps on a global event table |
| `0x40d08214` | `0x80a74d30(user_arg)` | **yes** | no — `bzero(arg,0xd0)`, walks a **global** GPU-submission list (`[rip+..]`, `+0xe0` links) |
| `0x9ce88211` | `0x80a76dc0(0,user_arg)` | **yes** | no — `bzero(arg,0x1ce8)`, validates a 0..3 selector against a global |
| `0x80088209` | `0x80e755c0` | no | no (knote drop-all) |
| `0x80208218`/`0xc008820b`/… | `0x80a751e0([softc+0x18],…)` | no | no (GPU ctx handler) |
| `0x80288208` | `0x80e752f0` | no | no (dce-event path) |

The three cred-gated siblings receive the **raw user arg, not the softc**, and operate on global
GPU/event state; none walk `softc+0x68` or dereference an EOP field. They are both (a) irrelevant to
the forged EOP and (b) unreachable from the WebKit sandbox (fail `priv_check_cred` at `0x80811680`,
`td+0x140`). No read/exec gadget here.

---

## 5. Q2 — the dce-event knote path (Finding 7): exec gadget on a DIFFERENT object

Important correction to the task framing: the kevent filter-13 knote does **not** attach to the 0x840
EOP. It attaches to the **0x98-byte per-open cdevpriv object** (`dce_lookup_by_pid 0x808a1400`, global
list head `0x83b44488`, freed with size 0x98), at its `knlist` field `O+0x30` (`knlist_add` `0x8051c6d0`).
That object is distinct from the EOP (separate lookup, list, size, and bucket).

The exec primitive (Finding 7) is: dangling `knlist` → a later `kevent(EV_ADD,-13)` enters
`kqueue_register` (`0x8051ac90`), loads `kl_lock`/`kl_unlock`/`kl_lockarg` from the **freed, reclaimed**
knlist, and calls them. The call is **CFI-constrained**: the guarded indirect call is `call rdi` at
`0x80658702`, immediately preceded by the CFI validation helper `0x80658740` (it calls the CFI
range-check `0x80d2f990` and conditionally diverts to a report/panic path when the target is not a
valid entry). So the target **is checked** — the forged `kl_lock` must be a valid CFI function entry
(void(void*) class, ~2,250 targets per the Finding 7 note); arbitrary-PC control is not available, but
a controlled-argument call to any CFI-valid gadget plus an interior-pointer free is. This is a
reclaim-of-0x98 exec path, orthogonal to the EOP read gadget in §1.

Detach `0x80e76450` looks the object up by current pid; do not reopen `/dev/dce` during the race
(a fresh object makes `knlist_remove` NULL-deref → panic, per Finding 7).

---

## 6. Ranking (best kernel-read first)

1. **Query op 2, forge `[EOP+0x830]` (sub-object ptr).** op=2, cmd `0xc0588212`. Yields a repeatable
   **0x20-byte relative read at `EOP + (idx<<5) + 0x30`**, `idx` a controlled signed 32-bit (±64 GiB,
   step 0x20). Frees nothing; no cred gate. **→ arbitrary absolute read once the EOP heap address is
   leaked** (otherwise relative read of the EOP's heap neighbourhood). Single field to forge (+ its
   SUB target must be RW kernel memory with `cap!=0`, `head!=tail`). **This is the read primitive.**
2. **destroy op 1, forge `[EOP+0x08]`** → deref `[ptr+0x18]` → GPU-VM free of a controlled `(ptr,GPU
   VA,size)`. **Not a read** (no copyout) and it frees the EOP; a corruption lever only. Lower value.
3. **create op 0 read-back of `EOP+0x18/+0x28`** — 16 bytes, kernel-chosen values, not attacker-aimed.
   Negligible as a read.
4. **Exec:** none off the EOP. Use the Finding 7 knote path (§5) on the 0x98 object for a
   CFI-constrained controlled-argument indirect call.

---

## 7. Firmware stability & on-console confirmation

**Byte-identical 13.60 ↔ 14.22** (instruction-for-instruction, only call targets / rip displacements
differ): the sub-object gate `mov rcx,[rax+0x830]; mov edx,[rcx+4]; cmp edx,[rcx+8]`
(`0x808a10e0` / `0x808a4bf0`); the ring read `movsxd rdx,[rcx+8]; shl rdx,5; mov …,[rax+rdx+0x30/38/40/48];
idiv [rcx]; mov [rcx+8],edx` (`0x808a12a2` / `0x808a4db2`); and the copyout order to arg `+0x08..+0x20`.
`dce_free_eop` (`0x80a74740` / `0x80a748e0`) `add rdi,0x98; jmp` shape identical. Dispatcher routing and
the cred gate at `0x80811680` identical in both. High confidence the same on 14.00 (no image to prove).

**Needs on-console confirmation:**
- A **heap-address leak of the EOP** (or any controlled chunk at a known address) to turn the §1
  relative read into an absolute read — the single remaining gap. Check whether Finding 12's leak, or
  a sprayed-neighbour read via the relative gadget itself, discloses the EOP's `0x840`-chunk address.
- The reclaim that controls the EOP bytes AND provides a RW `SUB` target: the transient `ioctl(2)`
  copyin buffer (4096 zone) controls the EOP body but is freed on ioctl return, so the SUB target must
  live in a **persistent** controlled chunk (open getter — IPv6 priv probe / `IP_MSFILTER`, per the F6
  bootstrap notes). Confirm a persistent same-time-window controlled chunk exists for SUB.
- `[SUB+0]` capacity must be nonzero at read time (else `#DE` panic); `head != tail` gate; `[SUB+8]`
  gets a 4-byte writeback each call (SUB must be writable). Validate the forged sub survives a call.
- That op-2 query is safe to issue while the EOP is in the reclaimed/forged state on retail SMP
  (it reads `[EOP+0x830]` → could fault if SUB is bad; it never frees).
