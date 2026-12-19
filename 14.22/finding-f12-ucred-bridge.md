# F12 leak → our ucred VA via the leaked socket* (corrects the td_ucred shortcut)

2026-12-06. Authorized Sony HackerOne audit. Static 14.22 (IDA). Resolves the open "#2" question:
does F12's RTM_GET over-read leak `td_ucred` directly (which would let the live F7-in-WebKit write
aim at `ucred+0x60` with no extra step)? **Answer: NO — but it leaks our socket*, which bridges to
ucred in one indirection.** Relevant because 14.22 RVAs transfer to 14.00 (shift≈0,
[[kernel-1400-rva-near-zero-shift]]), so any gadget/offset pinned here is usable on-console.
**CORRECTION (2026-12-11):** the near-zero shift is unproven (one ambiguous anchor; the WebKit-lane
anchor disagrees by `0x2a0000`; the "191 CD41 AGREE" run was `0/63` and meaningless). Treat every
absolute RVA here as a 14.22 value until a same-boot oracle or kernel read confirms it on 14.00.

## What F12 actually leaks (frame geometry, verified)
The over-read is in `rt_msg2` (`0x80d09dd0`), called by `route_output` (`0x80d0a0b0`). The leaked bytes
start at `author = v34[128]` (`rbp-0xb0`) and run up to ~`author+0x100`, covering rt_msg2's pushed
callee-saved registers — which hold **route_output's** rbx/r12/r13/r14/r15 across the call:
- `author+0x80` = canary (`v35`, `rbp-0x30`).
- `author+0x88` = saved rbx = route_output's `v14`/`v12` = the `malloc((msglen+1023)&~0x3ff, M_RTABLE)`
  reply buffer DMAP VA — **freed** before return (console-confirmed in [[rw-pivot-computed-dmap]]).
- `author+0x90` = saved r12 = `round_up(msglen,0x400)` (alloc size).
- `author+0x98 == author+0xa0` = saved r13==r14 = **`struct socket *so`** (the dup DMAP ptr the S1
  Boot-2 note guessed was td_ucred).

**td_ucred is NOT leaked.** route_output does load it — `v87 = *(curthread+0x140)` (`td_ucred`) at the
cred-check sites — but only into **rdi (caller-clobbered)**; it is consumed immediately and never parked
in a callee-saved register, so it never reaches rt_msg2's pushed-register window. The S1 Boot-2
"so2 = td_ucred−0x498 with no curthread leak" shortcut ([[finding-s1-cap62-attack]]) is therefore **void**.

## The bridge: leaked so → our ucred (offset 0x318)
`so` is our own PF_ROUTE socket (the one the F12 chain creates). A socket's `so_cred` is at **offset
0x318**: `sonewconn` (`0x80710770`) does `*((u64*)so + 99) = crhold(parent->so_cred @ +792=0x318)`;
`socreate` likewise sets `so_cred = crhold(td->td_ucred)`. So:

    our_ucred_VA = *(leaked_so + 0x318)

One pointer deref off a value we already leak. No controlled-content-VA linchpin, no DMEM, no cross-cache.

## Why this matters for the live F7-in-WebKit write
The live path (dce 256-zone dangling-knlist UAF + RTHDR reclaim [alive on console] + SMAP-off userland
arming + 14.22 gadget valid on 14.00) needs a kernel **target VA** for the cap-62 write (`ucred+0x60`).
We don't know ucred's numeric VA, only `so`'s. The F7 fire gadgets deref operands from userland (SMAP off),
so a **single-indirection** gadget can chase `so → so_cred`:

**RESOLVED — the existing F7 write gadget IS the read-to-caller; no new gadget needed (verified 2026-12-06).**
Gadget `0x806377a0` (14.22; CFI-valid via slot `0x804699e0` which tail-`jmp`s to it — set `kl_lock`=slot)
disassembles to:

    rcx = *(rdi+0x18);  rax = *(rdi);  rcx = *(rcx+0x88);  *(rax+0x10) = rcx

`rdi` = `kl_lockarg` → userland buffer we fully control (SMAP off). Both the store-base `rax=*(rdi)` and the
single-deref pointer `rcx=*(rdi+0x18)` are values WE set, so the store destination is attacker-chosen.
Point it at userland and the gadget writes a once-dereferenced **kernel** value back to us. Same gadget,
both directions:

1. **Leak ucred VA (fire 1).** `kl_lockarg A1` (userland): `A1[0] = udst − 0x10`,
   `A1[0x18] = (leaked_so + 0x318) − 0x88`. → `rcx = *(so+0x318) = so_cred`; `*(udst) = ucred VA`. Read
   `udst` back in userland.
2. **Write cap-62 (fire 2).** `kl_lockarg A2`: `A2[0] = ucred + 0x50`, `A2[0x18] = (&v) − 0x88`,
   `*v = 0x4000000000000000`. → `*(ucred+0x60) = 0x4000000000000000`. Verify via `get_authinfo` sc587
   (`buf[1] = ucred+0x60 & 0x7000…`). → cap-62 → sc573 arbitrary R/W.

Each dangle's EV_ADD fires `kl_lock(kl_lockarg)` and EV_DELETE fires `kl_unlock(kl_lockarg)` — both with the
SAME `kl_lockarg` (= reclaimed `O+0x58`), so one reclaim does one logical op with its arg buffer; use **two
dangle+reclaim cycles** (reclaim is retryable) to do fire-1 then fire-2, or set `kl_unlock`=a CFI-valid `ret`
slot to suppress the duplicate call. The bridge is therefore **end-to-end on primitives we already have**;
the only hard step left is landing the dce 256-zone RTHDR reclaim from WebKit ([[finding7-status]]).

## Net
- **Corrected:** F12 → socket* (not td_ucred); S1 Boot-2 td_ucred shortcut void.
- **New:** `so_cred @ socket+0x318` makes the leaked socket* a one-deref bridge to our ucred, which removes
  the "need an arbitrary read / controlled-content VA" linchpin **for the cap-62 target** — *provided* a
  single-indirection read-to-caller CFI gadget exists (next check). The only hard step left is unchanged:
  landing the F7 dce 256-zone reclaim from WebKit ([[finding7-status]], contention wall).
- 14.22 addresses usable on 14.00 (shift≈0): rt_msg2 `0x80d09dd0`, route_output `0x80d0a0b0`,
  sonewconn `0x80710770`, so_cred off `0x318`, F7 write gadget RVA `0x4277a0`, CFI table `0x8046d260`.

Cross-refs: [[finding-s1-cap62-attack]], [[finding7-status]], [[kernel-1400-rva-near-zero-shift]],
[[finding-12-leak-primitive]], [[rw-pivot-computed-dmap]], [[cred-zone-uaf-angle]].
