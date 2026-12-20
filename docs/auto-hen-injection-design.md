# Auto-HEN injection design (probe1410 → elfldr 9021 → bootstrapper)

Goal: after the 14.10 exploit opens the stock elfldr-v0.28 socksrv on TCP 9021,
have the payload **self-inject `bootstrapper.elf`** so the console reaches full
AniketosHEN with **no PC send step**. User framing: "bootstrapper.elf is the
only send needed."

## What already works (today, verified on live 14.10)
- `probe1410` → root → jitshm CODEEXEC → loads stock `elfldr-v0.28.elf`
  (394,568 B) → `outer main → bootstrap → separate socksrv` → **TCP 9021 stays
  open in its own process**, accepting raw ELF payloads.
- socksrv wire protocol (ps5-payload-dev/elfldr): open TCP, write **raw ELF
  bytes**, close. Bad magic → `[elfldr.elf] Unknown payload format`. Confirmed
  with `hello_thunk.elf` / `net_thunk.elf`.
- Two live 14.10 consoles reached `P1410JX entry CODEEXEC=1` (0e87a609,
  bdec151f).

## The constraint that shapes everything
1. **WebKit JS cannot open a raw TCP socket.** Auto-send to 127.0.0.1:9021 must
   be done by **native code**, not JS.
2. **`bootstrapper.elf` is 46,488,536 B (46 MB)** (lzma 8.26 MB, sha1
   `4b3cd859…`). socksrv wants raw ELF, and there is no on-device lzma
   decompressor, so the 46 MB raw image is what must land in PS5 memory and be
   written to the socket.
3. **bootstrapper was NOT tested on 14.10** by the PR author (only the
   14.00-patched daemon/util were). So the *payload itself* is unproven on 14.10.

## Primitives the probe already exposes (grounds the native work)
- Native-stub harness: writes machine code into a jitshm **RX scratch page**
  (`q.stubAddr = jxRxAddr + 0x5f000`) and **calls it** with a `payload_args`
  struct (`q.entryArg`/`sPage`). Used today for the `stub`/`dlcall`/`call` steps.
- **Raw syscall thunk**: `libkernel getpid + 0xa` (the release's "key lesson";
  inline syscalls stalled). Any syscall reachable by writing rax + calling thunk.
- Resolved **libkernel base** (`q.resKBase`) and a fixed offset table
  `P1410_SYMS` (already has `recv` @libk 0x8310, `close`, `open`, `kqueue`…).
  Adding `socket`/`connect`/`send`/`write` is a one-line-each offset addition —
  **offsets derivable from `dumps/14.00/` libkernel** (14.00==14.10 libkernel,
  LK_PROBE-confirmed).
- Arbitrary kernel R/W (`read_memory`/`write_buffer`/`write64`) + large mapped
  scratch VAs (`P1410_BIG_VA=0x602000000`, 32 MB).

## Architecture (recommended: native self-connect, protocol-correct)
Runs as a new stage **after** `P1410JX CODEEXEC=1`, i.e. after socksrv is up and
the exploit is already done (so groom stability no longer matters):

1. **Fetch** `bootstrapper.elf` (46 MB) from our server via the same
   `XMLHttpRequest` + `charCodeAt` binary-string path the probe uses for
   elfldr, into a `Uint8Array`. (~46M-iter copy loop, a few seconds; post-root,
   WebContent has the headroom.)
2. **Locate** the Uint8Array backing-store VA with the probe's existing JSC
   addrof-class primitive (same object manipulation the groom uses). No 46 MB
   kernel-RW copy — the native stub reads the buffer in place.
3. **Build a sender stub** in the RX scratch page that, via libkernel calls
   (preferred) or the raw syscall thunk:
   `fd = socket(AF_INET, SOCK_STREAM, 0)` →
   `connect(fd, {127.0.0.1:9021})` →
   loop `write(fd, buf+off, len-off)` over all 46 MB (handle partial writes) →
   `close(fd)`.
   sockaddr_in (16 B) written into `sPage` scratch.
4. **Call** the stub through the existing call harness; beacon
   `P1410HEN sent=<bytes>|ret=<..>|ok=<..>`.
5. socksrv receives the ELF → `elfldr_spawn(bootstrapper)` → full HEN.

### Alternative A — direct `elfldr_spawn` (rejected)
The probe could call elfldr's spawn on bootstrapper's bytes and skip TCP, but
staging 46 MB through the kernel-RW `img` path (`P1410_IMG_SIZE=0x60000`,
`copyRounds=8` for 394 KB) scales to thousands of rounds — far too slow. Reject.

### Alternative B — custom elfldr with embedded HEN (out of scope)
Cleanest UX (no 9021 at all) but requires building elfldr from source with a
46 MB embedded payload. No toolchain here; defer.

## The real decision: rollout safety (blast radius)
This stage would run on **every live 14.10 console** that reaches CODEEXEC, and
bootstrapper is **unproven on 14.10**. Failure modes: a wrong sender stub →
WebContent crash post-root (recoverable by reboot); a bad bootstrapper on 14.10
→ hang/panic. We cannot test locally (no 14.10 console here).

Options, recommended order:
- **(R1) Opt-in page button** "Install HEN" shown after root. No PC needed (meets
  the goal), tester chooses, zero surprise for unconsenting consoles.
  **Recommended default.**
- **(R2) Gated test variant** `probe1410hen.js` behind a query flag; prove on a
  known console (Ziggy) first, then promote to auto.
- **(R3) Full auto for everyone.** Highest blast radius; only after R1/R2 prove
  the stub + bootstrapper on 14.10.

Do **not** jump to R3 blind: a broken 46 MB auto-run on every visitor is a bad
day for a lot of real consoles.

## Effort / verification
- New code: ~1 JS fetch stage, ~1 addrof-for-ArrayBuffer, ~40-instruction native
  sender stub, 3-4 `P1410_SYMS` offsets from `dumps/14.00` libkernel. ~0.5-1 day.
- Serve `bootstrapper.elf` from host.py (allowlist already permits
  `/document/...`; place under `src/poc/`), sha1-pin `4b3cd859…`.
- Verify: beacon `P1410HEN sent=46488536|ok=1`; on a test console, confirm
  ports 9021+9048 open and the ★AniketosHEN Toolbox appears (matches the PR's
  daemon/util evidence).

## Open questions to close before coding
- libkernel offsets for `socket`/`connect`/`send`/`write` from `dumps/14.00`.
- Exact JSC addrof path for a `Uint8Array` backing store in this probe's
  primitive set (reuse the groom's object tooling).
- Does socksrv accept one 46 MB streamed write, or need chunking/flush pacing?
