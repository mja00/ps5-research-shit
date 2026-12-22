# 14.00 IPC / IPMI dump hunt — MistralIpc

Date: 2026-12-20  
Scope: `SceShellCore.elf`, `SceSysCore.elf`, `libSceIpmi.sprx`, and IPC clients in the `NKWebProcess` / `libSceNKWeb*` dependency closure. Static analysis only; no console or network access.

Evidence tags: **[V]** verified in the cited bytes/disassembly this session; **[D]** derived from those facts; **[I]** inference or unconfirmed reachability. Addresses are module RVAs unless a full kernel VA is shown. The 14.22 kernel is used only as the transport/auth proxy; applying its results to 14.00 is **[D]**, not a console-verified fact.

## Ranked TL;DR

### 1. `SceShellCoreUtil` method `0x14`: output-capacity mismatch gives a conditional daemon heap overflow and an OOB-read/info-leak path

- **[V]** The sync dispatcher at `SceShellCore.elf` RVA `0x8e4810` accepts method `0x14` and passes a client-supplied integer as the copy length, then sets the first output descriptor's actual size to that same integer. The worker at RVA `0x8de060` / `0x8de110` loads the length at `0x8de323` and calls the import at `0x8de38e`; there is no comparison against either the output descriptor's capacity or the stored string length. The selected source is the record's inline buffer at `r13+0x40` or heap buffer at `[r13+0x40]` (`0x8de343-0x8de38e`).
- **[V]** The called import is `strlcpy`, not `memcpy`: GOT `0x208ea28` resolves to NID `SfQIZcqvvms`, whose stub is RVA `0x197b600`; the NID was independently reproduced from the string `strlcpy`. Thus the write is bounded by `min(strlen(source), requested_size-1)`, but it is **not** bounded by the output capacity.
- **[D]** If an attacker can select a record whose string is longer than the advertised output capacity, this is a deterministic overflow of the daemon's output buffer, with content and maximum length bounded by that stored string. Independently, inflating the response's actual size can make the response read beyond the initialized output and disclose adjacent daemon memory. A valid record and successful client-name lookup are prerequisites; the record-creation sequence was not completed in this pass.
- **[V]** This handler has no call to the cap-62 predicate at `0x15bb680`. The server connection callback at `0x8e4850` allocates a session without a capability or authid check. The handler does require its client/record lookups to succeed (`0x8de176-0x8de241`).
- **[V]** The 14.22 response handler `ipmimgr_syscall_send_invoke_sync_method_res` at `0xffffffff80cb1740` checks the sum of response **actual** sizes against the configured hard limit, but the decompilation does not show a comparison of each actual size against its corresponding capacity. This supports the OOB-response-read assessment **[D]**; it is not a 14.00 runtime verification.
- **Reachability:** **[D]** reachable from a native process that can create an IPMI client and forge method `0x14`; not directly exposed as a JavaScript API. The current chain's WebProcess native-syscall stage is sufficient in principle, subject to the 14.00 transport check below.
- **Determinism:** **[D]** high once a suitable record exists; otherwise the lookup fails closed.
- **Single next step:** **[I]** confirm the method `0x13` record-create/update path and the exact 24-byte output-descriptor layout, then build one offline packet with a long record, small capacity, and inflated actual size. This is the highest-value candidate because it can become a controlled daemon heap overflow rather than only a read.

### 2. `libSceIpmi` high-bit packet types `0x8041` / `0x8051`: output bounds checks and zeroing are bypassed for inline output

- **[V]** In the multi-buffer sync parser at `libSceIpmi.sprx` RVA `0x2330`, the normal path selects a server/inline buffer and performs remaining-size checks. At `0x2432`, `test byte ptr [rsi+9],0x80` branches directly to `0x2455` when the high bit is set, bypassing the buffer-selection and aggregate-remaining checks at `0x251b` and following. At `0x24a1-0x24ad`, the same flag skips `bzero` for a non-privileged client. Output pointers remain based on the received packet while their sizes remain client-controlled.
- **[V]** The single-input/single-output parser at RVA `0x2b40` has the same flaw. The high-bit branch at `0x2bc8` goes to `0x2c60`, advances the output pointer by four, and reaches the handler at `0x2ca5` without the normal `packet_size-input_size-0x20` check at `0x2ce2-0x2cec`. The normal path zeroes the output at `0x2c7d-0x2c84`; the high-bit path branches around it at `0x2c77`.
- **[V]** The receive dispatcher at RVA `0x1ac0` explicitly accepts types `0x8041` and `0x8051` and routes them to these same parsers. The 14.22 receive implementation at `0xffffffff809f14f0` also accepts the high-bit forms **[V for 14.22]**.
- **[D]** A forged high-bit packet can therefore make a handler or the response path access memory beyond the received packet. The exact primitive is method-dependent: an output `memcpy`/`memset` gives a daemon-relative OOB write; a short write followed by an inflated response gives an OOB read. This is not a universal arbitrary-write claim without selecting a concrete handler.
- **Reachability:** **[D]** requires native packet forgery, not merely a normal client API call. Client creation itself is not cap-62-gated in the 14.22 proxy: command `2` reaches `ipmimgr_sv_ioctl_set_config` at `0xffffffff808fdaf0`, which validates name/config sizes but contains no capability check.
- **Determinism:** **[D]** high for the parser bypass; impact depends on the selected method and output layout.
- **Single next step:** **[I]** select one implemented `+0x10` method that writes an output buffer with `memcpy` and trace its response size through `0x80cb1740`; then validate one `0x8041` and one `0x8051` packet offline before any console test.

### 3. Multiple `SceShellCoreUtil` handlers call `strlen` on packet pointers without proving NUL termination

- **[V]** The import at `SceShellCore.elf` RVA `0x197a970` is `strlen` (GOT `0x208e3e0`, NID `j4ViWNHEgww`). Methods `0x02`-`0x05` at handlers `0x8dd080`, `0x8dd1d0`, `0x8dd320`, and `0x8dd470` call it on client data and then allocate/copy using the result. Methods `0x13` and `0x14` at `0x8ddc90` and `0x8de060` repeat the pattern.
- **[V]** The `libSceIpmi` parsers validate descriptor counts and byte lengths, but do not validate that a string argument contains a NUL within its declared input buffer.
- **[D]** A non-terminated argument causes an OOB read until an incidental NUL is found, followed by an allocation/copy of that unintended length. The reliable impact is daemon crash/undefined behavior; information disclosure depends on whether the selected handler returns or logs the resulting string. This is separate from the capacity mismatch in finding 1.
- **Reachability/determinism:** **[D]** native forged input; deterministic once the declared buffer and following allocation contain no NUL.
- **Single next step:** **[I]** measure the actual receive-allocation padding and choose a handler that returns the string, to distinguish a clean info leak from denial of service.

### 4. `libSceNKWeb` NekoIPC decoder continues after length errors; out of the assigned WebProcess closure

- **[V]** In `libSceNKWeb.sprx`, receive handler RVA `0x1d620` and decoder RVA `0x1d260` log short-length errors but continue with pointer arithmetic and further reads. The outer handler computes `size-4` and `size-count*4` without returning or clamping on failure. The final trailing-length call at `0x1d33a-0x1d34e` targets the empty function at `0x1ae60`, but the earlier out-of-bounds reads have already occurred.
- **[V]** When message flag `0x10` is set, the handler calls `dup` and writes the returned fd through the parsed vector pointer. `iiQjzvfWDq0` was resolved as `dup`; its `libkernel.sprx` stub at RVA `0x6f0` invokes syscall `41` (`0x29`).
- **[D]** A malicious IPC peer can drive OOB reads and potentially an fd-valued relative OOB write through a malformed vector pointer. Exploitation requires control of a NekoIPC peer message, not just ordinary WebKit content.
- **[V]** `NKWebProcess.self` does **not** have `DT_NEEDED` for `libSceNKWeb.prx`; nor do `libSceNKWebKit.sprx` or `libSceNKWebKitRequirements.sprx`. Therefore **[D]** this finding is not directly reachable in the assigned WebProcess dependency closure. It applies to other processes that load `libSceNKWeb`.
- **Single next step:** **[I]** identify the actual NekoIPC loader and peer, and determine whether a normal WebKit-influenced request can make that peer return a malformed message.

## IPMI transport and message format recovered

- **[V]** `Hk7iHmGxB18` is the IPMI syscall wrapper: `libkernel.sprx` RVA `0x2250` executes syscall `0x26e` (622). `igMefp4SAv0` at RVA `0x1e90` executes syscall `0x24b` (587, `get_authinfo`). `iiQjzvfWDq0` at RVA `0x6f0` executes syscall `0x29` (41, `dup`).
- **[V]** Client creation uses command `2` with a `0x18`-byte message in `libSceIpmi` RVA `0x3d00`. The 14.22 handler at `0xffffffff808fdaf0` copies a maximum 25-byte service name and a `0x150`-byte configuration. Its checks cover configuration counts and sizes, including the 1 MiB buffer ceilings; no cap-62 check appears in that handler **[V for 14.22]**. Applying this reachability to 14.00 is **[D]**.
- **[V]** Receive uses command `0x201` in `libSceIpmi` RVA `0x3ee0`. The returned packet-information area is `0x18` bytes: type at `+8`, client kid at `+0xc`, and session/object pointer at `+0x10`. The packet body pointer and body size are supplied separately.
- **[V]** Dispatch types in `libSceIpmi` RVA `0x1ac0` are: `0x01` connect, `0x03` disconnect, `0x41` multi-buffer sync, `0x43` multi-buffer async, `0x51` single-buffer sync, `0x53` single-buffer async, `0x8041` and `0x8051` high-bit variants, plus `0xa0`/`0xb0` notifications.
- **[V]** Multi-buffer sync header in RVA `0x2330`: context qword at `+0`, another context dword at `+4`, `numIn` at `+8`, method id at `+0xc`, and `numOut` at `+0x14`; variable-length input descriptors begin at `+0x18`. Each input is a `u32` size followed by that many bytes. Output `u32` capacities follow the inputs. Counts are capped at 10. The server-side output descriptor is 24 bytes: adjusted pointer, capacity, and handler-written actual size.
- **[V]** Single-buffer header in RVA `0x2b40`: `numIn == 1` at `+0x10`, `numOut == 1` at `+0x14`, method id at `+0xc`, input size at `+0x18`, input bytes at `+0x1c`, then output size and output bytes.
- **[V]** Async multi-buffer parsing in RVA `0x2880` caps input count at 10 and starts descriptors at `+0x14`; async single-buffer parsing is in RVA `0x2f70`.
- **[D]** The high bit is security-relevant, not merely an alias: it changes output-buffer selection and whether the library zeroes the destination, which is the basis of finding 2.

## Servers and client reachability inventory

### Actual `NKWebProcess` dependency closure

- **[V]** `NKWebProcess.self` directly needs `libSceSysCore`, `libSceNetCtl`, and `libSceSystemService`; `libSceNKWebKitRequirements` additionally needs `libSceMediaFrameworkInterface`, `libSceNetCtl`, and `libSceSystemService`. NID joins found no direct `libSceIpmi` import in `NKWebProcess.self`, `libSceNKWebKit.sprx`, or `libSceNKWebKitRequirements.sprx`; the IPMI clients are in those dependent libraries.
- **[V]** `libSceNKWeb.sprx` directly imports four `libSceIpmi` exports (`0xf40`, `0xfd0`, `0x1060`, `0x10a0`) and connects to `SceLibNpRifMgrIpc` at RVA `0x2f510`, but it is outside the closure above.

| Service | Client evidence | Server / method status |
|---|---|---|
| `SceAppMessaging` | `libSceSystemService` RVA `0x5a90` **[V]** | Hosted by ShellCore initialization `0x311f80` **[V]**. Manager vtable `0x2021a08`; sync dispatch `0x3122b0` implements methods `0`, `1`, `2`, through `0x312f80`, `0x312fe0`, `0x313050`, and central handler `0x312a00` **[V]**. The central copy checks size `< 0x2001` and selects an existing slot; no memory-safety hit was confirmed there **[V]**. |
| `SceLncService` | `libSceSystemService` RVA `0x7040` **[V]** | Host not established in the two assigned daemons **[I]**. |
| `SceShellCoreUtil` | `libSceSystemService` RVA `0xffb0` **[V]** | Hosted by ShellCore initialization `0x8e4070`; dispatcher thread `0x8e3770`; manager vtable `0x2034698` **[V]**. Sync dispatch `0x8e4810` contains 131 method entries spanning `0x02`-`0x8c` with gaps **[V]**. Connection callback `0x8e4850` has no auth check **[V]**. Findings 1 and 3 are here. |
| `SceSystemStateMgr` | `libSceSystemService` RVA `0x1c0b0` **[V]** | ShellCore initialization `0x995940` and dispatcher setup `0x99f660`; dispatcher thread `0x99f5c0` **[V]**. Full method audit not completed **[I]**. |
| `SceCsbMgrService` | `libSceSystemService` RVA `0x1e490` **[V]** | Exact service-name registration was not found in the assigned daemons; hosting remains unconfirmed **[I]**. ShellCore contains related CsbMgr code and log strings, which is not proof of IPMI hosting **[V]**. |
| `SceCoredumpSeqService` | `libSceSystemService` RVA `0x1f300` **[V]** | Host unconfirmed **[I]**. |
| `SceReportSeqHandler` | `libSceSystemService` RVA `0x1f960` **[V]** | Host unconfirmed **[I]**. |
| `SceNetCtl` | `libSceNetCtl` RVA `0x1d20` (also variants at `0x46c0` and `0x5630`) **[V]** | Client method IDs are contiguous `0x20000`-`0x2003a` **[V]**. A distinct ShellCore service `SceNetCtlIpcInt` is initialized at `0x655df0` with dispatcher thread `0x6560d0` **[V]**; this is not evidence that the client’s `SceNetCtl` endpoint is hosted there **[D]**. |
| `SceMediaCoreServer` | `libSceMediaFrameworkInterface` RVA `0x2bae0`; service string RVA `0x5d4b6` **[V]** | Not hosted in the assigned daemons based on the searched registration strings **[I]**. |
| `SceLibNpRifMgrIpc` | `libSceNKWeb` RVA `0x2f510` **[V]** | Outside the assigned WebProcess closure **[V]**; server not assessed **[I]**. |

“Host unconfirmed” means no registration was established in this bounded pass, not proof of absence **[I]**. A full ShellCore auto-analysis timed out; targeted EH-frame function recovery and decompilation were used instead **[V]**.

### `SceSysCoreApp` and `SceSysCoreApp2`

- **[V]** `SceSysCore.elf` registers `SceSysCoreApp` and `SceSysCoreApp2` in initialization RVA `0xdff0`, using dispatchers `0xe160` and `0xe500`.
- **[V]** `SceSysCoreApp` dispatches method IDs `0xaa110000`-`0xaa110024`; `SceSysCoreApp2` dispatches `0xaa120000`-`0xaa120025`.
- **[V]** Every mapped wrapper except `0xaa110004` has a cap-62 and/or explicit authid/app-state gate. Examples: `0xac10`, `0xac50`, and `0xac90` call the cap-62 predicate through `0x11ed0`; `0xacd0` calls `0x11dd0`, which requires cap-62 plus the ShellCore app-state check; `0xb0f0` and `0xb150` additionally require authid `0x4800000000000006`; `0xb1b0` and `0xb200` require `0x4800000000010003`.
- **[V]** The cap predicate at `0x117e20` calls `get_authinfo` and tests bit 30 of the high dword of the capabilities qword, corresponding to capability bit 62. The app-state helper at `0x1a210` is named `isShellCoreProcess` in its own logging strings.
- **[V]** The sole ungated wrapper found is method `0xaa110004` at `0xaf30`, which tail-calls `0x105b0` (`appSetControllerFocusPermissionToSubProcess`). The target validates the app lookup and calls `sceMbusAllowControllerFocus` through `0x1c830`; it takes an app id and a byte, not a attacker-sized buffer. No memory-safety primitive was found there **[V]**.
- **[V]** `NKWebProcess.self` imports only SysCore initialization/cleanup exports `XFYItOxS6r0` and `SfPuQO4vW9M`, calling them at its main initialization/cleanup paths; it does not call the method wrappers itself. `libSceSystemService` also imports `kMaBFIQNsSI` at RVA `0xac0`, which reaches method `0xaa110002`, but that server wrapper is cap-62-gated at `0xac90` **[V]**.
- **[V]** Method `0xaa110003` at `0xacd0` does contain an unchecked variable-length copy into a roughly `0x400`-byte stack area, but it is behind `0x11dd0` (cap-62 plus app state), so it is not a WebProcess-reachable candidate **[V/D]**.

## Negative results and boundaries

- **[V]** AppMessaging’s central handler `0x312a00` checks `param_6 < 0x2001`, finds an existing app slot rather than using an unchecked index, allocates that size, and copies that size. No bug was confirmed in that specific copy.
- **[V]** The ordinary, non-high-bit `libSceIpmi` output paths contain remaining-size and hard-limit checks (`0x251b`, `0x2ce2`, and the `0x84000`/`0x10000` buffer ceilings). Finding 2 is specifically the high-bit bypass, not a claim that all output parsing is unchecked.
- **[V]** Numerous `SceShellCoreUtil` handlers do call the cap-62 predicate at `0x15bb680` (53 handlers) or the related predicate at `0x15bd770` (14 handlers). Those paths were not reported as unprivileged findings.
- **[I]** No claim is made that every one of the 131 `SceShellCoreUtil` methods is exploitable. The report ranks only the concrete parser/capacity flaws above and leaves the remaining method-specific audit as future work.
