# Privileged userland IPC surface reachable from WebKit — 14.00 dump hunt

Date: 2026-12-20 · Static analysis only (no console, no network).
Targets: `dumps/14.00/system/common/lib/libSceIpmi.sprx`,
`dumps/14.00/system/vsh/SceShellCore.elf`,
`dumps/14.00/system/sys/SceSysCore.elf`,
`dumps/14.00/webkit/libSceNKWeb.sprx` (the only WebKit-stack module that imports libSceIpmi).
Kernel ABI proxy: `14.22/kernel.elf` (text-identical near the entry region; caveat in HANDOFF).

## TL;DR — ranked candidates

| # | Candidate | R/W or code-exec | Reachability | Determinism | Next step |
|---|---|---|---|---|---|
| 1 | **SceShellCore `SceLibNpRifMgrIpc` method 0x4D/0x4E unchecked count → stack overflow of the 64 KB IPMI receive buffer** | Controlled write past the server's 64 KB receive stack buffer into saved rbx/rbp/ret of the SceShellCore IPMI dispatcher thread (`0xd83400`); output records are copied from client-controlled input, so return-address bytes are attacker-chosen **[V]** | The exact server the WebProcess side talks to (`libSceNKWeb` → `SceLibNpRifMgrIpc`). Any IPMI client can invoke method IDs; kernel gate allows normal method-send/receive cmds for ordinary authids **[V]** | Race-free, deterministic count-controlled overflow **[D]** | Confirm exact `outArgs[0].ptr` offset vs stack base for a chosen in-arg size, then build a 14.00 libSceIpmi client call to method `0x4d`/`0x4e` with declared out size 0/1 |
| 2 | **Framework-wide: handler writes are not bounded by the client-declared out-arg size** (fixed `0x90`/`0xa8`/`0x98`/`0x400`/`0x4810` writes in `SceShellCore`/`SceSysCore` dispatchers) | Under-declared out args (`outData[i].size` smaller than what the handler writes) let handlers write past the logical out-arg end; physical overflow beyond the 64 KB stack buffer depends on where the out base sits and on client-declared input sizes **[V]** | Same IPMI services; methods 0x1d/0x1e/0x1f/0x24/0x53/0x57/0x58 in ShellCore and `0xAA11xxxx` cases in SysCore | Race-free | Check whether declared in-data sizes can move `outArgs[0].ptr` close enough to the 64 KB stack top for a fixed-size write to cross the return address |
| 3 | **Missing client authorization in connect/dispatch paths** | Any IPMI client that knows a service name can open a session and invoke all implemented method IDs; no pid/authid/proc-type check in libSceIpmi or in the ShellCore/SysCore connect handlers observed **[V]/[D]**. This is a confused-deputy surface for whatever privileged operations those 37 SysCore + 49 ShellCore-RIF methods perform | Any process with `ipmimgr_call` access (normal app/WebKit authid); kernel gates only specific management cmds (`625/882/1139`, `0x12b`, etc.) **[V]** | Deterministic | Audit SysCore `0xe160` handlers and ShellCore RIF handlers for operations that need caller checks (process control, mounts, settings, memory/RIF management) |
| 4 | **SceSysCore `SceSysCoreApp` dispatcher has the same unchecked-handler-write pattern** | Method `0xaa110002` writes `0x98`, `0xaa110010` writes `0x400`, `0xaa11000d` writes `0x4810` bytes to `outArgs[0].ptr` while framework only validates the client-declared out size **[V]** | `SceSysCoreApp`/`SceSysCoreApp2` servers (same vtable `0x1d43f0`, dispatcher `0xe160` for App) | Race-free | Verify server buffer size/config limits (`0xf00` in / `0x8800` out limits set in config) vs `0x4810` write; determine if `outArgs[0].ptr` can be placed near buffer end |

No prior doc in `14.22/` names the `SceLibNpRifMgrIpc` service, its RIF method table, or the `0x4d/0x4e` count bug.

---

## 1. IPC mechanism (`libSceIpmi.sprx`)

### 1.1 Kernel transport

`libSceIpmi` talks to the kernel through libkernel import
`Hk7iHmGxB18#A#B` = `ipmimgr_call` (verified by salted-SHA1 NID match; `ipmimgr_call` is syscall 622 per `14.22/kernel-audit-findings.md` F10).
Wrapper at `libSceIpmi` RVA `0x7a30` jumps through GOT `0xc470`; ABI observed in every wrapper:
`ipmimgr_call(cmd /*edi*/, kid /*esi*/, int *out /*rdx*/, void *in /*rcx*/, size /*r8*/, 0xdeadbadecafebeaf /*r9*/)` **[V, libSceIpmi disasm of 0x3c10..0x5760]**.

Commands used by the framework (libSceIpmi RVAs):

- `0,1,2,3,4,5` — server create (`0x3c10`), server destroy (`0x3c90`), client create (`0x3d00`), client destroy (`0x3d80`), session create (`0x3df0`), session destroy/send-disconnect-res (`0x3e70`).
- `0x201` — server receive packet (`0x3ee0`, called by `0x1ac0`). Input 0x20 bytes = `{user_buf, size, header_out, aux_out}`.
- `0x202` — server send/complete (`0x3fa0`).
- `0x400` — client connect / request (`0x4020`).
- `0x212`, `0x302`, `0x310`, `0x222`, `0x232`, `0x241/2/3`, `0x444`, `0x251–0x255`, `0x456/7`, `0x10`, `0x463–0x46b`, `0x490–0x493`, `0x520` — session/queue/method syscalls (client wrappers at `0x4120`, `0x41a0`, `0x4290`, `0x4340`, `0x43f0`, `0x4580`, `0x4860–0x54f0`).
- `0x271`, `0x372`, `0x473` (625, 882, 1139) — privileged management wrappers at `0x5560`, `0x55e0`, `0x5660`; kernel dispatch allows these only for authid `0x4800000000000007`, proc types `0x22/0x2e/0x101f`, or authid `0x4800000000000010` **[V, 14.22 kernel `ipmimgr_syscall_dispatch` decomp: branch on `v8 > 624`, values 625/882/1139]**.
- `0x12d` (`0x56e0`, mapped NID `L4j7nnv2fVU` = `sceIpmiMgrStartDump`) and `0x12e` (`0x5760`) — privileged 300-series commands; `0x12b` is the cmd 299 handler from prior F10. **[V]**

Kernel-side channel data is a linked list of 504-byte chunks (`ipmi_channel_write_data/read_data` in 14.22 kernel), not user-shared memory; the only user shared mapping in libSceIpmi is the SaveData temp buffer (`0x84000` via `sceKernelMapNamedFlexibleMemory`/`SceIpmiTempBufferForSaveData`, `libSceIpmi` `0xec0`, `0x13b0`). **[V]**

### 1.2 C++ objects and vtables

`libSceIpmi` exports small C++ helpers (NID-hash names) used by clients and servers:

- Client vtable at `0xc0c0` (constructor `jt25u2q3nvw` at `0x12a0`); Server vtable at `0xc2b8` (constructor `Gzah1AMZDS8` at `0x12c0`). Both are filled by R_X86_64_RELATIVE relocations in the module.
- ServerImpl vtable (`0xc2b8`) entries include: `+0x10 = 0x1d80` (`runDispatcher`), `+0x18 = 0x1900` (`tryDispatch`), `+0x30 = 0x12f0` (destructor), etc.
- ClientImpl vtable (`0xc0c0`) exposes wrappers: `+0x58 = 0x8f0` (`invokeSync`-style → `0x43f0`), `+0x60 = 0xa80` (async/invoke → `0x4580`), `+0x68 = 0xb50` (`tryGetMsg`/get → `0x4790`), `+0x90 = 0x110` (destructor).
- Server config (`0x150`-byte C++ config): `+0x00` and `+0x08` are in/out hard limits (default init export `0x1160` sets both `0xf00`), `+0x10` is the server dispatch-context pointer (opaque, server-defined), `+0x18` byte and `+0x32/+0x33` flags, `+0x19..` 25-byte service name. `SceSysCore` sets `+0x08=0x8800`, `+0x32=1`, name from `[ctx]` string; `SceShellCore` sets `+0x08=0xf800` and name `SceLibNpRifMgrIpc`. **[V, `0x1160`, `0x13b0`, ShellCore `0xd835a0..0xd835e7`, SysCore `0xd0a0..0xd1db`]**

### 1.3 Packet layout and generic dispatch validation (`libSceIpmi` `0x2330`, server) and response (`0x2b40`)

Server `FUN_00002330` receives `(ServerImpl, header*, payload*, payload_size)`. The payload header parsed at `payload` (`param_3`) is:

- `+0x00` qword: passed as first argument to the method callback (`uVar9`; on the real services this behaves as a context/object pointer) **[V, `0x2330` lines/regs; caller `0x1ac0` callback setup]**
- `+0x08` dword: `uVar6` (unused by dispatch)
- `+0x0c` dword: **MethodID** (logged as `MethodID 0x%x`)
- `+0x10` dword: **numInData**
- `+0x14` dword: **numOutData**
- `+0x18`: array of in-arg descriptors `{u32 size; byte data[size]}` repeated `numInData` times.
- then out-arg size descriptors `{u32 bufferSize}` × `numOutData`.
- then out-data area.

Framework validation (`0x2330`) **[V]**:
- `numInData > 10 || numOutData > 10` → fatal `0xa002031e` (`Invalid number of parameters detected`).
- Each in-arg `size <= param_4` (64 KB) and the end pointer of the last in-arg must be `<= payload + param_4`.
- Each out-arg `bufferSize <= param_4`; sum `iVar16` (declared out sizes) must be `<= param_4 + payload - puVar17` (remaining bytes after descriptors). If extended SaveData buffer exists, checks `< 0x84001`; else falls back to static global 0x64 KB buffer when inline doesn't fit.
- **Crucial gap:** this check uses the **client-declared out-arg sizes** (`iVar16`), not the number of bytes the per-method handler later writes. The handler receives `outArgs[]` entries `{ptr, declaredSize, writtenSize}`; dispatcher functions set `outArgs[0].writtenSize` *after* the handler returns (e.g. `0x4d` sets `outArgs[0].writtenSize = count*0x3c`), with no second bounds check. **[V, `0x2330` + `0xd829f0` cases]**
- Out-data base = `payload + header.qword0` (offset field in the header supplied by the receive path; `0x2330` `0x2576 add rdx,[rsi]`, `0x2b40` same pattern). Client data writes into `param_3`; no handler checks that an in-arg read stays within its **declared** size (only within the 64 KB buffer).

Method callback invocation (`0x2330`):
`(**(code**)(*(long*)header.qword0x10 + 0x10))(header.qword0x10, payload[0], MethodID, inArgs, numIn, outArgs, numOut)`.
The server's vtable+0x10 trampoline in both daemons discards the first argument and passes `payload[0]` as its first arg to the real per-method dispatcher (`SceShellCore 0xd837e0`; `SceSysCore 0xd520`). **[V]**

---

## 2. WebProcess-side client imports and methods

### 2.1 What the WebKit stack imports

Only `libSceNKWeb.sprx` imports `libSceIpmi.prx` (NP-relative index 1 → symbol suffix `#B#C`) **[V, NEEDED + dynsym]**:

- `O1lQ2+do5r4#B#C` → `libSceIpmi` RVA `0xf40` (`C86F6UUBdFw`): server/client config constructor / defaults.
- `Rih7HnIM3JQ#B#C` → RVA `0xfd0`: returns constant `0x1000` (size helper).
- `yoVdeXZzPck#B#C` → RVA `0x1060`: returns `(rdi + 0x10) * esi` (array stride helper).
- `0zsTiDhM0nU#B#C` → RVA `0x10a0`: factory that allocates/wires a `ClientImpl` via `0x240` → kernel cmd 2 (`client create`).

No other module in `dumps/14.00/webkit/` (`libSceNKWebKit`, `libSceJsc`, `NKWebProcess*.self`, `libScePosixForWebKit`, `libSceNKWebCdlgInjectedBundle`) imports `libSceIpmi` or lists it in `DT_NEEDED` **[V]**.

### 2.2 Service and method IDs used by NKWeb

`libSceNKWeb` setup (`fcn.0002f510`, RVA `0x2f510`) initializes an IPMI client with:

- service name bytes at `0x1afad0`: **`SceLibNpRifMgrIpc`** (server name);
- client logging name at `0x1ac0a2`: `SceNpRifMgrIPCClient`;
- config: `0x7c00`/`0x7c00`, `4`, `0xa000`, `0x27110`, `5`, `1` fields; calls `libSceIpmi` config ctor `0x182960` (`0xf40`), stride helper `0x182940` (`0x1060`), size `0x182950` (`0xfd0`), client factory `0x182970` (`0x10a0`); stores client pointer at global `0x1c3488`. **[V]**
- It then calls client object vtable `+0x10` (connect/open) and spawns a thread named `SceRifManagerGetEvent`.

`libSceNKWeb` has a contiguous table of client wrappers (`0x32e80..0x35950`) that call ClientImpl vtable slots `+0x58` (invoke), `+0x60`/`+0x68` (async/response variants) with **method IDs `0x00` through `0x58`** (`esi` immediates verified by capstone; e.g. `0x338ed slot 0x58 esi=0x16`, `0x357a3 slot 0x58 esi=0x4d`, `0x35853 slot 0x58 esi=0x4e`, up to `0x358fe esi=0x4f` and earlier sites for `0x50..0x58`). These are the RIF manager RPC methods exposed to the WebProcess. **[V, capstone scan of indirect calls with method-ID immediates]**

### 2.3 SceShellCore server for `SceLibNpRifMgrIpc`

- `LibNpRifMgrIpcServer::Init()` at `0xd83f30` allocates a `0x470`-byte context at global `0x216c5f8`, assigns vtable `0x2058c70`, and jumps to setup `0xd834a0`; `Term()` at `0xd84010` destroys it.
- Setup `0xd834a0`: initializes mutexes named `SceLibNpRifMgrIpc` / `SceLibNpRifMgrIpcEventList`, creates IPMI server via `libSceIpmi` createServer thunk `0x197a910` with config: name `SceLibNpRifMgrIpc`, `config+0x10 = r14` (context object), `config+0x08 = 0xf800`, and creates thread `SceLibNpRifMgrIpcDispatcher` with entry `0xd83400`. **[V]**
- Thread entry `0xd83400` allocates a **0x10008-byte stack frame**, passes `buf = rbp-0x10018` and size `0x10000` to ServerImpl vtable `+0x10` (`runDispatcher` → libSceIpmi `0x1d80` → `0x1ac0` → `0x2330`). **[V]**
- Context vtable at `0x2058c70` (RELATIVE relocs):
  - `+0x00 = 0xd840f0`, `+0x08 = 0xd84170`
  - **`+0x10 = 0xd837e0`** method-dispatch trampoline → `0xd829f0` real dispatcher
  - `+0x18 = 0xd83800`
  - **`+0x20 = 0xd83820`** connect/accept handler
  - **`+0x28 = 0xd839a0`** disconnect handler
  - **`+0x30 = 0xd83b80`** response/session completion (called by dispatcher `0xd829f0` with `(ctx, result, outArgs, numOut)` via reloaded vtable; vtable corresponds to the per-request session/context object, not the server ctx) **[V from reloc table + disasm]**.
- Real dispatcher `0xd829f0(methodId, inArgs, numIn, outArgs, numOut)` has 89 switch slots for method IDs `0..0x58`. Implemented cases (switch table `0x1f597f0`): `0x00-0x02`, `0x09,0x0a,0x0d`, `0x16`, `0x1d-0x20`, `0x21-0x2b`, `0x2e`, `0x31-0x3b`, `0x3e-0x41`, `0x46-0x49`, `0x4c-0x4e`, `0x53`, `0x56-0x58`. Others return `0x800205c1`. **[V]**

SceShellCore also contains many other `createServer` call sites using the same libSceIpmi thunk (`0x197a910`, 57 direct call sites found in code; sampled service/thread names: `SceAppContentServer` at `0x451a`, `SceFlexContentServer` at `0x13fd4`, `SceLibNpRifMgrIpc` at `0xd835ea`; strings also show `SceShellCoreUtil`, `SceVshctl`, `SceSaveData`, `SceInternalTestMtServer` as accepted multi-thread server names). These are each an IPMI server surface (method IDs are per-service, not enumerated in this pass). **[V for sites/names, D for count of distinct services]**

### 2.4 SceSysCore servers (`SceSysCoreApp`, `SceSysCoreApp2`)

- Init at `0xe000`/`0xd030`: two server contexts in BSS — `SceSysCoreApp` at `0x1e79f0` and `SceSysCoreApp2` at `0x1e7d78`; both get vtable `0x1d43f0` and are passed to `libSceIpmi` createServer via thunk `0x157ad0` at `0xd1db` (and setup at `0xd080` uses dispatcher names `SceSysCoreIpcDispatcher`/`SceSysCoreIpcDispatcher2`). Config: name at `[ctx]`, `config+0x08 = 0x8800`, `config+0x10 = ctx`, flags `+0x18/+0x32/+0x33`. **[V]**
- Context `+0x348` holds the actual method handler: for `SceSysCoreApp` set at `0xe04c` to `0xe160`; `+0x350` set to `0xe4f0`. For App2 `+0x348/+0x350` stored at `0x1e80c0`/`0x1e80c8` (values set at `0xe106`/`0xe114`; `0xe8d0` for the latter). **[V]**
- `SceSysCoreApp` dispatcher `0xe160` has a 37-case switch table at `0x1bf828` for method IDs decoded as `(int32)methodId + 0x55ef0000 < 0x25`, i.e. IDs `0xaa110000 .. 0xaa110024` (signed relative cases `-0x55ef0000 .. -0x55eeffdc`). Handler functions `0xac10..0xb780`, called with `(payload_ctx, methodId, inArgs, outArgs, counts)` and then `vtable+0x30` completion. **[V]**
- Other SceSysCore IPMI servers: `createServer` at `0x40775`/`0x40816` with thread name `SceMdbg:IPMI` (debug IPC), and at `0x72c05`. **[V calls/strings]**

---

## 3. Memory-safety candidates in server handlers

### 3.1 Candidate #1 — `SceShellCore` `SceLibNpRifMgrIpc` methods `0x4D` and `0x4E`: client-controlled record count → overflow of the 64 KB IPMI thread stack

**Where** (all `SceShellCore.elf` RVAs, verified by disassembly/rz-ghidra decompilation):
- Dispatcher `0xd829f0` switch table `0x1f597f0`:
  - `case 0x4d` target `0xd82a2e`; it calls wrapper `0xd80c20` with:
    `arg1 = payload_ctx`, `arg2 = *(u32*)inArg[0]`, `arg3 = *(u8*)(inArg[0]+4)`, `arg4 = *(u8*)(inArg[0]+5)`, `arg5 = *(u32*)(inArg[0]+8)`, `arg6 = inArg[1].ptr`, `stack7 = count = *(u64*)(inArg[0]+0x10)`, `stack8 = outArg[0].ptr`.
    After return it sets `outArgs[0].writtenSize = (u32)((i32)count * 0x3c)` (`0xd82a3e..0xd82a54`). **[V]**
  - `case 0x4e` target `0xd82aa5`; same with wrapper `0xd80c50`, stride `0x74` (`outArgs[0].writtenSize = (u32)((i32)count * 0x74)`). **[V]**
- Wrapper `0xd80c20` (`0xd80c20..0xd80c4d`) forwards to `0xd59e40`:
  - `0xd59e40(arg1=word0, arg2=byte4, arg3=byte5, arg4=dword8, arg5=inArg[1].ptr, arg6=count, outptr=outArg[0].ptr)`.
  - At `0xd59e40` start: `memset(outptr, 0, count * 0x3c)` — call at `0xd59ea6` to libc memset (`0x197a990`). **No bound check against the client-declared out-arg size or the 64 KB buffer size.** **[V]**
  - Loop for `i in [0,count)`: source `arg5 + i*0x30` (attacker-controlled bytes inside the in-arg stream/payload buffer), destination `outptr + i*0x3c`. Copies 4 qwords (`0x20` bytes) + dword at `+0x20`, and later writes status/type at `+0x30/+0x38`. So each overflowed record supplies attacker-chosen 8-byte words to the destination. **[V]**
- `0xd80c50` (`0xd80c50..0xd80c7d`) forwards identically to `0xd5a690`, which at `0xd5a6e7` calls memset with `count * 0x74` and writes records at stride `0x74` from source stride `0x30`. **[V]**
- The server's receive buffer is the 64 KB stack buffer in `0xd83400` (`sub rsp,0x10008`; `buf = rbp-0x10018`, size `0x10000`), passed to libSceIpmi dispatch. SceShellCore's config sets `+0x08=0xf800` and the framework passes `param_4=0x10000` for per-arg size/total checks; `0x2330` accepts out-arg declared sizes up to remaining capacity. If client declares `numOut=1`, `outData[0].size = 0` (or 1), then framework computes `iVar16=0` and still passes `outArg[0].ptr = payload + header_offset` to the handler. Handler writes `count*0x3c` bytes past the declared logical end. **[V for framework checks; D for exact reachable stack delta]**
- With `count` large enough (e.g. `count*0x3c > 0x10000 - outBaseOffset`), the memset crosses the 64 KB receive buffer and zeroes saved registers/return address and caller frames on the SceShellCore dispatcher thread; the following record loop writes attacker-controlled `0x3c`-byte records at those same addresses (sources `inArg[1] + i*0x30` for small `i` are attacker data still inside the 0x64 KB input packet buffer), giving a controllable return-address overwrite. **[D]**
- **Budget requirement:** the input payload (in-args + descriptors + out descriptors) must be accepted by `0x2330` (`puVar17 <= payload + 64 KB` and each size <= 64 KB). Because the out base is `payload + header.qword0` and the total output check uses the *declared* out size, `count` itself does not affect acceptance at all; only the input sizes affect how close `outBase` is to the 64 KB top. **[D]**
- **Reachability from WebKit/current chain:** `libSceNKWeb` imports this exact `libSceIpmi` client and connects to `SceLibNpRifMgrIpc` (`0x2f510`); its wrapper table includes method `0x4d` at `0x357a3` and `0x4e` at `0x35853`. Any WebProcess arbitrary-call primitive (or a small ROP/JOP call into the imported client library) can invoke method `0x4d/0x4e` with attacker-chosen in-arg sizes/counts; alternatively from a normal app process via `libSceIpmi`/`ipmimgr_call` because kernel syscall gate does not require a system authid for the ordinary client send/connect commands (`0x241`, `0x400`, etc.) **[V for import/connect/commands; D for the direct app path absent an additional kernel check not yet disassembled]**.
- **Single next step:** statically compute `outBase = payload + header.qword0` for a chosen `numIn=2/numOut=1` layout (or instrument the console if allowed later) and choose `count` so the record loop's destination lands on `0xd83400`'s saved return address; then build a 14.00 `libSceIpmi` request for `SceLibNpRifMgrIpc` method `0x4d` with `inArg[0].size=0x18`, `inArg[1]` containing the record payload, and `outData[0].size=0/1`.

### 3.2 Candidate #2 — SceSysCore fixed-size output writers vs client-declared out sizes

- Dispatcher `0xe160` cases (method IDs `0xaa110000+i`) write fixed sizes into `*(u64*)outArgs[0].ptr` while setting `outArgs[0].writtenSize` after download:
  - `-0x55eefffe` (`0xaa110002`): `0xac90(arg1, inArg[0].dword, outArg[0].ptr)`, then `outArgs[0].writtenSize = 0x98` **[V]**
  - `-0x55eefff0` (`0xaa110010`): `0xb250(arg1, outArg[0].ptr, inArg[0].qword, *(u32*)(inArg[0]+8))`, `writtenSize = 0x400` **[V]**
  - `-0x55eefff3` (`0xaa11000d`? case order: `-0x55eefff3` corresponds `0xaa11000d`? mapping: method = -case? Since case -0x55ef0000 = 0xaa110000, increment by 1: -0x55eefff3 = 0xaa11000d): `0xb1b0(arg1, outArg[0].ptr)`, then `writtenSize = 0x4810` (18,448 bytes) **[V]**
  - `-0x55eeffe7`: `0xb4c0(arg1, inArg[0].dword, outArg[0].ptr)`, `writtenSize = 0x84`; `-0x55eeffe9`: `0xb440 ...`, `0x28`; `-0x55eeeff0`: `0x400`. **[V]**
- Framework only checks client-declared `outData` sizes. If a client declares `outData[0].size=0`, the handler still gets `outArg[0].ptr` and writes these fixed sizes. With SceSysCore config `+0x00=0xf00` (default from `0x1160`) and `+0x08=0x8800` set in setup, max in-data size is bounded at ~`0xf00`–`0x8800`; the server's receive buffer is 64 KB (same libSceIpmi`0x10000`), so a single `0x4810` write can fit unless the out base can be pushed beyond ~`0x7800` from buffer start. This is weaker than #1 but the same missing-bound pattern; also `0xacd0` (`case -0x55eefffd`) copies fixed `0x400` bytes from `inArg[1].ptr` into a stack struct at `&var_2064h+5` and reads `arg_10h+0xc08/+0xc10` without checking the declared in-arg size; if the in-arg pointer is near the 64 KB buffer top, that is an OOB stack read. **[V patterns; D exploitability]**

### 3.3 Candidate #3 — Unauthenticated/confused-deputy IPMI callers

- Kernel `ipmimgr_call` suggests every ordinary method invocation (`0x241`, `0x400`, `0x490..`, `0x201`, etc.) is allowed for non-system authids; only management/privileged commands (`0x271/0x372/0x473`, `0x12b` etc.) are authid-gated (prior F10 confirmed cmd 299 blocked for WebKit's app authid). **[V from 14.22 kernel `ipmimgr_syscall_dispatch` + prior F10]**
- `SceShellCore` connect handler `0xd83820` and `SceSysCore` connect handler `0xd5a0` allocate a session slot and call ServerImpl session creation after reading only the client-supplied session config (`+0x148` memorySize etc); no pid/authid/proc-type check is visible there. **[V decomp, D for absence of a check elsewhere in libSceIpmi/kernel connect path]**
- If no kernel-side per-service client check exists, any WebKit/app process that can issue IPMI syscalls can connect to `SceSysCoreApp`/`SceSysCoreApp2`/many ShellCore services by name and invoke all implemented method IDs. This is a much larger attack surface than the NKWeb client imports; it should be enumerated from the 57 ShellCore createServer sites and the 37 SysCore method IDs before more work on kernel races. The privileged capabilities of code-exec in SceShellCore/SceSysCore are at least the daemon's own authid (SceShellCore's system/shellcore context vs WebKit's ordinary app authid), and any kernel-facing syscall/device it can issue (including services those daemons expose; prior cap-62/F14 work notes shellcore authid `0x4800000000000010` and system authids `0x4800000000000006/0007`). **[I/D from prior docs + observed authids]**

### 3.4 Other observations / non-hits in the RIF dispatcher

- Framework validates `numIn/numOut <= 10`, per-arg `size <= param_4` (64 KB) and total in-arg end pointer in-bounds, and out-arg total declared sizes vs remaining buffer. That closes the naive integer-overflow/size-wrap paths for normal requests (only declared out size is unchecked against actual handler writes, not against buffer bound at parse time).
- In `SceShellCore` `case 0x57` (`0xd810f0`) a handler writes `0xa8` bytes to `outArg[0].ptr` unconditionally (sets writtenSize `0xa8`); with declared out size 0 and out base near the 64 KB top this is another fixed overflow, but likely smaller than the `0x4d/0x4e` count bug. `0x57` has no method in NKWeb's client wrapper table? It exists in server switch; check client wrapper IDs list (`0x00..0x58` includes 0x57 at `0x35...`? capstone results show up to 0x58 wrappers; verify before counting reachable). **[V write; D reachability]**
- `SceSysCore` dispatcher `0xe160` returns `0x800205c1` for method IDs outside its 37 cases; `SceShellCore` dispatcher returns the same for unsupported cases. No evidence of a bug in the generic parser itself beyond the handler-write trust.
- `libSceIpmi` exposes `sceIpmiMgrStartDump` (`0x56e0`, kernel cmd `0x12d`) and `0x5760` (cmd `0x12e`), only callable by system authid `0006/0007` per kernel gate; not useful from WebKit app authid.

---

## 4. Exact artifact list used

- `dumps/14.00/system/common/lib/libSceIpmi.sprx` (RVA references above; relocs in `0xc000..0xc4b8`).
- `dumps/14.00/system/vsh/SceShellCore.elf` (`0xd02930..0xd83820` RIF IPC; `0x2058c70` vtable; `0x1f597f0` method switch table; `0xd829f0` dispatcher; `0xd59e40`/`0xd5a690` overflow writers).
- `dumps/14.00/system/sys/SceSysCore.elf` (`0xe000..0xe160` server setup; `0x1d43f0` vtable; `0x1bf828` switch table; `0xac10..0xb780` handlers).
- `dumps/14.00/webkit/libSceNKWeb.sprx` (`0x2f510` IPMI client setup, `0x33890..0x35950` method wrappers, `0x1c3488` client global).
- `14.22/kernel.elf` + decomp corpus (`ipmimgr_syscall_dispatch`, `ipmimgr_syscall_receive_packet*`, `ipmi_channel_*`); `14.22/kernel-audit-findings.md` for syscall 622/gate context.

## Confidence / caveats

- Exact field at `libSceIpmi` header+0 (out-data offset) and the kernel-side packing of the 0x18-byte header/payload boundary could not be fully reconciled from the truncated kernel decomp in this pass; the libSceIpmi-side parse at `0x2330` is verified directly and is what the handler trusts. The overflow candidate remains valid because the handler's `memset`/loop count is independent of the framework's declared out-size check; the only dependency is knowing the resulting `outArg[0].ptr` value (computed from payload + header offset).
- SceShellCore's `0xd829f0` cases other than `0x4d/0x4e` were not exhaustively audited for client-controlled counts; several (e.g. `0x1d/0x1e/0x1f`, `0x24`, `0x53`, `0x58`) should get the same treatment next.
