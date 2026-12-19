# AniketosHEN v0.04w LIVE on PS5 14.00 — 2026-12-19

Full homebrew enabler stack running on retail PS5 firmware **14.00**.

## The chain (end to end)

```
WebKit (User's Guide) -> kernel R/W (GPU-DMA) -> root + ucred -> debug menu
  -> jitshm code exec -> elfldr-v0.28 daemon (:9021) -> AniketosHEN (:9048)
```

- `:9021` — stock `elfldr-v0.28` payload loader, persistent in SceRedisServer, survives WebKit death.
- `:9048` — AniketosHEN `control_tcp`, toolbox injected into SceShellUI.

## The breakthrough: firstDup=17 (persistent shifted-baseline boot)

Our console boots persistently into `firstDup=17` (3 extra WebKit fds vs the
reference 14) and it does NOT clear on full power-off. This is NOT ZigZag's
fat-console case: the +3 shift moved our **dup baseline** (firstDup) but the
reclaimed **fd-table stays anchored at fd 14**. ZigZag's fat fix assumes a
uniform shift, so it did not apply.

Root cause of `hit=-1`: three downstream checks assumed the table sits at
`firstDup`, so at firstDup=17 they threw away the valid hit at fd 14:

1. Candidate filter `fd >= q.firstDup` excluded fd 14. -> floor at baseline (`candLo`).
2. k-pattern at tbOff=0x8 maps to fds 0,1024,2048... never 14. -> probe the
   baseline band `[REFERENCE_FIRST_DUP .. +RUNLEN]` directly.
3. Hit bounds `hit < q.firstDup` rejected hit=14. -> floor at baseline (`hitLo`).

The slot decode itself always worked: `fd14 -> 0x1234007b = slot 0`,
`fd17 -> 0x1234037b = slot 3`, all agreeing the run base is fd 14.

### Calibration on the shifted heap
`ready=0` (CAL_TARGET_CHUNK_BOUNDARY) because `FACE_CARRIER_COUNT=2000` landed
the CSSFontFace victim in the failing heap cluster. Fix: sweep the carrier count
`[2000,256,1000,500,1500,768,3000,384]` across reloads via localStorage (survives
the fresh WebContent that circle->cross spawns) until one calibrates. `carriers=2000`
won this session once the sweep reset the heap cleanly.

## What changed vs this morning
Installing (then removing) `InternetBrowser-PS5M.pkg` left WebKit profile state
on disk that shifted the baseline 14 -> 17 permanently. Instead of fighting for
14, we made 17 work (baseline-anchored fixes above). This is the robust path.

## Payload send order (MotoSquid ANIKETOSHEN_14.00.md, verified)
1. probe757 -> confirm `:9021` open.
2. Send `daemon_1400.elf` (23.8 MB) over a persistent socket -> `Toolbox online
   for SceShellUI`, `:9048` open.
3. Send `util_1400.elf` (16.1 MB) -> utilities/cheat engine.
   (The all-in-one `bootstrapper_packed_1400.elf` stalls at "boot step: util";
   the separate daemon+util path is the verified one.)

## Verified live beacons (this console)
```
P756F ready=1 ... slot=0 hit=1024 ok=1
P756$ verifyOk=1 rootFinal=1 gpuDirect=1
P756JX step=entry entryOk=1 CODEEXEC=1
elfldr: :9021 OPEN (direct socket probe)
daemon: control_tcp listening on 0.0.0.0:9048
        Injecting toolbox into SceShellUI pid=59
        Toolbox online for SceShellUI pid=59 (ready protocol)
        StartUp thread created!! - welcome to AniketosHEN
ports: 9021 OPEN, 9048 OPEN
```

## Credits
MotoSquid (probe730-757, elfldr-v0.28 14.00, AniketosHEN 14.00 patch),
ZigZagBoi1 (fat-PS5 fdAlign groundwork), Andrew-dll (galberik-userland),
AniketosHEN authors, mja00 (jitshm JIT path, firstDup=17 baseline-anchor fix).
