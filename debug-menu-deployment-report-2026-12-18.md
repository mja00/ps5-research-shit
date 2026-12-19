# PS5 Debug-Menu Public Deployment — Data & Findings

**Server:** dionysus (`15.204.231.147`) · public DNS + HTTPS serving `galberik-userland` / probe722
**Window:** 2026-12-18 00:55 → 03:49 UTC (~2h53m) · 33,817 beacons · 7,014 GETs · 447 distinct run IDs
**Status:** working on **14.00** (fat and slim); **not** working on **14.10**.

---

## 1. Executive summary

1. **The exploit works on PS5 14.00 — fat and slim.** A launch **fat CFI-1000 on 14.00 rooted** on plain probe722, with its leak in **pool 0** (`rootOk=1`, `verdict=slim`).
2. **The "fat PS5 pool-10 block" was a misdiagnosis.** The exploit reclaims the freed donor via the **fd table, which allocates from pool 0** on this kernel. Pool 10 only ever captures **kstacks**, which this exploit never uses — so pool 10 is irrelevant to it.
3. **The real blocker is firmware, not hardware: 14.10 fails completely.** 0 of 372 `14.10` runs reached even the first kernel-stage beacon — they fail at the **WebKit primitive** (only `HELLO` is emitted). All 9 roots were `14.00`.
4. **Hit rate (per run):** `14.00` ≈ **27% leak-land / 12% root**; `14.10` ≈ **0%**. Aggregate ~2% is misleading (dragged down by 372 dead `14.10` runs).

---

## 2. Infrastructure deployed

| Component | State |
|---|---|
| Fake DNS (`manuals.playstation.net` → `15.204.231.147`) | live, FreeBSD/console tested |
| TLS HTTPS host (`host.py`, 0.0.0.0:443) | live |
| ufw | 53 + 443 open (Cloudflare set already present) |
| Public reachability | verified from off-network |

**Security hardening of `host.py`** (after finding `/logs/host.log` world-readable):
- GET **allowlist** — only `/document/**`; no dotfiles, traversal, `.py/.pem/.key`, or directory listings (previously `/logs/`, `/.probe-backups/`, `/pppoe/` were all `200`).
- Request bodies **bounded** (beacons 64 KB, dumps 8 MB → `413`); POST restricted to `/beacon/` + document dumps.
- Beacon/path data **sanitized** before logging (no log injection).

**Instrumentation added:**
- Per-run `sid` + source `ip` on every beacon; one-time `HELLO` carrying UA/firmware → multi-console demux.
- Tester-facing status banner on the payload page: **Loading → Running N/90 → ✅ SUCCESS (rooted) / ❌ retry**, with a stall watchdog.
- `POOL verdict=slim|fat|noleak` beacon (phys/pool classification from the leak).

---

## 3. Telemetry

### 3.1 The funnel (per run = distinct `sid`)

| stage | 14.00 | 14.10 |
|---|---:|---:|
| runs | 73 | 372 |
| leak landed (`ready=1`) | 20 (27.4%) | **0** |
| rooted (`rootOk=1`) | 9 (12.3%) | **0** |
| root \| leak landed | 9/20 (45%) | — |
| reaches any kernel (`P722*`) beacon | yes | **0 / 372** |

- **14.00** gate is the heap-groom race: ~1-in-4 lands the leak, then ~coin-flip to root.
- **14.10** dies at WebKit exploitation — emits `HELLO` then nothing; never reaches the kernel groom.

### 3.2 Per console (distinct IP, approximate — NAT shares IPs)
- 19 distinct IPs; **5 rooted (~26%)**. Persistent consoles land it within a few dozen reloads.

### 3.3 Firmware distribution (distinct runs)
- `14.10`: **372** · `14.00`: **73**. (14.10 dominated the traffic and all of it failed.)

### 3.4 Rooted runs (all 14.00)
`0812cdf7, 4156f4a2, 43b123c4 (fat), 681c4ed8, 97541c29, b496ad78, b9e3634b, cfc62c73, e363aeb0`

---

## 4. The fat-vs-slim investigation (resolved: non-issue)

A fat tester reported `leak=none` on every fire and attributed it to a second physical memory pool ("pool 10", phys ≥ `0x880000000`, enabled by a boot byte on fat CFI-1000). A 5-agent kernel-RE swarm (mistral-5-flash) on the 14.22 kernel settled it:

| Agent | Finding |
|---|---|
| **FdTablePool** (decisive) | `fdgrowtable` allocs use flags `0x102` (pool bit `0x8000` clear) → **pool 0** on both malloc paths. The "fd-table → pool 10 on fat" claim is **not supported** by the kernel. Pre-growing is not a fix. |
| **WinnerAnchor** | The WebKit `winner_anchor` 43(fat)/41(slim) is **userland bmalloc groom variance, not a kernel/pool effect**. Don't hardcode — auto-detect. |
| SocketLayout | `struct socket` 0x568 B; self-ref tell `[X]==X-8 && [X-8]==0`; frame DMAP = `X & ~0x3fff`. (Insurance.) |
| PipeReclaimer | pipe pair 0x238 B, direct self-ptr `P+0xe8==P`, pool-0 proven. (Insurance.) |
| KnoteReclaimer | knote 0x80 B, `kn_kq`+0x28, 120/page, pool-0 proven. (Insurance.) |

**Confirmation chain:** fd-table, socket, pipe, knote — every default UMA object is **pool 0**; only kstacks opt into pool 10 (`vm_thread_new` hardcodes domain 10). The exploit uses the fd table. **A fat 14.00 rooting on 722 with a pool-0 leak closes the case.**

> Side note: a `probe723` socket-reclaim "fix" was built and deployed, then **reverted** — it solved a non-problem and its ROP spray exceeded the per-batch budget (`ROP_LIMIT` = 3584 words; dup rounds already run ~3400), crashing every console at R10. Root cause understood; 722 restored.

Swarm evidence persisted under `/mnt/data-drive/ps5probe/docs/`: `FDTABLE_POOL_SELECT_*`, `SOCKET_LAYOUT_AF_UNIX_*`, `PIPE_RECLAIM_POOL0_*`, `KNOTE_POOL0_RECLAIM_*`, `WINNER_43_VS_41_USERLAND_GROOM`, plus the earlier `KSTACK_RECLAIM_FAT_VS_SLIM_*` / `POOL0_RECLAIM_OBJECT_CANDIDATES_*`.

---

## 5. Conclusions

- ✅ **14.00 (fat + slim) works.** Pool 10 is irrelevant to this exploit; no fat-specific fix is needed.
- ⛔ **14.10 is the real unsolved problem** — fails at the WebKit stage before any kernel work. This **contradicts "14.00 ≈ 14.10"**: 0/372 vs 9/73 is not noise. Either the probe's 14.10 WebKit offsets/calibration are wrong or not being selected, or 14.10's WebKit diverges enough to break the primitive.
- The honest per-firmware hit rate is **~12% root on 14.00, 0% on 14.10**; the ~2% aggregate is an artifact of 14.10 volume.

---

## 6. Open problems / next steps

1. **Fix 14.10 (highest value — it's the bulk of traffic).** Verify the probe actually detects FW 14.10 and loads `firmware/offsets/14.10.js` + `calibration/14.10.js`; confirm those offsets are correct for a real 14.10 WebKit. The symptom (HELLO then nothing) points at the WebKit primitive, not the kernel.
2. **Reliability on 14.00** is groom-bound (~27% leak-land). Tuning the spray/settle could raise it, but it already roots.
3. **Housekeeping:** remove dormant `probe723.js`; widen `sid` 8→16 hex (one collision observed across IPs).
4. A specific console failing 0/N over many fresh-reboot runs should be diagnosed individually — but it is **not** the pool-10 story.

---

## Appendix — key numbers
- Runs (distinct sid): 447 · with firmware id: 445 (372×14.10, 73×14.00)
- Leak-land: 20 (all 14.00) · Root: 9 (all 14.00) · Rooted IPs: 5 / 19
- ROP budget: `ROP_LIMIT` = `0x7000`/8 = 3584 words/batch
- Fat-root proof: `ip=73.43.199.103 sid=43b123c4 … POOL verdict=slim … P722H … rootOk=1` on probe722
