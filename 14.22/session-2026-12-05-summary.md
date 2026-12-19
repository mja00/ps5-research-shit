# PS5 14.22 kernel audit + exploit attempt — session record 2026-12-05

Authorized Sony HackerOne research. Static analysis on `14.22/kernel.elf` (unslid base `0xffffffff80210000`);
on-console validation on firmware **14.00** via the galberik WebKit userland chain
(`galberik-userland/document/en/ps5/src/poc/`, beacons in `galberik-userland/logs/host.log`).

**Bottom line: no full jailbreak. Do NOT submit to Sony** — every chain still bottlenecks on controlled-content
reclaim, which is unachieved from the WebKit sandbox. Two new confirmed kernel bugs (DoS + UAF) and a six-area
audit were produced, plus a narrow reclaim technique that works only in quiet dedicated zones.

---

## 1. New bugs found this session (static audit, 6 areas)

Full detail: `finding-sweep-{vm-dmem,net,net-input,sony-net,sony-syscalls,devices}.md`, index `audit-wave-2026-12-05.md`.

| ID | Bug | Class | Reach (WebKit) | Hardware status |
| --- | --- | --- | --- | --- |
| **NI1** | `frag6_input 0x80659ef0` reads `ip6` before `m_pullup` and (atomic path) never writes `*mp`; a relocating pullup frees the head mbuf, `ip6_input` re-frees it | IPv6 mbuf **double free** (Sony porting bug) | raw IPv6 socket → `::1` | **CONFIRMED kernel panic on 14.00** (DoS) |
| **S1** | P2P syncache stores an unreferenced listener inpcb at `sc+0x98`; `syncache_respond` derefs it after the listener is closed/freed | `tcp_inpcb` **UAF** (Sony-added field) | `socket(AF_INET,10)` + UDP SYN-inject to `:3658` | **CONFIRMED UAF fires on 14.00** (SYN-ACK after close) |
| S2 | mdbg (601) cmd 8 self-sets `td+0x528|=0x100`, bypassing cmd 0xA's cap-62 gate | auth bypass → persistent kernel allocs | yes | instruction-verified |
| V1 | `/dev/dmem` ioctl `0x80108002/15` container index unbounded | OOB global index → panic | yes | high-confidence (static) |
| S1-net(N1) | `inm_merge 0x80b1cc20` uninitialised `r12` on IP_MSFILTER ENOSPC | uninit ptr → panic | yes | instruction-verified |
| S1-app(714) | `notify_app_event` ungated | panic + cross-app suspend/resume | yes | instruction-verified |
| D1 | `munmap` of app comm area `0xc80000000` | unwire-timeout panic | yes | medium-high |
| N3 | `priv_check_cred` grants raw-socket priv to any non-jailed cred | policy | yes | **CONFIRMED** (raw sockets open on 14.00) |

Lower-severity / cleared items and the full "looks safe" matrix are in `kernel-audit-findings.md` and the sweep files.

---

## 2. On-console results (14.00, this session)

- **N3 CONFIRMED:** raw `AF_INET6` (proto 0 / ICMPv6) and raw `AF_INET` (IGMP / 255) sockets open → WebKit is not jailed. (`net_reach.js`)
- **NI1 reachability + fire CONFIRMED:** fragmented ICMPv6 echo to `::1` reassembles (`net_reach2.js`); the nested-fragment double-free trigger **panics the kernel** at `L1=40` (`net_ni1_trigger.js`). DoS proven; see §3.
- **S1 trigger + UAF CONFIRMED:** SYN-injection works first try (`net_s1_uaf.js`, `recv1=26` real SYN-ACK); the stale `sc+0x98` deref is reached on close.
- **mdbg 0x21 corrected:** `debug_rwmem 0x80c49c60` resolves only via the caller's own `vm_map`; it is an own-user-memory oracle, **not** a kernel read. Prior notes overclaimed it.
- **KASLR/leak green:** F12 RTM_GET over-read gives slide (`0x435b0000` this boot), canary (clean/usable), DMAP ptrs, retaddr. SMAP observed off in the ROP context.

---

## 3. NI1 weaponization — DoS-only (settled)

Tested at `L1=40` in three configs — plain, close-carrier-after-send, and carrier `connect()`ed to `::2` to dodge
`rip6_input`'s faddr match — **all three kernel-panic.** The double-free is **windowless**: both frees run in one
synchronous netisr pass inside `sendto(F2)` (direct dispatch), with no attacker instruction between them, and/or
Sony UMA catches the immediate double free. No reclaim window → not weaponizable into R/W. **NI1 stands as a
confirmed, serious, unprivileged kernel DoS.**

---

## 4. S1 weaponization + the reclaim work (the core of the night)

### 4a. Gadget mapped
`syncache_respond 0x80c43e40 → 0x80c464c0 → write gadget 0x809c7c90`. With a fake inpcb at the freed slot it gives
a 16-bit write-what-where (`*(so2+0x4FE/0x502)=ctl16`), a 64-bit add (`*(so2+0x530)+=len`), and a `curthread`
leak (fake-lock CAS). Chain: `sc+0x98(fake_inp) → inp_socket(+0x58)=fake_so → so_pcb(+0x18)=inp2 → so2=*(inp2+0x58)`.
SMAP-off + F12 slide mean the fake sub-objects can be userland and the target is KASLR-computed — **no
controlled-content-VA leak is needed** (the dead "linchpin" of prior sessions is sidestepped for S1).

### 4b. In-zone reclaim is insufficient (verified)
The write target `so2` resolves, in the in-zone case, entirely through our **own** socket
(`R.inpcb → R.so → R.inpcb → R.so`), so the write lands at `R.so+0x4FE` — not arbitrary. Confirmed at the call
site `0x80c44285: a2 = *(inp_socket+0x18)`. Arbitrary write therefore **requires controlled bytes** at the freed
slot.

### 4c. The magazine-watermark reclaim technique (real, but zone-limited)
Sony's per-CPU UMA magazine only *serves* allocs when `count ≥ watermark`; table `0x81d01f50`:
`size≤0x80 → (cap15,wm11)`, `size≤0x800 → (cap8,wm6)`, `size≤0x2000 → (cap4,wm3)`. **Freeing one object leaves
count 1 < wm → the magazine is never served → the slot is never handed back.** This explains every prior F6/F7/NI1
reclaim silence. **Fix:** free target + (wm−1) fillers so the magazine reaches watermark, then alloc to serve it.

- **S1 (tcp_inpcb, 0x1d8, quiet dedicated zone): WORKS.** `net_s1_mag.js` with 7 fillers → `recv2=26` (reclaim
  landed). Negative control `net_s1_uaf.js` (one free, 44 allocs) → `recv2=-1`. Proof is rigorous: the duplicate-SYN
  path does **not** rewrite `sc+0x98` (that store is new-entry-only, `syncache_add` line 288), and the negative
  control proves close does not purge the entry — so `recv2>0` can only be a same-address reclaim. Fewer allocs but
  it hit → it's the watermark serve, not volume.

### 4d. F7 application — FAILED on zone contention (empirical)
F7 (dce-event knote dangling-knlist UAF; 0x98 dce softc in the **254/256 malloc** zone) has a **full
arbitrary-write** fire gadget (`kqueue_register` knlist: `kl_lock=*(O+0x38)`, `kl_lockarg=*(O+0x58)`, SMAP-off →
gadget `0x806377a0` does `*(T)=MARKER`), content-controlled via the RTHDR 256-zone carrier
(`setsockopt(IPV6_RTHDR,152)` → verbatim bytes at offsets ≥0x30). Plant-race (~35–50%/run with `PREBURST=170000`)
and the CFI-valid fire were **console-proven** this session (`EV_DELETE_ok≥1`, slide OK, no crashes, cpuset-pinned
cores 4/5). Prior stages used the wrong watermark (`N_FILL=13` vs the real cap 8); corrected to `N_FILL=7`.

**Result: ~25 primed fires, `target_post=0x0` / `T` never `==MARKER`. 0 reclaim hits.** The write path is verified
correct (it would write `MARKER` if O ever held forged content), so O is **never reclaimed with our bytes**.
**Root cause:** the 254/256 malloc zone is one of the busiest kernel zones; foreign `malloc(129..254)` on our pinned
core churns the 8-slot magazine between `close(O)` and the DRAW, overflowing cap 8 → flushing O to the depot before
we draw it. **The watermark is necessary but not sufficient in a contended zone.**

Probes: `dce_f7fire.js` (N_FILL=7, PREBURST=170000, SLIDE=0x435b0000 — all this-boot values).

---

## 5. The wall (re-confirmed, honest)

Controlled-content reclaim in an **exploitable** (content-controllable) zone is **unachieved from the WebKit
sandbox**:
- Content-controllable zone (256 malloc / RTHDR) → **too contended** to land the reclaim (F7: 0/25).
- Reclaimable quiet zone (`tcp_inpcb`) → **no content control** (in-zone reuse binds the write to our own socket).
- Cross-cache (quiet-zone content via page reuse) → **reclaim-gated**: a free slab returns to `vm_phys` only via
  keg reclaim, which the sandbox can't force (`finding7-status.md`, ~12 prior agents).

This matches the long-standing project conclusion; the watermark technique narrowed but did not break it.

---

## 6. Next-session leads (NOT quick; not sandbox-reachable with current primitives)

1. **Different entry process** (game/native via the Lua loader): real threads, far less 256-zone contention, wider
   syscall surface, and many reclaim attempts per run — the realistic place to win a contended-zone reclaim. Prior
   work began porting F7 there (`finding7-status.md` build plan; blocker then was free-O, not reclaim).
2. **A no-reclaim bug class:** a direct OOB/linear kernel write into attacker-adjacent data that needs no reclaim at
   all — sidesteps the entire wall. Re-sweep the audit + untouched surface (e.g. `finding-sweep-*` "not yet covered"
   lists) specifically for linear-overflow write primitives.
3. If staying on F7: raise the per-run reclaim attempt count and collapse the `close→DRAW` window to sub-syscall
   tightness; accept it is a low-probability fight against zone contention.

## Boot-specific values (expire on reboot)
- KASLR slide this boot: `0x435b0000` (base `0xffffffffc37c0000`). Re-leak via `dce_f12class.js` after any reboot.
- `WRITE_STUB = 0xffffffff804699e0 + slide`; MARKER = `0x00212144454e5750`.
