# 14.22 kernel audit — wave of 2026-12-05 (IDA Hex-Rays, static)

Authorized Sony HackerOne audit. Six area sweeps over the full Hex-Rays decompilation of `14.22/kernel.elf`
(25,706 functions), every claimed bug checked at the instruction level in `kernel.elf.i64`. No console runs.
Detailed reports: `finding-sweep-{vm-dmem,net,net-input,sony-net,sony-syscalls,devices}.md`.

## ⛓ On-console reachability results (14.00, galberik chain, 2026-12-05)

`poc/net_reach.js` + `poc/net_reach2.js`, from the WebKit sandbox (pid 201/202):
- **N3 CONFIRMED:** raw `AF_INET6` (proto 0 / ICMPv6) and raw `AF_INET` (IGMP / 255) sockets all open → WebKit is not jailed.
- **NI1 full entry path CONFIRMED:** a 2-fragment ICMPv6 echo to `::1` via the proto-0 raw socket reassembled and replied → sandbox raw socket feeds `frag6_input` over loopback. Only the destructive relocating-nested-fragment trigger is unrun.
- **P2P-S1 entry CONFIRMED:** `socket(AF_INET,10,0)` and `(…,6,0)` open; `AF_INET6` type 6 → EPROTOTYPE as predicted.
- **N5 not demonstrable from WebKit** (optname accepted without the `0x800000` bit) → downgraded to code-only.
- **mdbg 0x21 kernel-read: already falsified on-console** (`KRT` beacons: kernel VAs → EFAULT 14).

## Ranked new findings

| Rank | ID | Bug | Class | WebKit reach (static) | Jailbreak value |
| --- | --- | --- | --- | --- | --- |
| 1 | NI1 | `frag6_input` `0x80659ef0`: `ip6` loaded (`0x80659f23 mov r14,[rbx+10h]`) before `m_pullup` (`0x80659f41`); atomic-fragment path never reloads `r14` nor writes `*mp` (only write: drop path `0x8065a646`). If `m_pullup` relocates the head, `ip6_input` continues on the freed mbuf → UAF + double free | Sony porting bug (FreeBSD 11 used non-moving `IP6_EXTHDR_CHECK`; 12+ re-read and set `*mp`) | Raw IPv6 socket (N3) to `::1`, two fragments; layout inferred | **High**: mbuf double free → duplicate allocation without the magazine lottery |
| 2 | P2P-S1 | Sony TCP-over-P2P syncache stores listener pcb at `sc+0x98` with no ref (`0x8054abd0`); SYN-ACK path locks/derefs it after the listener closes | Sony-only UAF on a tcp pcb (zone not NOFREE) | AF_INET type 10 socket + UDP to loopback, no privilege | Medium: needs cross-cache reclaim |
| 3 | S2 | mdbg (601) cmd 8 sets `td+0x528|=0x100` unconditionally; cmd 0xA skips its cap-62 check when set (`0x80ece280`) | Authorization bypass | Yes (601 callable, console 2026-12-05) | Enabler: ≤257 persistent, controlled-size (≤0x10001), controlled-content kernel allocations |
| 4 | N3 | `priv_check_cred` grants raw-socket priv 497 to any non-jailed cred | Policy | If WebKit is not jailed | Enabler for NI1/NI3 |
| 5 | N5 | Sony sockopt allowlist `0x80e63790` passes any optname with bit `0x00800000` | Policy bypass | Yes | Enabler |
| 6 | N1 | `inm_merge` `0x80b1cc20` rollback walks from uninitialised `r12` (= `&__stack_chk_guard` on the IP_MSFILTER path) | Uninitialised ptr → panic, counter corruption | Yes, UDP + IP_MSFILTER | Low |
| 7 | V1 | `/dev/dmem` ioctls `0x80108002`/`0x80108015`: container index from address, 0–11 vs 5 entries (`0x805db0e8`, `0x805cde17`) | OOB global index → panic | Yes (`/dev/dmem0/2`) | DoS |
| 8 | S1 | `notify_app_event` (714) `0x80c0d830` ungated | Missing auth → panic, cross-app suspend/resume | Yes | DoS / integrity |
| 9 | D1 | `munmap` of the system-wired app comm area `0xc80000000` → unwire-timeout panic | DoS | Yes | DoS |
| — | N2, NI2, NI3, P2P-S3/S4/S5, S3–S5, D-L1..L5, V-L1..L7 | latent / low / leads | see sweep files | | |

## Corrections to earlier notes
- mdbg cmd 0x21 (`debug_rwmem` `0x80c49c60`) resolves only through the caller's own `vm_map`; it cannot read kernel VAs.
- mdbg cmd 0xA "v313 integer overflow" is not real (capped `0x80ecfbab`).
- Camera driver is "luke" (`0x82ac92a0`, ioctl `0x80cd6ef0`); `0x80cd5470` is a frame callback. hmd_3da has no cap gate. gc `d_mmap` ignores PROT (the "PROT_READ only" note applied to devstat).

## Console checks, least destructive first
1. `socket(AF_INET6, SOCK_RAW, 0)` and `socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)` from WebKit → fd or EPERM (decides N3 and with it NI1's reach).
2. NI1 non-atomic variant (fragments queued, no free) to confirm loopback IPv6 + raw send work; only then the atomic next-header-59 variant (corrupts heap).
3. `socket(AF_INET, 10, 0)` / `socket(AF_INET, 6, 0)` → fd (P2P-S1 reach), then the listener-open SYN-ACK echo.
4. `setsockopt` with optname `|0x800000` (N5).
