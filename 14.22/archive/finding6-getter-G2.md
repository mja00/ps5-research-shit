# Finding 6 — persistent read getter (independent pass G2)

Goal: a WebKit-sandbox-reachable primitive that **reclaims the freed 0x840 EOP chunk** (FreeBSD "4096" malloc zone, alloc size 2049–4096), **persists** past the setting syscall, holds **user-controlled** content, and offers a **readback** path copying the chunk's bytes back to userland **spanning chunk offset +0x20** (where the UAF create writes the DMAP pointer), with **no priv gate**.

All analysis is independent, from `14.22/kernel.elf` (and `13.60/kernel.elf`) via read-only capstone disassembly. Addresses are unslid (link base `0xffffffff80210000`); I write them in the audit's short form (drop the `0xffffffff` prefix).

## Verdict up front

**No standard FreeBSD unprivileged syscall in this kernel provides a clean DIRECT-leak getter** — i.e. a persistent, user-content, 4096-zone object whose readback starts at offset 0 and spans chunk+0x20. Every offset-0 readback buffer that exists is either priv-gated, one malloc zone too small, address-only, or not compiled in. The 4096-zone objects that ARE reachable and persistent hold content but have **no readback** (they are the op2-gadget holders the audit already found, E1/E2).

Concretely ranked below. The practical consequence: keep the audit's **dce op2 relative-read gadget** as the reader with a blocking/transient holder for the forged EOP+SUB; a reclaim-and-read-back-the-+0x20 leak has no sockopt/standard-syscall carrier here. The only unclosed avenue for a true persistent getter is a PS5-specific `/dev` ioctl that retains a 2049–4096 B user buffer in its softc with a readback ioctl, on a device openable from the sandbox — not present on the two sandbox-openable devices examined (`/dev/dce`, `/dev/zlib`).

---

## Ranked candidate evaluation

### 1. IPv6 pktopts (the canonical offset-0 getsockopt buffer) — FAILS priv-gate / zone
This is the one family that genuinely stores a user-sized malloc'd buffer in the inpcb at offset 0 and copies it back verbatim via getsockopt. It is the right *shape* and fails only on the gate/zone.

- **Priv gate verified.** `ip6_setpktopt` contains `priv_check_cred` at site `0x80840b14`:
  ```
  80840b0c  mov rdi, r14            ; cred
  80840b0f  mov esi, 0x1f9          ; PRIV_NETINET_SETHDROPTS
  80840b14  call 0x80d079b0         ; priv_check_cred
  80840b19  test eax,eax ; jne <EPERM>
  ```
  So HOPOPTS/DSTOPTS/RTHDRDSTOPTS/NEXTHOP (the 2048+-capable options) are gated. WebKit lacks the priv → EPERM. This matches the console probe (`IPV6_HOPOPTS(2048) → EPERM`). `priv_check_cred` = `0x80d079b0` (14.22).
- **RTHDR is ungated but zone-capped.** IPV6_RTHDR type-0 stores `(ip6r_len+1)*8` bytes with `ip6r_len` an even u8 ≤ 254 → max **2040 bytes**, which rounds into the **2048** zone, not 4096. One bucket short of the EOP. Console-confirmed (`RTHDR(2040) → 0`). A 4096-zone reclaim needs 2049–4096 B; RTHDR cannot reach it.
- Byte-identical direction: the `priv_check_cred(…,0x1f9)` gate is present in **both** 13.60 and 14.22 (`0xbe f9 01 00 00` / `0xba f9 01 00 00` immediate-load sites: 10 in 13.60, 11 in 14.22; the pktopts site is among both).

**Rejected:** gated (large options) or wrong zone (RTHDR). Confirms the audit's "IPv6 OUT".

### 2. IP_MSFILTER / MCAST_* source filters — FAILS (address-only, transient contiguous buffer)
- Malloc tags `ip_moptions` and `ip_msource` are present in the ELF (`ip_moptions` ×2, `ip_msource` ×1 in rodata); `in_msource` is absent — i.e. storage is the per-source **`ip_msource`** node model.
- Path: setsockopt copies the variable `ip_msfilter`/`__msfilterreq` into a **transient** buffer, inserts each source as a small (~0x28 B) `ip_msource` RB-tree node, then **frees the contiguous buffer**. Persistent state = a tree of tiny nodes (the "64" zone), not one 4096-zone object.
- Readback: getsockopt **regenerates** and copies out the sorted address list — **address-only**, not raw user bytes, and never exposes a single object's offset +0x20.

**Rejected:** no persistent 4096-zone object; readback is address-only. Confirms the audit's IP_MSFILTER rejection.

### 3. POSIX mqueue message buffers — would be ideal, but NOT COMPILED IN
This was the strongest theoretical fit and is worth recording so it is not re-chased:
- `mqueue_send` would `malloc(sizeof(struct mqueue_msg) + msgsize, M_MQUEUEDATA, M_WAITOK)`; the 24-byte (`0x18`) header means **chunk+0x20 = msg_data+0x8**, i.e. inside the region `mq_receive` copies back. Persistent in-queue until received, fully user-controlled, no priv check, msgsize selectable to land 0x18+msgsize in 2049–4096.
- **But** there are **zero** `mqueue` / `mqueuefs` / `M_MQUEUE` strings in either `14.22/kernel.elf` or `13.60/kernel.elf`. POSIX mqueue (and thus `kmq_timedsend`/`kmq_timedreceive`) is not present.

**Rejected:** feature absent.

### 4. SO_ACCEPTFILTER — FAILS (too small)
`accf`/`soaccept` tags present. Setter mallocs `struct accept_filter_arg` (256 B, M_ACCF-class), stored in `so_accf`, readable via getsockopt(SO_ACCEPTFILTER). 256 B → "256" zone, nowhere near 2049. **Rejected: zone.**

### 5. SysV msg (msgsnd/msgrcv) — FAILS (not a malloc zone)
Message data is copied into the preallocated **msgpool** segment arena (fixed-size segment chunks reserved at init), not a malloc power-of-2 zone. Cannot reclaim the 4096 malloc bucket. **Rejected: wrong allocator.**

### 6. /dev/zlib ioctl (reachable, open-to-any) — FAILS as a getter (it is only a blocking holder)
Examined handler `0x80a9a000`. It is a **blocking holder**, not a retained-buffer getter:
```
80a9a01f  mov rbx,[rdi+0xa8]          ; softc ctx
80a9a055  lea r15,[rbx+0xa8]
80a9a070  cmp dword [r15],1           ; busy flag == 1 ?
80a9a074  jne <dispatch>
80a9a091  call 0x80e322f0             ; msleep (pri 0x1000, no PCATCH) — spins while busy
```
Its recognized commands are `0xc0305a01 / 0xc0305a02 / 0xc0185a03` — IOCPARM 0x30/0x30/0x18 (small). It neither stores nor reads back the generic `sys_ioctl` copyin buffer; an unrecognized large `IOC_IN` command just returns `-3` after the sleep. So zlib confirms the audit's E1 "transient blocking copyin holder" role (the generic `M_IOCTLOPS` buffer is held for the sleep then freed at `sys_ioctl`'s `0x806f613d`), **not** a persistent readback getter.

**Rejected as getter** (valid only as an op2-design holder).

### 7. SCTP — UNVALIDATED lead, low confidence
`sctp`/`SCTP` strings appear (6/5 occurrences) — likely a partial/stripped stack. SCTP getsockopt options are overwhelmingly transient (copyin → process → free) with computed, not raw-byte, readback, and `IPPROTO_SCTP` socket creation from the WebKit sandbox is unverified. Not pursued to validation under this pass. If anything, this is the only remaining *socket-side* place to look, but expectation is low.

---

## Why the "4096-zone + offset-0 readback" combination is empty here

The generic `getsockopt` readback (`sooptcopyout`) copies from whatever buffer the protocol handler points it at. The only protocol handlers that point it at a **persistent, offset-0, user-sized malloc'd pcb buffer** are the IPv6 pktopts options and the tiny IP_OPTIONS (≤40 B mbuf) / IPV6_PKTINFO (20 B). Everything else fills a stack struct or returns computed state. Of the pktopts set, exactly one (RTHDR) is ungated, and it is structurally capped below 2049. Hence there is no ungated offset-0 readback into the 4096 zone. The 4096-zone persistent objects that *do* exist from the sandbox (the `readv` iovec array via `copyinuio`; the blocking `/dev/zlib` ioctl copyin) carry user content but have **no path that copies them back**, so they cannot leak the kernel-written +0x20.

## Recommendation (actionable)

1. **Do not spend more on a sockopt direct-leak getter** — none exists ungated in the 4096 zone in 14.22/13.60. Items 1–6 are closed with addresses above; item 7 (SCTP) is low-value and sandbox-reachability-blocked.
2. **Keep the op2 relative-read gadget as the reader** (audit D1/D2, read at `EOP+0x30+[SUB+8]*0x20`, copyout ring `0x808a12a2`, no cred gate), fed by a **blocking/transient holder** for the forged EOP+SUB (audit E1/E2: blocking `/dev/zlib` ioctl holds the forged-EOP copyin; blocking `readv(iovcnt≈129)` holds the SUB). This is the only validated way to turn the fast-path-(a) UAF write into a kernel read here — it does not require a persistent readback object.
3. **If a direct +0x20 reclaim-and-read leak is still wanted**, the sole remaining avenue is a **PS5-specific `/dev` ioctl** that `malloc`s a 2049–4096 B user buffer, stores the pointer in its softc, and exposes a readback ioctl — on a device the WebKit sandbox can `open`. The two sandbox-openable devices inspected (`/dev/dce`, `/dev/zlib`) do not provide this. Enumerating the full sandbox-accessible device set and their ioctl tables is the next step, but is beyond static scope answerable from these two ELFs alone (it needs the sandbox device-allowlist, a runtime/console artifact).

## Byte-identical note
The decisive gate/zone facts hold in both kernels: `priv_check_cred(…,0x1f9)` gating the large IPv6 pktopts options is present in 13.60 and 14.22; mqueue is absent in both; `ip_msource`/`ip_moptions` node model in both. The IPv6-OUT and mqueue-OUT conclusions are firmware-stable, so no 14.00 kernel is needed to trust them.

## Confidence
- IPv6 gate + priv_check_cred address: **high** (disassembled site `0x80840b14` → `0x80d079b0`, console-corroborated EPERM).
- RTHDR 2040/2048-zone cap: **high** (console-corroborated; structural).
- mqueue absent, IP_MSFILTER node model, zlib = blocking holder: **high** (string scan + handler disasm).
- "No other ungated offset-0 4096 getter exists": **medium-high** — exhaustive over the standard FreeBSD sockopt/IPC surface examined; a bespoke Sony `/dev` ioctl getter is not excluded (not statically enumerable here).
