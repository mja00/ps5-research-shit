# Finding 7 — escalating-global hunt: does the fixed-constant write reach privesc?

2026-12-03 · Authorized Sony HackerOne audit, static read-only. capstone 5.0.7 / pyelftools directly
against `14.22/kernel.elf` (primary), cross-checked structurally against `13.60/kernel.elf`. Unslid link
base `0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. No Ghidra. Scripts in `/tmp/pa_check/`
(`global_gates.py`, `mac_hunt.py`, `dis.py`; `gate_sites.txt` = full RW-global ref dump). Builds on
`finding7-gate2b-escalation.md` (the write-primitive menu), `finding7-gate2-cfi-triage.md`,
`finding7-primitive-analysis.md`.

---

## VERDICT — NOT-FOUND

**The F7 write primitive does not reach a provable escalation. F7 caps at DoS + targeted-constant-write.**

I enumerated the writable-global gate sites the fixed-value write can target (42,597 RW-global references,
9,267 `cmp`/`test` gates; `global_gates.py`) and drove the task's five target classes to ground against the
actual consumers. The write primitive reaches **exactly one** writable-global security gate that (a) has a
favorable direction, (b) has its consumer shown, and (c) is reachable by our const-write menu — the
`priv_check_cred` per-priv override at **`0x82b0dcb0`** — but it grants only **PRIV_VM_MLOCK/MUNLOCK**, a
benign capability, **not** privesc, sandbox-escape, protection-relax, leak-bootstrap, or a heap UAF. Every
*impactful* gate (sandbox / authid) is **per-cred state, not a writable global**; the classic TrustedBSD MAC
framework (the one wholesale-bypass avenue) **has no locatable iterable policy list in this image**.

This resolves the specific open item that `finding7-gate2b-escalation.md` §2c left dangling ("did not locate
a global whose zeroing/flip is read by a privilege/sandbox/MAC decision and exhibit the consumer"): I *did*
locate the one priv_check_cred writable override and its consumer, and prove it benign — closing that hope
with evidence rather than leaving it open.

All concrete addresses below are **14.22 link-base values and relocate on the 14.00 console**; only the
structural facts (stock-FreeBSD `priv_check_cred` shape, per-cred authid gates, absence of a TrustedBSD MAC
policy list) carry across firmware.

---

## The write primitive (recap, from gate-2b)

Repeatable, non-crashing write of a **fixed menu value** to an **attacker-chosen kernel address** (any
static-global VA, since `VA = unslid + the F12 KASLR slide`). Menu: zero a dword (cleanest, slot
`0x8046cea0→0x80e23a90`, `mov dword [rdi+0x18],0`); write `0x2d` (`0x8046c0d0→0x80bde860`, `mov dword
[rdi],0x2d`); write `2` (`0x80469e00→0x806b2f90`); write qword `0xdead` (`0x8046af30→0x80ce89a0`); set/clear
a specific bit (`or byte [rdi+0x128],8`; `and byte [rdi+0x68],0xfe`; etc.). NOT a controlled-*value* write
(cannot plant a chosen 64-bit pointer). Repeatable → a full 8-byte pointer *can* be NULLed by two adjacent
dword-zero writes, which is why the MAC-list-head idea (below) was worth chasing.

---

## 1. Sandbox / authid enforcement toggles (task class 1) — per-cred, NOT a writable global. DEAD.

The authid gate helpers named in the task are pure per-credential reads with **no writable global**. Full
bodies:

```
; 0x80811e10  authid == {0x4800000000000009 || 0x480100000000002c} ?
80811e14  mov    rax,[rdi+0x58]        ; rdi = ucred, +0x58 = authid (per-cred)
80811e18  movabs rcx,0x4800000000000009
80811e22  movabs rdx,0x480100000000002c
80811e2c  cmp rax,rcx; sete cl
80811e32  cmp rax,rdx; sete al; or al,cl; movzx eax,al; ret

; 0x808116e0  (authid & 0xff0f000000000000) bucket test
808116e4  movabs rax,0xff0f000000000000
808116ee  and    rax,[rdi+0x58]        ; per-cred authid again
…                                       ; add/shr/sete — pure arithmetic on the cred field

; 0x80811e40 / 0x80811e60  bit tests of [rdi+0x68] (per-cred flag word): shr 0x39/0x3f
```

Every Sony authid decision reads `ucred+0x58` (authid) or `ucred+0x68` (flag word) and compares to baked-in
constants. There is **no `cmp [rip+global]`** anywhere in the family — nothing the fixed-value write can aim
at. The AF_INET6-allowed-but-IPV6_RTHDR-EPERM asymmetry the task cited is therefore gated by per-cred authid,
not by a writable dword. **Class 1: no target.**

## 2. priv_check / MAC policy globals (task class 3) — one benign writable override; MAC framework absent.

### 2a. `priv_check_cred` writable per-priv override `0x82b0dcb0` — FOUND but BENIGN

`priv_check_cred` (switch body ≈ `0x80d07818`–`0x80d079c0`; `suser_enabled` sysctl-global `0x83f37bc0` is read
at `0x80d07879`, which pins this as priv_check_cred). The relevant special-case:

```
80d07865  lea   eax,[rbx-0x169]        ; rbx = priv number; eax = priv - 0x169
80d0786b  cmp   eax,1
80d0786e  ja    0x80d07879             ; only privs 0x169/0x16a take the override
80d07870  cmp   dword [rip+0x1e06439],0 ; GLOBAL 0x82b0dcb0   <-- writable gate
80d07877  jne   0x80d078f0             ; global != 0  ->  GRANT exit
80d07879  cmp   dword [rip+0x3230340],0 ; suser_enabled (0x83f37bc0) — root path
80d07880  je    0x80d0789b
…
; GRANT exit:
80d078f0  mov   rdi,[rip+0x1e06341]    ; GLOBAL 0x82b0dc38 = MAC-grant hook ptr (NULL default)
80d078f7  xor   eax,eax                ; eax = 0  == SUCCESS / privilege GRANTED
80d078f9  test  rdi,rdi
80d078fc  jne   0x80d07944             ; if a MAC hook is installed, defer to it; else…
80d078fe  add rsp,8; pop…; ret         ; …return 0 = GRANTED
```

Privs `0x169`/`0x16a` (= 361/362) are **PRIV_VM_MLOCK / PRIV_VM_MUNLOCK** — this is stock FreeBSD's
`unprivileged_mlock` special-case folded into `priv_check_cred`. `0x82b0dcb0` is the `unprivileged_mlock`
backing global.

- **Direction is favorable:** our const-write can set it nonzero (e.g. `mov dword [rdi],0x2d` with
  `kl_lockarg = 0x82b0dcb0`, or the `or byte` bit-set gadget) → `jne` taken → `xor eax,eax; ret` → **the
  unprivileged WebKit cred is GRANTED mlock/munlock**. Consumer shown, reachable, repeatable.
- **But the capability is benign.** Granting PRIV_VM_MLOCK/MUNLOCK lets the process wire/unwire its own
  pages — a resource-pressure knob, not privesc, not a sandbox escape, not kernel R/W, not a leak. It does
  not change authid, cr_uid, jail, or any device/syscall/socket restriction. **Not an escalation.**

This is the strongest "flip a global → grant" the primitive reaches, and it is deliberately scoped by Sony/
FreeBSD to a harmless privilege.

### 2b. The adjacent globals are not usable

- `suser_enabled` (`0x83f37bc0`, read `0x80d07879`): governs whether **uid 0** gets privilege. Wrong
  direction (zero *removes* root), and irrelevant to a **non-root** WebKit cred, which never reaches the
  uid==0 grant regardless. DEAD.
- `0x82b0dc38` / `0x82b0dc98` (read at `0x80d078f0`/`0x80d07818` as `mov rdi,[rip+…]` then called): these are
  **8-byte MAC-hook function pointers**, NULL by default. The fixed-value menu cannot synthesize a valid
  CFI-legal function pointer; writing `0x2d`/`0xdead` and letting the `jne`→call fire would fault/panic.
  Already NULL (benign). DEAD.
- `0x83f37bf0`/`0x83f37bf8` (just past the switch, `0x80d07a43`): a hash-table base + hashmask for an
  unrelated lookup (`mov rbx,[rax+rcx*8]`; chain-walk `[rbx+0x38]`), runtime-initialized (BSS), opaque
  semantics, no clean favorable flip. DEAD.

### 2c. Wholesale MAC bypass (NULL the policy-list head) — NO CONSUMER TO SHOW. UNSUBSTANTIATED.

The one avenue that *would* be high-impact: if the kernel iterated a TrustedBSD-style
`mac_static_policy_list` head in every `mac_*_check` entry point, NULLing that head (two dword-zero writes →
full 8-byte NULL) would empty the loop and make every MAC hook return its default (allow), disabling the
sandbox policy wholesale. **It does not apply here:** `mac_hunt.py` finds **none** of
`security.mac`, `mac_policy`, `mac_late`, `TrustedBSD`, `Mandatory Access Control` as strings in the image.
Sony removed/renamed the classic MAC sysctl tree and framework. The `__mac_get_fd`/`__mac_set_fd` strings are
only the syscall stubs. With no locatable iterable policy list, there is no consumer to exhibit — per the
house rule this avenue is **unproven, not a finding**.

## 3. Memory-protection / W^X enables (task class 2) — none found as a kernel dword.

No kernel-level software W^X/kernel-write toggle surfaced among the gate sites or the string anchors. This
matches the task's own caveat: the strong PS5 memory protections are hypervisor-backed (XOM/CR0.WP enforced
below the kernel), not a kernel `.data` dword a const-write could relax. Nothing to target.

## 4. Sysctl security toggles enumerated (context for classes 1/3)

By parsing `struct sysctl_oid` (oid_name @+0x28 → name string; oid_arg1 @+0x18 → backing global) I resolved
the security-named toggles and checked each for a sandbox/privesc consumer:

| sysctl name | backing global | relevance |
|---|---|---|
| `suser_enabled` | `0x83f37bc0` | root-grant toggle (see §2b). DEAD. |
| (`unprivileged_mlock`) | `0x82b0dcb0` | the §2a mlock override. Benign. |
| `chroot_allow_open_directories` | `0x82445bf8` | chroot-escape hardening knob; not reachable/relevant to the WebKit sandbox model (authid/jail, not chroot). |
| `disallow_high_osrel` | `0x83b5b798` | image osrel policy; not a privilege lever. |
| `unprivileged_read_msgbuf` | `0x81d093a0` | at most a dmesg read (minor info leak of text, no controlled-content VA); not an escalation of F7's existing reach. |
| `allow_raw_sockets` / `kmem_size_max` | runtime | not sandbox/privesc gates for this cred. |

Sony dev/debug strings (`cpbox_devkit`, `rcmgr_debug_menu`, `clouddevkit`) exist but the devkit/debug state
is efuse/hardware-backed and consulted through functions, **not** a writable dword gate — no const-write
target.

## 5. Global bound/limit (class 4) and global refcount→UAF (class 5) — no candidate surfaced.

No bounds global or global-object refcount surfaced via the targeted anchors (sysctl names, priv/authid/MAC
consumers). A blind full-text scan for "a `cmp [rip+global]` bound whose corruption enables an OOB" is
unbounded, and even a hit would inherit F7's existing walls: a refcount-zero → free yields a UAF that still
needs a controlled-content reclaim (the exact F6/F7 go/no-go), and an OOB-enabling bound still needs a
named object to over-read. Since F7 *already* has a repeatable kernel write, neither class adds a *proven*
capability beyond what gate-2/2b documented. Marked **not found**, not **excluded** — a dedicated
bound/refcount sweep with a reachable consumer remains the only thing that could overturn this verdict.

---

## 6. 13.60 ↔ 14.22 stability & 14.00 (console) caveats

- **Structure-stable:** the `priv_check_cred` shape (the `unprivileged_mlock` special-case for
  PRIV_VM_MLOCK/MUNLOCK, the `suser_enabled` gate, the MAC-hook-pointer grant exit) is stock FreeBSD and is
  present on 13.60 and will be on 14.00. The per-cred nature of the Sony authid gates and the absence of a
  TrustedBSD MAC policy list are likewise firmware-stable (verified structurally on 13.60: same authid-field
  reads at `ucred+0x58`/`+0x68`, no MAC sysctl strings).
- **Address-unstable:** every concrete value here — `0x82b0dcb0`, `0x82b0dc38`, `0x82b0dc98`, `0x83f37bc0`,
  the priv_check_cred site RVAs (`0x80d07865`…`0x80d078fe`), and the write-gadget slots — is a **14.22
  link-base value**. On the **14.00 console** (no 14.00 kernel image on disk) they all relocate by the 14.00
  link layout + KASLR slide and must be re-derived against a 14.00 kernel. F12 supplies the slide, not the
  14.00 RVAs.

## 7. Bottom line for F7 severity

F7 remains **DoS + repeatable targeted-constant/zero/bit write to a chosen static-global VA**. The hunt for a
static global whose achievable write escalates that to privesc/sandbox-escape/protection-relax/leak/UAF
**did not find one with a shown, favorable, reachable consumer** — the only such global in reach
(`unprivileged_mlock` / `0x82b0dcb0`) grants a harmless privilege. Treat F7 as **DoS-only**, not privesc.

## Appendix — reproduction

- RW-global gate census: `python3 -I /tmp/pa_check/global_gates.py 14.22/kernel.elf` (writes
  `/tmp/pa_check/gate_sites.txt`).
- priv_check_cred override + grant exit:
  `python3 -I /tmp/pa_check/dis.py 14.22/kernel.elf 0xffffffff80d07865:0xffffffff80d07909`
- authid gate bodies:
  `python3 -I /tmp/pa_check/dis.py 14.22/kernel.elf 0xffffffff80811e10:0xffffffff80811f00 0xffffffff808116e0:0xffffffff80811710`
- MAC-framework / toggle string anchors: `python3 -I /tmp/pa_check/mac_hunt.py` (no MAC-framework strings).
