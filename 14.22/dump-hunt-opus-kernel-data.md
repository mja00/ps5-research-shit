# dump-hunt: 14.00 live kernel .data (`dumps/14.00/kernel_14.00.bin`)

Static only. No console I/O, no network. Proxy for code = `14.22/kernel.elf` (unslid base
`0xffffffff80210000`). All "14.00" addresses below are **unslid** unless the slid column says
otherwise; slid = unslid + `0x5f5d0000` **for this capture only**.

---

## TL;DR — ranked

| # | Primitive | R/W it yields | Reachable from | Determinism | Next step |
|---|---|---|---|---|---|
| 1 | **im6o_grow / imo_grow partial-realloc double-free → `ip6_pktopts` rwpair, *same UMA bucket*** | full arbitrary kernel R/W (20 B/op, re-aimable) **without any GPU-DMA write and without the fd-table reclaim lottery** | WebKit content sandbox (`socket`+`setsockopt` only) | reclaim is same-zone LIFO (deterministic if core-pinned); the *trigger* keeps its known memory-starvation precondition | code the 4-step reclaim chain in §4; no new console step needed to validate the zone claim (it is proven statically) |
| 2 | **`sysentvec.sv_table` is in the WRITABLE segment** (`0xffffffff81cdddb8+8` → `sysent` at `0x810aa830`, which is in the R-only segment) | one 8-byte data write re-points the *whole* native syscall table to attacker-chosen kernel memory — no page-table/WP work, no CFI edge | needs the §1 R/W first | fully deterministic | after rwpair: build a forged sysent in a kernel-RW scratch and swap `sv_table` (kstuff-style patching without `cr0.WP`) |
| 3 | **Live UMA/VM state at fixed data addresses** (kmemzones `uma_zone_t` slots, `v_free_reserved`) | no R/W by itself; converts imo_grow's "fire conditions" from guesswork into a *read-and-verify* oracle | any read primitive (incl. F12-class leaks are **not** enough — needs a read) | — | with the rwpair, read `0x82e3c470` (256-zone) / `0x83775f14` before arming the starve |
| 4 | **~3 000 writable kernel text-pointers in RW data** (147 `cdevsw`, `socketops` `0x81cf9ce8`, inet6 `protosw` `0x827939c0`, …) | data-only control flow hijack | needs §1 R/W first | deterministic, but **every** one of these slots holds a *CFI thunk*, so an arbitrary target will trip CFI | prefer §2 (`sv_table`) over fn-ptr overwrite |
| 5 | F12 (RTM_GET stack over-read) | **read-only, KASLR slide + stack/heap pointers** | WebKit sandbox | deterministic | unchanged; it is the slide source for §1, nothing more |
| 6 | F2 socket-partner UAF / F6+F7 dce races | potentially a `socket`-zone (0x568) UAF — strictly better object if it ever lands | sandbox | **races**, panic on loss | not a shortcut; §1 is non-racy |
| 7 | F1 blockpool stale mapping | DMEM/GPU physical aliasing, *not* kernel-heap | sandbox | race + GPU | explicitly **not** a route to the rwpair |

**Answer to the brief's question 3:** yes — exactly one of the known bugs, `im6o_grow`/`imo_grow`,
reaches arbitrary kernel R/W with **no fd-table reclaim and no stale GPU PTE**, and the new 14.00
facts make it *shorter* than the current plan: the dangling block and `struct ip6_pktopts` are in the
**same 256-byte malloc zone**, so the double-free converts straight into the pktopts master/slave
R/W. The imo_grow write-up's step 2 ("GPU-DMA num fixup") and step 6 ("GPU-DMA reclaim edit") are
**not needed** — see §4.

---

## 1. Dump layout (and a correction to the sidecar)

**The `.info` sidecar is mis-labelled and the file has an 8-byte prefix.** `kdump.c` sends a 40-byte
header `{magic[8], fw, pad, base, text, span}`; `recv_kdump.py` unpacks only 32 bytes as
`{magic, fw, pad, text_base, span}`. So:

- `.info text_base=0xffffffffe04c0000` is really **`data_base`** (slid). **[V]**
- `.info span=0xffffffffdf7e0000` is really **`text_base`** (slid). **[V]**
- the remaining 8 header bytes (`0x3200000` = the real span) were written into the file, so the
  payload starts at **file offset 8**. **[V]** (first 8 bytes of the file are `00 00 20 03 …`)

| fact | value | tag |
|---|---|---|
| firmware | `0x14000039` | [V] |
| slid text base (this boot) | `0xffffffffdf7e0000` | [V] |
| slid data base | `0xffffffffe04c0000` = text + `0xce0000` | [V] |
| **KASLR slide** | **`0x5f5d0000`** | **[V]** — two independent proofs: 6 572 self-referential `TAILQ` heads (`*(V+8)==V`) all give delta `0x5f5d0000`; and 4 000 sampled `R_X86_64_RELATIVE` entries satisfy `live_word == r_addend + 0x5f5d0000` |
| unslid coverage | `0xffffffff80ef0000` … `0xffffffff840f0000` (0x3200000 = 50 MB) | [V] |
| **file offset formula** | `off = 8 + (unslid_VA − 0xffffffff80ef0000)` | [V] |
| what it contains | the whole RO-data PT_LOAD (`0x80ef0000`+`0xda5000`), the whole RW PT_LOAD (`0x81c95000`, memsz `0x23dd040`, ends `0x84072040`) **and** ~0x7e000 beyond it | [V] |
| first `0x19a760` bytes of data | `.rela.dyn`: **70 052** `R_X86_64_RELATIVE` entries at `0x80ef0030`…`0x8108a790` — a complete map of every relocated pointer slot in 14.00 | [V] |

### 14.00 vs 14.22 divergence (measured, not assumed)

Comparing the two relocation tables slot-for-slot (14.00 from the dump, 14.22 from `kernel.elf`'s
`DT_RELA`):

| region | slots at identical VA | shifted | verdict |
|---|---|---|---|
| RW file-backed `0x81c95000`–`0x82f71c28` | **41 272** | **0** | **layout 100 % identical** [V] |
| BSS `0x82f71c28`–`0x84072040` | 15 077 | 246/258 only past `0x84073b20` (i.e. past 14.22's image end) | identical inside 14.22's extent [V] |
| RO data `0x80ef0000`–`0x81c95000` | 9 201 | 4 256 each way | **shifts; do not reuse 14.22 RO-data addresses** [V] (e.g. `sysent` is at 14.22−`0x120`) |

Independent corroboration: all **147** named `struct cdevsw` are at byte-identical VAs in both
versions, as are all **462** `struct malloc_type`, `inet6domain`, the inet6 `protosw` array and every
`uma_zone_t` global in §3. **[V]**

> **⚠ correction to `RELIABILITY-nonracy-kernel-rw.md`** ("`.text` byte-identical to 14.00"). It is
> **not**. Of 6 703 data slots that hold a text pointer in both versions, only a minority match;
> the most common deltas are `+0x750`, `−0x810`, `−0x50`, `+0x2a70`. Per-region 14.00−14.22 deltas
> measured from those pairs: `0x8045xxxx` 0, `0x80460000`-block `+0x750`, `0x80470000`-block
> (CFI thunks) `−0x810`, `0x806dxxxx` `−0x5d0`, `0x807xxxxx` `−0x790`, `0x808dxxxx` `−0x12b0`,
> `0x809exxxx` `−0x1a00`, `0x80cexxxx` `−0x2590`, `0x80ecxxxx` `−0x3750`. **[V]**
> Cross-check with `kstuff-ng/.../14_00.h` (offsets are relative to the kdata anchor `0x80ef0000`):
> `malloc` 14.22 `0x80e34bd0` → 14.00 `0x80e314c0` (`−0x3710`), `sceSblServiceMailbox` 14.22
> `0x807ad6a0` → 14.00 `0x807acf10` (`−0x790`) — both land inside the measured per-region deltas. **[V]**
> Consequence: **data addresses from 14.22 transfer to 14.00 (≥`0x81c95000`); text addresses do not.**
> Functions reached only through a thunk cannot be resolved for 14.00 from this dump (we have the
> thunk slot, not the thunk body). `ip6_setpktopt` (14.22 `0x80841030`) is in the `−0x790 … −0x12b0`
> band, i.e. 14.00 ≈ `0x8083fd80 … 0x808408a0` **[I]** — do not hardcode it.

---

## 2. Offsets table (14.00)

`slid` column = this capture only (`+0x5f5d0000`); recompute per boot.

| object | unslid 14.00 | slid (capture) | seg | evidence |
|---|---|---|---|---|
| `sysent` (native) | `0xffffffff810aa830` | `0xffffffffe067a830` | **RO** | [V] dump: 0x30 stride, `narg` matches `exit/fork/read/write/open/close/wait4/link`, `sy_call` = thunks `0x8047xxxx`; also `sysentvec.sv_table` |
| `sysent` (PS4 compat) | `0xffffffff810a1fa0` | `0xffffffffe0671fa0` | RO | [D] kstuff 14_00.h + same shape in dump |
| `sysentvec` (native) | `0xffffffff81cdddb8` | `0xffffffffe12addb8` | **RW** | [V] `sv_size=0x2df`(735) at +0x00, `sv_table`→`0x810aa830` at +0x08 |
| `sysentvec` (PS4) | `0xffffffff81cddf48` | — | RW | [D] kstuff |
| `syscallnames[]` native, **701** entries | `0xffffffff8278c280` | `0xffffffffe1d5c280` | RW | [V] `[0]="syscall" [1]="exit" … [97]="socket"`, tail `apr_submit` |
| `syscallnames[]` PS4, 677 entries | `0xffffffff82e2f7c0` | — | RW | [V] tail `…blockpool_move, virtual_query_all, reserve_2mb_page, cpumode_yield` |
| `kmemzones[]` (48-B stride) | `0xffffffff82e3c390` | `0xffffffffe240c390` | RW | [V] names `16 … 65536`, `kz_size` = itemsize−2 |
| ↳ **256-zone `uma_zone_t` slot** | **`0xffffffff82e3c470`** | `0xffffffffe240c470` | RW | [V] live value `0xffffb8745ffe6340` |
| ↳ 512 / 1024 / 2048 zone slots | `0x82e3c4a0` / `0x82e3c4d0` / `0x82e3c500` | — | RW | [V] live `0xffffb8745ffe6920` / `…51a0` / `…74e0` (entry base + 0x20, entry stride 0x30) |
| `kmemsize[]` (size→index) | `0xffffffff8400b460` | `0xffffffffe35db460` | BSS | [V] referenced by `malloc` |
| `kmem_zmax` | `0xffffffff82e3c8f0` = `0x10000` | — | RW | [V] |
| `vm_cnt.v_free_reserved` | `0xffffffff83775f14` = **`0xce`** (206 pg) | `0xffffffffe2d45f14` | BSS | [V] the imo_grow doc's address holds a sane live value on 14.00 |
| `allproc` | `0xffffffff837c9ea0` | `0xffffffffe2d99ea0` | BSS | [V] `lh_first=0xffffb87833f0d9e0` (live proc) |
| `proc0.p_comm` ("kernel") | `0xffffffff837c94fc` | — | BSS | [V] preceded by `p_magic=0xbeefface` at `0x837c94f4` |
| `kernel_pmap_store` | `0xffffffff83d89018` | `0xffffffffe3359018` | BSS | [D] `pm_pml4=0xffffb87423664000`, `pm_cr3=0x23664000`, pv-chunk TAILQ, `pm_active=0xffffffffffff0001` |
| `idt` / `gdt_array` / `tss_array` / `pcpu_array` | `0x83df4300` / `0x83df5600` / `0x83df7000` / `0x83e08f80` | — | BSS | [V] descriptor bytes verified in-dump (kstuff-named) |
| `cdevsw` magic `0x17122009` | 152 structs, **147 named** | — | RW `0x81cd2638`…`0x82e4a000` | [V] e.g. `dce 0x82434d90`, `hid 0x82435630`, `gc 0x824454b0`, `dmem 0x81cf7850`, `bt 0x82783310`, `zlib 0x82786c70`, `npdrm 0x82797570`, `sbl_srv 0x81d26d28` |
| ↳ `d_ioctl` thunks (14.00) | dce `0x80473ef0`, hid `0x80473f00`, gc `0x80473fb0`, dmem `0x80473db8`, bt `0x80474050`, zlib `0x80474078` | — | — | [V] = 14.22 value **+0x360** for 131/147 devices |
| `inet6domain` | `0xffffffff82794140` | — | RW | [V] `dom_family=0x1c`, `dom_name="internet6"` |
| `inet6sw` (protosw array) | `0xffffffff827939c0` | — | **RW** | [V] 0x70 stride, `pr_domain`→`0x82794140`; all handler slots are thunks |
| `inetdomain` | `0xffffffff82e38160` | — | RW | [V] |
| `socketops` (`struct fileops`) | `0xffffffff81cf9ce8` | — | **RW** | [V] 14.22 `sys_socket`→`finit(…, r8=0x81cf9ce8)`; 13 live thunks read from the 14.00 dump |
| `M_IP6OPT` (`malloc_type`, ="M_something" in kstuff) | `0xffffffff8242db90` | — | RW | [V] `ks_shortdesc="ip6opt"`, magic `0x3454f8e9` |
| `M_IP6_MOPTS` / `M_IP6_MFILTER` | `0xffffffff8278f850` / `0xffffffff8278f830` | — | RW | [V] used by `im6o_grow` |
| malloc_type magic (Sony) | `0x3454f8e9`, **462** types in-dump | — | — | [V] |
| sysctl OIDs (name+arg1+descr) | **671** recovered, e.g. `kmem_size` oid `0x82e3c638` → var `0x8401b478` | — | RW | [V] struct is 80 B: `parent, link, {num,kind}, arg1, arg2, name, handler, fmt, refcnt, descr` |

Note on `kmemzones`: each zone occupies **48 bytes** = `{u64 kz_size(=itemsize−2), char* name, char* name_dbg, u64 1, uma_zone_t kz_zone, u64 0}`; the zone pointer is at **entry+0x20**.
`0xd0` (208) > `0xfe`? no → `0xd0` ≤ `kz_size(256 entry)=0xfe` and > `kz_size(128)=0x7e` ⇒ **256 zone**. **[V]**

### Live `uma_zone_t` globals (address = stable kernel data VA; value = this boot)

| zone | item size | global (unslid) | live value |
|---|---|---|---|
| `socket` | `0x568` | `0xffffffff837b0af8` | `0xffffb8745ff64000` |
| `pipe` | `0x238` | `0xffffffff83cb02f0` | `0xffffb8745ff68bc0` |
| `Files` (`struct file`) | `0x68` | `0xffffffff83bc1e90` | `0xffffb8745ffe2f00` |
| `filedesc0` | `0x468` | `0xffffffff83bc1eb0` | `0xffffb8745ffe0000` |
| `PROC` | — | `0xffffffff837c9e50` | `0xffffb8745ffb1d60` |
| `VNODE` | `0x1d8` | `0xffffffff837ca240` | `0xffffb8745ff82340` |
| `unpcb` | `0xf0` | `0xffffffff83de4a50` | `0xffffb8745ff66f00` |
| `udpcb` | `0x40` | `0xffffffff83e32e78` | `0xffffb8745ff64bc0` |
| `udpp2pcb` (Sony) | `0x20` | `0xffffffff83e2f358` | `0xffffb8745ff5b4e0` |
| `tcpcb` | `0x458` | `0xffffffff83f015b8` | `0xffffb8745ff61780` |
| `mbuf` / `mbuf_cluster` | `0x100` / `0x800` | `0xffffffff83735020` / `…018` | `0xffffb8745ffb0000` / `…b34e0` |
| `rtentry` | `0xd0` | `0xffffffff83734818` | `0xffffb8745ff58bc0` |
| `KNOTE` | `0x80` | `0xffffffff830a92d8` | `0xffffb8745ff66340` |
| AIO* (`AIO/AIOCB/AIOL/AIOP/AIOLIO`) | — | `0xffffffff83f913f8`… | **`0`** — AIO zones were **not yet created** at capture [V] |

(zone names/sizes from the 115 `uma_zcreate` call sites in 14.22 text; the *globals* are data VAs and
therefore valid on 14.00; the *values* are read out of the 14.00 dump. **[V]/[D]**)

---

## 3. Writable function-pointer surface (data-only write targets)

- RW PT_LOAD starts at `0xffffffff81c95000`. **`sysent` (`0x810aa830`) is below it** → in the
  R-only data segment; a data-only write cannot patch syscall entries. **[V]** (that the R-only
  segment is really write-protected at runtime is [I] — it is only "R" in the program header.)
- Scan of `0x81c95000…0x840f0000` for runs of ≥6 consecutive kernel-text pointers: **287 tables,
  2 959 pointers**. Largest: `0x82e2e8d0` (68), `0x83e36960` (48), `0x81d19710` (29), `0x8278de80`
  (26), `0x83be2118` (26), `0x81cc45d0` (24). **[V]**
- Named ones worth knowing: 147 × `cdevsw` (`d_open/d_ioctl/...`), `socketops` `0x81cf9ce8`,
  `inet6sw` `0x827939c0`. **[V]**
- **Every** such slot currently holds an 8-byte `jmp rel32; int3·3` **CFI thunk** in `0x8046xxxx–
  0x8047xxxx` (confirmed for cdevsw, protosw, socketops, sysent). Overwriting one with a non-thunk
  target has to survive the kernel's CFI check at the call site. **[V] for the thunk fact, [I] for
  the enforcement consequence.**
- **Better than all of them: `sysentvec.sv_table` at `0xffffffff81cdddb8+0x08`** (RW, points into
  the RO segment). One 8-byte write moves the entire syscall dispatch table into memory you own,
  with no CFI edge involved (the dispatcher reads `sv_table[num].sy_call`, which must still be a
  valid CFI thunk — so forge entries that reuse *existing* thunks, or pair this with the usual
  `cr0.WP`/pmap work only if you need brand-new code). **[V] for the layout, [D] for the use.**

---

## 4. Shortest deterministic path to arbitrary kernel R/W (no fd-table lottery, no GPU PTE)

### The new fact that collapses the chain

| allocation | size | zone | source |
|---|---|---|---|
| `struct ip6_pktopts` | **`0xd0` (208)** | **256** | [V] 14.22 `0x80841069` and `0x80841607`: `mov edi,0xd0; lea rsi,[M_IP6OPT]; call malloc` |
| `im6o_membership` before the grow (31 slots) | `8*31 = 248` | **256** | [V] `im6o_grow` computes `8*(2*max+1)`; the *old* block is the 248-byte one |
| generic IPv6 option buffer (HOPOPTS/DSTOPTS/RTHDR) | **user-chosen length**, contents **copied verbatim** | 256 if 129…254 | [V] 14.22 `0x80841f64`: `malloc(len, M_IP6OPT, M_NOWAIT)` → store into `pktopts+0x60/+0x68` → `bcopy(user, buf, len)` at `0x80841fe6` |

⇒ the dangling chunk, the victim object and the controlled-content spray object **all live in the
same 256-byte UMA bucket**, whose live `uma_zone_t` is readable at a fixed address (`0x82e3c470`).

### `im6o_grow` re-read (14.22 `0xffffffff80b10f80`, IPv4 twin `0x80b1fb30`) **[V]**

```
max = *(u16*)(im6o+0x0c);          if (max > 0x7ff) return ENOMEM;
newmax = 2*max + 1;
p1 = realloc(*(im6o+0x10), 8*newmax,  M_IP6_MOPTS,   M_NOWAIT);   // 0x80b10fd6
p2 = realloc(*(im6o+0x18), 24*newmax, M_IP6_MFILTER, M_NOWAIT);   // 0x80b10ff2
if (p1 && p2) { init new mfilters; im6o->max=newmax; im6o->mem=p1; im6o->mfil=p2; return 0; }
if (p1) free(p1, M_IP6_MOPTS);     // 0x80b11075   <-- frees the NEW block
if (p2) free(p2, M_IP6_MFILTER);   // 0x80b11089
return 0x3b /*ENOMEM*/;            // 0x80b1108e   caller does NOT roll back
```

`realloc` on a growing move already freed the **old** block; the error path then frees the **new**
one. `im6o->im6o_membership` (+0x10) was never updated, so it still points at the **old, freed
248-byte block in the 256 zone**. Exactly one dangling pointer; `im6o_mfilters` (+0x18) is untouched
when it is realloc #2 that fails. **[V]**

### The chain (all `socket`/`setsockopt`/`getsockopt`, no GPU, no fd table, no race)

1. **Slide** — F12 `RTM_GET` over-read (already working, read-only). **[D]**
2. **Fire** `im6o_grow` partial failure on socket `S_imo` → `D` = freed 256-zone chunk, still
   pointed to by `im6o_membership`.
3. **Reclaim `D` as a victim pktopts**: on a fresh UDP6 socket `A`, `setsockopt(A, IPPROTO_IPV6,
   IPV6_PKTINFO, …)` → `ip6_pcbopts` → `malloc(0xd0, M_IP6OPT)` → lands on `D` (same zone, LIFO,
   core-pinned). `A->in6p_outputopts == D`. **[D]**
4. **Free `D` a second time, legitimately**: destroy the `im6o` (`IPV6_MULTICAST_IF`-reset / close
   `S_imo`) → `ip6_freemoptions` frees `im6o_membership` = `D`, while `A` still points at it →
   `A`'s pktopts is now a free chunk. **[D]**
5. **Reclaim `D` with controlled bytes**: `setsockopt(B, IPPROTO_IPV6, IPV6_RTHDR|IPV6_DSTOPTS,
   buf, len)` with `129 ≤ len ≤ 254` (RTHDR: `len = 8*(ip6r_len+1)`, `ip6r_len` even ⇒ 0x90…0xf0) →
   `malloc(len, M_IP6OPT)` + verbatim `bcopy` ⇒ we own every byte of `D`, in particular
   `D+0x10 = ip6po_pktinfo = TARGET`. **[V] for the alloc/copy shape, [D] for the landing**
6. **Steady state** (the existing `RELIABILITY-nonracy-kernel-rw.md` §5 primitive, unchanged):
   `getsockopt(A, IPV6_PKTINFO=46)` = 20-byte read @TARGET; `setsockopt(A, IPV6_2292PKTINFO=19)` =
   16 controlled bytes + 4 ifindex bytes written @TARGET. Re-aim by re-spraying `B`'s option
   buffer, or install the classic master/slave pair so re-aiming is one `setsockopt`.
7. Finish: `p_ucred` cap-62 / uid-0 writes, or §2 (`sv_table`) for kstuff-style syscall patching.

**What this removes vs. the current chain:** the fd-table donor-page reclaim (12 % lottery) and the
stale-GPU-PTE write window — *both*. The surviving non-determinism is only the imo_grow trigger's
memory-starvation precondition (unchanged by this dump, see `finding-imo_grow-double-free.md`); the
reclaim steps 3/5 are ordinary same-zone UMA LIFO.

**Also removed from the imo_grow write-up:** its step 2 (GPU-DMA fix-up of `im6o_num`) and step 6
(GPU-DMA edit of the reclaim object). Step 5 above writes those bytes through `setsockopt`, because
the reclaiming object *is* the attacker's buffer. The write-up's own §"swarm-3" note that the flat
GPU write is unreliable therefore no longer blocks anything. **[D]**

### Why the others do not get there

- **F12** — read-only (stack over-read). Gives the slide needed in step 1; cannot free or write. **[D]**
- **F1 blockpool** — the block is 64 KiB of **DMEM** returned to the blockpool free list and dual-mapped
  into the GPU VM, not a kernel-heap chunk; there is no UMA zone to reclaim with a pktopts. It is the
  GPU-PTE path we are trying to leave. **[D]**
- **F2 socket-partner** — would be strictly better (`socket` zone `0x568`, no `UMA_ZONE_NOFREE`), but
  it is a race between a load and `partner_mtx`; a lost race panics retail. Not a determinism win. **[D]**
- **F6/F7 dce** — races as well, and gated per `finding6`/`finding7`. **[D]**

---

## 5. Checks a reader can redo

```python
# dump mapping
off = 8 + (unslid - 0xffffffff80ef0000)          # unslid in [0x80ef0000, 0x840f0000)
slid = unslid + 0x5f5d0000                       # this capture only
```
- cdevsw: scan for `0x17122009`, name = `*(cdevsw+8)`, 147 named, VAs equal 14.22's.
- malloc types: scan for qword `0x3454f8e9`; `ks_shortdesc` at `+0x08` of the magic.
- sysent: `0x810aa830`, stride 0x30, `sy_narg` at +0, thunk at +8.
- slide: any `V` with `*(V+8)==V` (6 572 of them) ⇒ `*(V+8) − V = 0x5f5d0000`.

## 6. Not found / out of scope here

- `uma_keg`/`uma_zone` bodies are heap objects (`0xffffb874…`) — the dump has only the pointers to
  them, so per-zone free-list state cannot be read offline. The fixed *slots* in §2 are the way in
  once a read primitive exists. **[V]**
- `inpcb` zones (`in_pcbinfo.ipi_zone`) are created through a helper that takes the name in a
  register; they do not appear in the `uma_zcreate` name sweep. Not needed for §4. **[V]**
- No 14.00 `.text`: thunk *slots* are known exactly, thunk *targets* are not. Do not port 14.22
  function addresses to 14.00 without the §1 delta table. **[V]**
