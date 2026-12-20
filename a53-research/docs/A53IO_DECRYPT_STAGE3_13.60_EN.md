# A53IO XTS Decrypt (Stage 3) — Firmware 13.60

Companion to `DEVKIT_GATE_AND_A53MM_NOLOCK_ANALYSIS_13.60_EN.md`. Documents the A53IO crypto path used by the payload after the patch set. All offsets verified statically in the Ghidra project `secret` / `kernel_13.60.elf`.

## Key finding

`a53io_decrypt_block_submit` is **kernel-internal and ring-0 callable** — the 0x21 request never crosses a user ABI. The payload calls it directly; no request-struct construction is needed (the function builds it, bounce-buffers, enqueues, and returns a handle). There are **zero privilege-owner checks** anywhere on this path (audited across all 81 references of the a53mm owner global).

## Ring-0 call targets (VA − `0xffffffff80200000`)

| Helper | VA | File offset | Notes |
|---|---|---|---|
| `a53io_decrypt_block_submit` | `0xffffffff8089ac30` | `0x69AC30` | submit, returns handle |
| wait/completion | `0xffffffff8089e1a0` | `0x69E1A0` | returns status code + payload value |
| XTS index acquire | `0xffffffff80da3920` | `0xBA3920` | caller passes PFS-node field `+0x474` as selector |
| XTS index release (1) | `0xffffffff805e65e0` | `0x3E65E0` | `release(1, index & 0xFFFF)` |
| XTS index release (2) | `0xffffffff805e6a20` | `0x3E6A20` | `release2(index & 0xFFFF, 2)` |

## Signatures

```c
int a53io_decrypt_block_submit(u64 src, u64 size, u64 dst,
                               struct a53io_xts_desc *desc,
                               u64 keydesc, u32 param6, u32 *out_handle);

int a53io_wait(u32 handle, u16 *out_sc, u32 *out_val);   /* wrapper over 0x69E1A0 */

int a53io_get_xts_index(u32 sel, u32 *out_index);
int a53io_put_xts_index(u32 index);                      /* two-step release */
```

## XTS descriptor (16 bytes, stack-built by the legit caller)

```c
struct a53io_xts_desc {
    uint32_t tag;        /* 0x0C — passes submit-side check (*p & 0x7B) == 8 */
    uint32_t key_index;  /* from acquire helper */
    uint64_t start_idx;  /* block start index */
};
```

Submit-side validation (from `a53io_decrypt_block_submit`): the dword pointed to by the descriptor argument must satisfy `(*p & 0x7F) == 5 || (*p & 0x7B) == 8`; tag `0x0C` matches the second condition (`0x0C & 0x7B == 8`).

## Constraints and behavior

- `src`/`dst` should be 16 KiB-aligned. If not aligned **and** `size < 0x10001`, the function transparently bounce-buffers through the A53IO pool (`FUN_ffffffff807bc0c0` alloc, `FUN_ffffffff807bc1b0` free) and copies back before completion.
- Sizes ≥ `0x10001` with unaligned addresses are rejected (`EINVAL`).
- `keydesc` (raw key mode): pointer to `{u32 flags; (pad); u64 key_ptr}`. Top two bits `0b01` → 8-byte key staging, otherwise 32 bytes (`FUN_ffffffff807bc3b0`). `0` = key comes from the XTS index table.
- Request header (built internally): type `0x21`, payload pointer, slot id, pid of the calling thread's process, curthread, cred pointer. Payload area (reference only, do not build manually): `+0x60` src_pa, `+0x68` size, `+0x70` dst_pa, `+0x78` desc ptr, `+0x80` keydesc ptr, `+0x88/+0x90` bounce originals.

## Payload flow (mirrors `ppfs_a53io_decrypt_test`, `0xffffffff80da3be0`)

```
1. key_index = a53io_get_xts_index(sel, &key_index)
2. desc = { tag: 0x0C, key_index, start_idx }
3. rc = a53io_decrypt_block_submit(src, size, dst, &desc, 0, 0, &handle)
4. rc = a53io_wait(handle, &sc, &val)          /* sc == 0 -> success */
5. a53io_put_xts_index(key_index)              /* always, even on failure */
```

Implemented in `src/main.c` as: `a53io_get_xts_index`, `a53io_decrypt_block`, `a53io_wait`, `a53io_put_xts_index`, and the combined `a53io_decrypt_run(src, size, dst, sel, start_idx, &sc, &val)`.

## Full chain (stages 1→3)

```
kernel patches (4 sites, src/main.c apply_nolock_patches)
  → mp4_device_open patched path (device opens on any HW type)
  → DevPFS: 0x2048bd01 build → 0x2080b068 push (run_devpfs_stage)
  → a53io_decrypt_run (type 0x21) — no a53mm owner, no gate, no lock
```

## Evidence limits

- Static analysis only; behavior on hardware unverified until first run.
- `param6` observed as `0` in the only audited call site; semantics unconfirmed.
- Bounce-pool exhaustion behavior under concurrent submitters not audited.
