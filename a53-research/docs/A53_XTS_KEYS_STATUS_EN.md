# SONY KEYS / XTS — STATUS (the one-page key story)
**Date:** 2026-11-17 · **FW:** 13.60 retail · **For:** the team's "what happened to the Sony keys" question

---

## 1. THE DIRECT ANSWER

**The XTS keys are NOT in any memory we captured — proven twice.** Exhaustive scans
(SRAM 768 KB + all 238 MB DRAM dumps, AES-128 AND AES-256, both byte orders, full
schedule-relation verification): **zero key schedules found.** The keys live in the
ZCN crypto engine's **hardware KMB slots** (Key Material Blocks) — not extractable by
memory reads. The A53's memory also never shows them at rest.

**BUT the XTS DECRYPT path is already ours — we don't need to steal the key.**

## 2. WHAT WE DECODED (the XTS machinery)

| Piece | Where | Gate |
|---|---|---|
| `a53io_decrypt_block_submit` (type `0x21` = XTS) | `0xffffffff8089ac30` | **kernel-internal, ring-0 callable, ZERO owner checks** (audited: 81 refs) |
| wait/completion | `0xffffffff8089e1a0` | same |
| XTS index acquire / release | `0xffffffff80da3920` / `0x805e65e0`/`0x805e6a20` | same |
| XTS descriptor | `{tag 0x0C, key_index, start_idx}` (16 B) | submit-side check `(*p & 0x7B) == 8` passes |
| The legit reference flow | `ppfs_a53io_decrypt_test` `0xffffffff80da3be0` | mirrors our payload flow |

Full doc: `A53IO_DECRYPT_STAGE3_13.60_EN.md` (FR/FA versions exist).

**Consequence — the console IS the decryption oracle:** the patched system decrypts
XTS blocks for us on demand (Route B in the FPKG doc): hook
`ppfs_a53io_decrypt_test` (the decrypted-output buffer passing through) with kernel
RW, drain the buffers while the system reads the game. No key needed.

## 3. WHERE THE KEYS ACTUALLY ARE (the ZCN engine)

The ZCN crypto engine (MMIO base `0x022E0000`, 19 virtual queues) runs:
**AES-XTS (disk encryption) + SHA-256 (integrity — despite "SHA-3" in the source
names, finding S-18) + CMAC + ZLIB**, fed by IDMA/ODMA engines.

- **Key storage = hardware KMB slots** (Key Material Blocks). The slot interface
  exists in the firmware (DWARF-confirmed class `A53::ZCN::*`); readback from memory
  does not show key material — the slots are the design's answer to exactly our scans.
- The high-entropy masses in our dumps (60 MB pagetable2nd, 2.7 MB mmprivate, 320 KB
  mmdriverparam) are **AES-class ciphertext or scrub** — NOT key stores (verified:
  no schedules, no keystream reuse, no short-key XOR signature).

## 4. THE ROUTES TO THE KEYS (ranked)

1. **The oracle (no key needed)** — `a53io_decrypt_run` (XTS acquire → submit →
   wait → release) is callable from any payload. For a re-encrypted fake package,
   the question is which `key_index` the system accepts — that is the PFS-node
   field `+0x474` selector. **This is the PS5-FPKG-specific unknown, not key extraction.**
2. **S-15 + S-17 (the key-slot channel)** — ZCN command **bit 26 overrides the PASID
   field** (HIGH finding): kernel-PASID commands reach the crypto pipeline. Combined
   with **KMB enumeration** (illegal-access errors are recoverable → slot-by-slot
   probing), this opens a **chosen-plaintext channel to the key slots** — probe what
   each KMB slot decrypts without ever needing the schedule in memory.
   Full doc: `A53_SECURITY_FINDINGS_EN.md` S-15/S-17.
3. **Capture-during-use** — if the firmware ever expands a key into a stack/heap
   schedule per op, a burst SDBGP dump of the SRAM crypto-driver window during an
   active A53IO-decrypt loop catches it transiently. One payload slot, cheap. (Our
   dumps were quiescent snapshots — this is the one state we never sampled.)
4. **Not viable:** memory keyfind (proven negative ×2), entropy analysis (no keys in
   the blobs), dumping the G6 ciphertext (encrypted-at-rest for the x86 path).

## 5. WHAT THIS MEANS FOR THE FPKG GOAL

- **We never needed the console's keys** — we need the system to accept OUR keys
  (re-encrypted fake package) or to decrypt through the oracle (Route B).
- The XTS machinery being owner-gate-free means **Stage 3 of the decrypt chain is
  fully unlocked**; the open nodes are Node 1/2 (package validation / DevPFS
  metadata acceptance) and Node 5 (SELF launch).
- The key-slot channel (S-15/S-17) matters for the PC-emulation branch (extracting
  title keys for a decrypted dump) — secondary to the native-FPKG goal.

## 6. DOC MAP (where each piece lives)

| Topic | Doc |
|---|---|
| The XTS decrypt machinery (stage 3, signatures, flow) | `A53IO_DECRYPT_STAGE3_13.60_EN.md` |
| Key scans negative + region identities | `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` §2, §6 |
| ZCN engine architecture + KMB storage | same doc §8 + `A53_ZCN_CRYPTO_ENGINE_EN.md` |
| S-15 PASID bypass, S-17 KMB enumeration, S-18 SHA-256 | `A53_SECURITY_FINDINGS_EN.md` |
| The oracle route in the FPKG plan (Route B) | `PS5_FPKG_CRITICAL_PATH_13.60_EN.md` §3 |
| The tested-and-dead key paths | `A53_PROVEN_TOOLKIT_BASE_EN.md` §6 |
