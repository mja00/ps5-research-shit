# GET_REG DECODED — the sanctioned door to the A53's debug state
**Date:** 2026-11-17 · **FW:** 13.60 retail · **Status:** format cracked (v6), inventory walk pending (v7)
**Companion:** `TEST_LOG_13.60_EN.md` §S6.2–S6.3 (the full run-by-run saga)

---

## 1. WHY THIS COMMAND MATTERS

The debug gate = an **address check inside the A53's read handler** (proven by the
memtype sweep: the mem_type field is ignored, everything ≥ `0xC0000` refused). The
write path = closed (all 4 encodings refused). We cannot force the door.

**GET_REG (`0x01050020`) = the sanctioned command where the A53 handles its own
internal state for us.** No window check on this handler family. And its response
carries a gift: the A53's own register inventory + the Syshub register-address
list — the map of the very registers that gate G6.

## 2. THE PRODUCTION SPEC TABLE (1.00, decoded)

At VA `0x01151b0`, stride 0x20, entries `{hash, cmd, argsize, handler}` — every
handler matches the DWARF symbols:

| cmd | argsize | handler | command |
|---|---|---|---|
| `0x01010010` | 0x38 | `0x10cf7c` | GET_CONF |
| `0x01050020` | 0x28 | `0x10d264` | **GET_REG** |
| `0x01050030` | 0x28 | `0x10d39c` | GET_BACKTRACE |
| `0x01200011` | 0x48 | `0x10d50c` | ADDRESS_TRANSLATION |
| `0x01200021` | 0x30 | `0x10d644` | GET_MMU |
| `0x01200031` | 0x20 | `0x10d6a8` | GET_PMU |
| `0x01200111` | 0x20 | `0x10d8b8` | GET_SYSHUB_TLB |
| `0x01ff0001` | 0x68 | `0x10d9b4` | TEST |
| `0x01ffffff` | — | — | END marker |

**No READ_MEMORY, no WRITE in 1.00** — the `0x0104xxxx` family = post-1.00
(cragson's `0x01040031` write = 12.40-era, EPROTO on 13.60; `0x01040021` =
the read, accepted for any access byte — routing is by command number).

## 3. THE 13.60 RESPONSE FRAMING (the v3 discovery)

Our assumed framing was wrong. The real response:
- **Magic = ASCII `"PD5s"`** (not our `DECI5S_MAGIC = 0x7`)
- **Header = 0x44 bytes** (not our struct size)
- The result command block `{self, total, type, cmd_no}` sits at +0x44
- **Robust locate = the fix:** scan the response area for the expected result
  type u32 (`SDBGP_RESULT_OF(cmd_type)` = type | `0x02000000`); the command
  struct = 8 bytes before it. Now in the lib (works for every command).

**The precedence bug (fixed):** the exchange's type-match was
`command.type == (cmd_type & 0xffffff) | 0x02000000` — `==` binds tighter than
`|`, so "found" was true for the FIRST response command regardless of type.
The reads worked by accident. Now: strict match.

## 4. THE RESPONSE FORMAT (cracked in v6)

```
result command = {self=0x28, total=0x28+N*0x18, type=0x02050020, cmd_no=0,
                  status=1, 0, 0, 0, echo_a_echo, records_returned,
                  records[N]}
record (0x18 B) = {tag=0x10, id, marker=0, value}
```

- **echo_a (request arg +0x08) = the REQUESTED record count**
  (`0` → 0 records; `1` → 1 record — live-confirmed)
- **cmd+36 = the RETURNED record count**
- **The handler IGNORES our id array entirely** (plain and `0xff01`-tagged both)
  — it walks ITS OWN inventory: first entry = **id `0x27`, value
  `0xffffffffffffffff`** (-1 = invalid/unreadable)
- The response text (what the lib copies) starts at cmd+0x18; the records
  begin at text+16 (= cmd+40)

## 5. WHAT THE RESPONSE TAUGHT US (the v3 dump, byte-exact)

- **The register-id inventory:** `0x12..0x1e` tagged `0xff0100xx`
- **The Syshub register-address list** (the `0x3f03xxxx` family, the same one
  the coredump builder embeds):
  `0x3f03c201, 0x3f03c208, 0x3f03c212, 0x3f03da11, 0x3f03da10, 0x3f03c200,
  0x3f03c290, 0x3f03c300, 0x3f03f200, 0x3f03f290, 0x3f03f300`
- Additional command blocks for GET_BACKTRACE (`0x01050030`) and GET_MMU
  (`0x01200021`) ride in the same buffer.

**Interpretation:** the GET_REG response = the debug subsystem's self-description:
its register inventory, the Syshub register addresses it manages, and its sibling
commands. The Syshub addresses = the routing-register map that gates G6 — read
through the sanctioned door, no window involved.

## 6. THE LIB (what exists now)

- `a53_get_reg_slots(ctx, ids, count, dst, max, &out)` — plain ids
- `a53_get_reg_slots_ex(ctx, ids, count, id_tag, echo_a, echo_b, dst, max, &out)`
  — full control (the tag and echoes are IGNORED by the handler today, kept for
  the format evolution)
- The exchange: scan-locate + strict type + full debug dumps on both failure
  paths (`debug=1`)
- Parser rule: records begin at `text+16`, count = `records_returned` at `text+12`

## 7. OPEN (v7 pending + the follow-ups)

1. **The inventory walk (v7):** echo_a = {4, 16, 64, 256} + echo_b start-index
   probes — dump every `{id, value}` of the A53's debug inventory. The values =
   the gatekeeper's state.
2. **The -1 value semantics:** id `0x27` reads `-1` — invalid id, unreadable
   register, or the inventory cursor past the end?
3. **The modify hunt:** is there a sanctioned command that CHANGES the debug
   state (a SET_REG? the TEST command `0x01ff0001`? the GET_MMU/GET_CONF
   handlers = decodable in the 1.00 ELF for their semantics)?
4. **The Syshub register map → the read path:** once the inventory is dumped,
   cross-reference the `0x3f03xxxx` addresses against the Syshub TLB layout
   (`0x03230000`, 62 entries) — the bridge's routing state, readable via the
   door the A53 opens itself.

## 8. THE ONE-LINE MODEL

> We stopped knocking on the wall. The A53 opens its own notebooks for us —
> we just had to learn its language (`echo_a` = how many lines to read).
