# GET_CONF DECODED — the A53's mm4p config through the sanctioned door
**Date:** 2026-11-17 · **FW:** 13.60 retail · **Source:** a53_spec1 run, Part 1 (`/data/a53-spec1-conf.bin`)
**Companion:** `TEST_LOG_13.60_EN.md` §S6.4

---

## 1. WHAT IT IS

`GET_CONF (0x01010010)` — the largest argsize in the spec table (0x38) — returns
the A53's **live mm4p parameter block** (0x148 bytes). Every decoded field
matches the EL3 boot log. **The window policy is in this config, in the clear.**

## 2. THE DECODED CONFIG (the first 0x148 bytes)

| Offset | Value | Identity |
|---|---|---|
| +0x18 | `0x00031000` | **window bound 1** (fixed-code bound candidate) |
| +0x24 | `0x02010001` | the READ access encoding (the `0x01040021` pair) |
| +0x28 | `0x000b6000` | **window bound 2** — exactly where the live SRAM data ends (the diff map) |
| +0x30 | `0x0000a000` | region size/offset |
| +0x38–40 | `0xb0, 0xd0, 0xb7` | sizes/offsets |
| +0x4c | `0xfee00000` | **the MSI address** (`mm4p_msi_address`, EL3 log ✓) |
| +0x50–5c | `5a, 59, 58, 5b` | **the MSI vectors** (mm/io/loader0/loader1, EL3 log ✓) |
| +0x60 | 16 B | GUID `4519afca-fb949f4a-a4945822-64a14b45` |
| +0x7c | `"GNU\0"` | build tag |
| +0xa8 | `"cex(1.110.2):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358"` | **the A53 firmware build string** |
| +0xe8+ | `{0x18}`-header structs | sub-blocks (TBD) |

The read window `[0, 0xC0000)` decomposes into the config's segment bounds:
`0x31000` (fixed code) and `0xb6000` (data end) — matching the SRAM diff map
exactly (the live ranges end at 0xb6000; 0xb6000–0xc0000 = the tail page).

## 3. THE OTHER STRIKE-7 RESULTS

- **All 20 unknown sdbgp commands ABSENT** (`0x0105 40-f0`, `0x0106`, `0x0107`,
  `0x0108`): the 13.60 table = the 1.00 commands + the `0x0104xxxx` family
  ONLY. **No SET_REG in the table.**
- **`echo_a` = a FILTER MASK, not a count** ({1} → 1 record; {4,16,64,256} →
  0 records — the classes behind those bits are empty).
- The GET_REG block grows with the mask (total 0x1a8 @ echo_a=16); the records
  carry `-1` values in an 0x18 stride.

## 4. THE LEVERS THIS OPENS

1. **SET_CONF hunt (spec2):** the untested classes `0x0102xxxx`/`0x0103xxxx`
   (the gap between GET_CONF=0x0101 and GET_REG=0x0105). A config-SET = the
   window bounds writable through the sanctioned door.
2. **The config block location:** if the config lives inside the SRAM window,
   the bounds are directly patchable (spec2 Part 5 scans for the
   `0x31000`+`0xb6000` pattern in the SRAM).
3. **The direct GET_MMU** (spec2 Part 4): the A53's page-table state — how it
   maps G6, without any register walk.
4. **The config sections:** GET_CONF with selector args may expose G6-related
   parameters beyond the first 0x148 bytes.

## 5. THE ONE-LINE MODEL

> The A53 published its own configuration to us — bounds, MSI, vectors, build
> string. Now we hunt the pen that edits it.
