# A53 13.60 CAMPAIGN PACKAGE — COMPLETE STATE
**Signed: DrSenior** · **Date: 2026-11-17** · **FW: PS5 retail 13.60**

This package = the complete state of the A53 reverse-engineering campaign on
retail PS5 FW 13.60: every document, every source file, every payload, and
every hardware capture.

Only the English documents are kept here. The original German, French and
Farsi copies are in git history at `d2b502e`.

### Contents

| Path | What |
|---|---|
| `docs/` | 20 documents — the campaign knowledge base |
| `a53_kernel_lib/` | 79 files — the source tree: the lib, the patch engine, every payload runner, the built ELFs |
| `a53-13.60-Senior-named.elf` | the named payload ELF (3 MB) |
| `dump/` | 130 files, 239 MB — the hardware captures: the A53's page tables, its private memory, the controller records |

### The headline results (read the docs for the full story)

1. **The A53's own config decoded** (`GET_CONF`): the mm4p parameters with the
   window bounds (0x31000 / 0xb6000), the MSI address/vectors, and the build
   string `cex(1.110.2):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358`
2. **The spec table decoded** — every command + handler matched to symbols;
   no READ/WRITE in 1.00, the 0x0104xxxx family = post-1.00
3. **GET_REG format cracked** — the sanctioned door to the A53's debug state;
   the response carries the register inventory + the Syshub register-address
   list (the 0x3f03xxxx family)
4. **The mem_type field is IGNORED** — the debug gate = an address check in
   the A53's read handler
5. **The proven-dead list** — the paths that will never work again, so nobody
   wastes another night on them (see `docs/A53_PROVEN_TOOLKIT_BASE_EN.md` §6)

### The reading order

`A53_PROVEN_TOOLKIT_BASE_EN` → `TEST_LOG_13.60_EN` → `A53_GET_CONF_CONFIG_EN` →
`A53_GET_REG_DECODING_EN` → `A53_MMU_UNLOCK_PLAN_EN` → the rest.

**— DrSenior**
