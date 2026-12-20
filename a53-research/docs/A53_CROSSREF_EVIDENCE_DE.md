# A53-Tabelle der Querverweisbelege

Automatisch erstellt von `a53_crossref.py`.

## Prüfhinweis (2026-11-17)

Dieser Bericht enthält Hypothesen, die das aktuelle Skript nicht berechnet.
Insbesondere gibt `map_g6_to_host_pa()` in `a53_crossref.py` absichtlich
`None` zurück, bis die Live-Syshub-Felder und die Zuordnungsgranularität
dekodiert sind. Frühere Versionen dieses Berichts gaben eine fest kodierte
G6/Host-PA-Zuordnung als „CONFIRMED“ aus; diese Behauptung und der Generator
wurden inzwischen korrigiert. Die ×16-Regel ist durch diesen Bericht nicht
bewiesen. Der Hardwarelauf `a53_mmu0` bestätigt, dass bei der Kandidaten-Host-PA
`0x800000000` Bytes ungleich FF zurückkamen; dies beweist für sich genommen
nicht, dass diese PA ein Alias von G6/LMA `0x80000000` ist.

Die später beschriebene XOR-Operation auf Bit 19 ist eine Firmware-DMA-
Adressumwandlung in ausgewählten A53-Hilfspfaden. Dieser Bericht enthält
keinen Beleg dafür, dass sie x86-`kernel_copyout()`-Lesezugriffe umwandelt oder
DRAM-Inhalte im Ruhezustand verschleiert. Die Dateien `a53-ctrl-*` lassen sich
als strukturierte Allokationsdatensätze einlesen; ihre Beziehung zu
ausführbarem Controller-DRAM ist nicht verifiziert.

## 1. Syshub-TLB-PA-Felder (Kandidateninventar; Übersetzung unvollständig)

| TLB | Aufgezeichnetes/Kandidaten-PA-Feld | Beschreibung |
|-----|---------|-------------|
| 0x22 | 0x060000000 | SRAM-Bereich 1 |
| 0x27 | 0x0c0000000 | Zusatzbereich 1 |
| 0x28 | 0x0c0000000 | Zusatzbereich 2 |
| 0x29 | 0x0c0000000 | Zusatzbereich 3 |
| 0x30 | 0x080000000 | G6_BASE / SRAM-Hauptbereich |
| 0x31 | 0x0c0000000 | Zusatzbereich 4 |
| 0x34 | 0x880000000 | DRAM-Basis (vor Controller) |
| 0x35 | 0x884000000 | DRAM-Controllertext |
| 0x36 | 0x888000000 | DRAM +64M |
| 0x37 | 0x88c000000 | DRAM +128M |
| 0x38 | 0x890000000 | DRAM +192M |
| 0x39 | 0x894000000 | DRAM +256M |
| 0x3a | 0x898000000 | DRAM +320M |
| 0x3b | 0x89c000000 | DRAM +384M |
| 0x0d | 0x0c4000000 | Kernbereich 1 (64M) |
| 0x20 | 0x07c000000 | Kernbereich 2 (64M) |
| 0x21 | 0x03c000000 | Kernbereich 3 (64M) |
| 0x05 | inline | EL3-TLB5 (Inline-Register) |
| 0x06 | inline | EL3-TLB6 (Inline-Register) |
| 0x08 | 0x053a00000 | EL3-TLB8 (IOMMU, 2M) |

## 2. Wichtige DWARF-Abschnitte (a53_dwarf)

| Abschnitt | VA-Anfang | Größe | G6-Anfang |
|---------|----------|------|----------|
| .text.mm | 0x04c00000 | 128 | ? |
| .text.io | 0x04e0c000 | 128 | ? |
| .text.el3.loader | 0x00100000 | 85088 | 0x88000000 |
| .data.el3.loader | 0x00115000 | 6200 | 0x88015000 |
| .text.controller.dev | 0x06000000 | 432640 | 0x88400000 |
| .data.controller.dev | 0x06200000 | 1288 | 0x88600000 |

## 3. Wichtige DWARF-Symbole

| Symbol | VA | Größe | Typ | G6 | Abschnitt |
|--------|----|----|------|----|----|
| _MP4_G6_BASE | 0x80000000 | 0 | STT_NOTYPE | ? | ? |
| _MP4_EL3_PADDR_DRAM | 0x83f00000 | 0 | STT_NOTYPE | ? | ? |
| _MP4_EL3_VADDR_G6 | 0x00100000 | 0 | STT_NOTYPE | 0x88000000 | ? |
| __controller_dev_text_begin | 0x06000000 | 0 | STT_NOTYPE | 0x88400000 | .text.controller.dev |
| __controller_dev_text_end | 0x06069a00 | 0 | STT_NOTYPE | 0x88469a00 | .text.controller.dev |
| mm_controller_dram_entry | 0x06003da4 | 372 | STT_FUNC | 0x88403da4 | .text.controller.dev |
| io_controller_dram_entry | 0x06033db4 | 80 | STT_FUNC | 0x88433db4 | .text.controller.dev |
| boot_config_dram_entry | 0x0010a0a4 | 168 | STT_FUNC | 0x8800a0a4 | .text.el3.loader |
| el3_boot | 0x00108034 | 2368 | STT_FUNC | 0x88008034 | .text.el3.loader |
| syshub_init | 0x001140c0 | 216 | STT_FUNC | 0x880140c0 | .text.el3.loader |
| syshub_tlb_init_iommu | 0x00114198 | 372 | STT_FUNC | 0x88014198 | .text.el3.loader |
| syshub_init_all | 0x06068dc0 | 692 | STT_FUNC | 0x88468dc0 | .text.controller.dev |
| mmu_init_phase1 | 0x00112a84 | 452 | STT_FUNC | 0x88012a84 | .text.el3.loader |

## 4. Rekonstruierte SRAM-Segmente (a53-reconstructed.elf / 13.60)

| VAddr | PAddr | FileSz | MemSz | Perm |
|-------|-------|--------|-------|------|
| 0x04c00000 | 0x04c00000 | 110592 | 110592 | RX |
| 0x0501b000 | 0x0501b000 | 53248 | 53248 | RX |
| 0x04e28000 | 0x04e28000 | 237568 | 237568 | RX |
| 0x04862000 | 0x04862000 | 12288 | 12288 | RW |
| 0x04468000 | 0x04468000 | 4096 | 4096 | RW |
| 0x04085000 | 0x04085000 | 200704 | 200704 | RW |
| 0x046b6000 | 0x046b6000 | 40960 | 40960 | RW |

## 5. Analyse der Dumpdateien

| Datei | Host-PA | G6 (×16) | Größe | Ungleich null | Inhalt | A64-Wert | x86-Zeiger | Fehler |
|------|---------|----------|------|---------|---------|-----------|----------|-----|
| ctrl_dram_text | 0x884900000 | 0x88490000 | 143360 | 50.5% | Daten/unbekannt | 0 | 9 |  |
| io_ctrl_dram_text | 0x884400000 | 0x88440000 | 290816 | 63.8% | x86-Datensätze | 135 | 554 |  |
| mm_ctrl_dram_text | 0x884200000 | 0x88420000 | 102400 | 47.6% | x86-Datensätze | 28 | 1490 |  |
| el3-region | ? | ? | 163840 | 91.8% | A64-Code | 5214 | 0 |  |

## 6. Abgleich der Adresskette (nicht validiert)

### mm_controller_dram_entry (01.00-DWARF → mögliche Erfassung)

```
DWARF reference (FW 01.00): VA 0x06003da4, symbol mm_controller_dram_entry
ELF section: .text.controller.dev begins at VA 0x06000000 / G6 0x88400000
Candidate capture: mm_ctrl_dram_text was requested from host PA 0x884200000
Capture source: main_firmware6.c assumes a numeric ×16 relation for this extent

Nicht nachgewiesen:
  - that the 01.00 symbol/section layout matches 13.60
  - that TLB 0x35 maps the symbol's G6 address to host PA 0x884003da4
  - that the candidate capture at 0x884200000 backs the logged 13.60 VA range
  - that the contents are executable controller bytes

Die Funktion des aktuellen Skripts für G6→Host-PA ist nicht implementiert; daher ist dies eine
cross-reference checklist, not a validated address chain.
```

### Unverifizierte Hypothese: numerischer ×16-Kandidat

```
Quellmaterial und aktuelles Skript weisen keine allgemeine G6→Host-PA-
Übersetzung nach. Die ×16-Werte in der Dump-Bereichstabelle sind numerische
Kandidatenadressen, die der Erfassungspayload verwendet. `syshub_init_all` muss
bis zu den tatsächlichen Registerfeldern und der Zuordnungsgranularität
dekodiert werden, bevor sich eine Übersetzungsregel ableiten lässt.
```

### BESTÄTIGTER FEHLER: PAs der Datensegmente in main_firmware6.c

```
main_firmware6.c line 39-41 has x256 PAs (extra zero):
  mm_ctrl_dram_data: 0x884c000000 (should be 0x884c00000)
  io_ctrl_dram_data: 0x884d000000 (should be 0x884d00000)
  ctrl_dram_data:    0x884e000000 (should be 0x884e00000)
Deshalb gibt es in der Erfassung keine Dumpdateien für Datensegmente.
```

## 7. Analyse der A53-Seitentabellen-Dumps

**116 Dumpdateien** aus Allokationen: pagetable (PA 0x54000000, 64 MB) und pagetable2nd (PA 0x58000000, 192 MB).

| Datei | Allokations-PA | Einträge | Gültig | Realistisch | Poison | Sentinel | Null | Klasse |
|------|----------|---------|-------|-----------|--------|----------|------|-------|
| a53-pt-pagetable-00000000.bin | 0x054000000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-00200000.bin | 0x054200000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-00400000.bin | 0x054400000 | 262144 | 35279 | 904 | 112697 | 836 | 9244 | mostly_poison |
| a53-pt-pagetable-00600000.bin | 0x054600000 | 262144 | 45102 | 2167 | 24200 | 6759 | 47873 | real_ptes |
| a53-pt-pagetable-00800000.bin | 0x054800000 | 262144 | 44012 | 19279 | 5277 | 8414 | 135029 | real_ptes |
| a53-pt-pagetable-00a00000.bin | 0x054a00000 | 262144 | 87926 | 190 | 0 | 0 | 0 | real_ptes |
| a53-pt-pagetable-00c00000.bin | 0x054c00000 | 262144 | 80122 | 591 | 0 | 0 | 494 | real_ptes |
| a53-pt-pagetable-00e00000.bin | 0x054e00000 | 262144 | 21576 | 691 | 0 | 0 | 203 | real_ptes |
| a53-pt-pagetable-01000000.bin | 0x055000000 | 262144 | 13080 | 573 | 0 | 6978 | 188023 | real_ptes |
| a53-pt-pagetable-01200000.bin | 0x055200000 | 262144 | 7880 | 495 | 0 | 40 | 206470 | real_ptes |
| a53-pt-pagetable-01400000.bin | 0x055400000 | 262144 | 19157 | 859 | 62185 | 2788 | 113819 | real_ptes |
| a53-pt-pagetable-01600000.bin | 0x055600000 | 262144 | 4199 | 2453 | 220466 | 51 | 26771 | mostly_poison |
| a53-pt-pagetable-01800000.bin | 0x055800000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-01a00000.bin | 0x055a00000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-01c00000.bin | 0x055c00000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-01e00000.bin | 0x055e00000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-02000000.bin | 0x056000000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-02200000.bin | 0x056200000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-02400000.bin | 0x056400000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-02600000.bin | 0x056600000 | 262144 | 0 | 0 | 262144 | 0 | 0 | mostly_poison |
| a53-pt-pagetable-02800000.bin | 0x056800000 | 262144 | 38903 | 2179 | 69625 | 2514 | 34236 | real_ptes |
| a53-pt-pagetable-02a00000.bin | 0x056a00000 | 262144 | 41059 | 2391 | 24882 | 9142 | 67647 | real_ptes |
| a53-pt-pagetable-02c00000.bin | 0x056c00000 | 262144 | 33919 | 5054 | 2147 | 5893 | 135753 | real_ptes |
| a53-pt-pagetable-02e00000.bin | 0x056e00000 | 262144 | 33885 | 2724 | 0 | 23834 | 183014 | real_ptes |
| a53-pt-pagetable-03000000.bin | 0x057000000 | 262144 | 56358 | 3009 | 0 | 13110 | 149503 | real_ptes |
| a53-pt-pagetable-03200000.bin | 0x057200000 | 262144 | 63363 | 2953 | 0 | 28691 | 119972 | real_ptes |
| a53-pt-pagetable-03400000.bin | 0x057400000 | 262144 | 130563 | 0 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable-03600000.bin | 0x057600000 | 262144 | 130557 | 0 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable-03800000.bin | 0x057800000 | 262144 | 130503 | 0 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable-03a00000.bin | 0x057a00000 | 262144 | 112030 | 0 | 0 | 0 | 36864 | encrypted_or_random |
| a53-pt-pagetable-03c00000.bin | 0x057c00000 | 262144 | 12368 | 0 | 0 | 0 | 237056 | mostly_zero |
| a53-pt-pagetable2nd-01400000.bin | 0x059400000 | 262144 | 2015 | 266 | 0 | 0 | 257651 | mostly_zero |
| a53-pt-pagetable2nd-01600000.bin | 0x059600000 | 262144 | 3059 | 414 | 0 | 0 | 255280 | mostly_zero |
| a53-pt-pagetable2nd-01800000.bin | 0x059800000 | 262144 | 6010 | 632 | 0 | 0 | 249265 | mostly_zero |
| a53-pt-pagetable2nd-01a00000.bin | 0x059a00000 | 262144 | 8759 | 902 | 0 | 0 | 245061 | mostly_zero |
| a53-pt-pagetable2nd-01c00000.bin | 0x059c00000 | 262144 | 1475 | 257 | 0 | 0 | 258745 | mostly_zero |
| a53-pt-pagetable2nd-01e00000.bin | 0x059e00000 | 262144 | 800 | 132 | 0 | 0 | 260534 | mostly_zero |
| a53-pt-pagetable2nd-02000000.bin | 0x05a000000 | 262144 | 1110 | 141 | 0 | 0 | 259620 | mostly_zero |
| a53-pt-pagetable2nd-02200000.bin | 0x05a200000 | 262144 | 125 | 15 | 0 | 0 | 261864 | mostly_zero |
| a53-pt-pagetable2nd-02400000.bin | 0x05a400000 | 262144 | 86 | 14 | 0 | 0 | 262000 | mostly_zero |
| a53-pt-pagetable2nd-02600000.bin | 0x05a600000 | 262144 | 12403 | 40 | 0 | 0 | 240904 | mostly_zero |
| a53-pt-pagetable2nd-02800000.bin | 0x05a800000 | 262144 | 9871 | 0 | 0 | 0 | 244120 | mostly_zero |
| a53-pt-pagetable2nd-02a00000.bin | 0x05aa00000 | 262144 | 21277 | 4 | 0 | 0 | 221986 | mostly_zero |
| a53-pt-pagetable2nd-02c00000.bin | 0x05ac00000 | 262144 | 19459 | 0 | 0 | 0 | 225192 | mostly_zero |
| a53-pt-pagetable2nd-02e00000.bin | 0x05ae00000 | 262144 | 12686 | 4 | 0 | 0 | 237972 | mostly_zero |
| a53-pt-pagetable2nd-03000000.bin | 0x05b000000 | 262144 | 10342 | 0 | 0 | 0 | 243756 | mostly_zero |
| a53-pt-pagetable2nd-03400000.bin | 0x05b400000 | 262144 | 131061 | 29 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-03600000.bin | 0x05b600000 | 262144 | 131083 | 41 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-03800000.bin | 0x05b800000 | 262144 | 131068 | 29 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-03a00000.bin | 0x05ba00000 | 262144 | 131076 | 30 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-03c00000.bin | 0x05bc00000 | 262144 | 131061 | 26 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-03e00000.bin | 0x05be00000 | 262144 | 131083 | 27 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-04000000.bin | 0x05c000000 | 262144 | 131076 | 36 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-04200000.bin | 0x05c200000 | 262144 | 131068 | 33 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-04400000.bin | 0x05c400000 | 262144 | 131083 | 36 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-04600000.bin | 0x05c600000 | 262144 | 131061 | 33 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-04800000.bin | 0x05c800000 | 262144 | 131076 | 34 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-04a00000.bin | 0x05ca00000 | 262144 | 131068 | 27 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-04c00000.bin | 0x05cc00000 | 262144 | 131083 | 24 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-04e00000.bin | 0x05ce00000 | 262144 | 131061 | 36 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-05000000.bin | 0x05d000000 | 262144 | 131068 | 32 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-05200000.bin | 0x05d200000 | 262144 | 131076 | 40 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-05400000.bin | 0x05d400000 | 262144 | 131061 | 41 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-05600000.bin | 0x05d600000 | 262144 | 131083 | 36 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-05800000.bin | 0x05d800000 | 262144 | 131068 | 28 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-05a00000.bin | 0x05da00000 | 262144 | 131077 | 22 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-05c00000.bin | 0x05dc00000 | 262144 | 131061 | 23 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-05e00000.bin | 0x05de00000 | 262144 | 131083 | 32 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-06000000.bin | 0x05e000000 | 262144 | 131061 | 34 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-06200000.bin | 0x05e200000 | 262144 | 131083 | 37 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-06400000.bin | 0x05e400000 | 262144 | 131068 | 42 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-06600000.bin | 0x05e600000 | 262144 | 131076 | 34 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-06800000.bin | 0x05e800000 | 262144 | 131061 | 25 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-06a00000.bin | 0x05ea00000 | 262144 | 131083 | 27 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-06c00000.bin | 0x05ec00000 | 262144 | 131068 | 27 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-06e00000.bin | 0x05ee00000 | 262144 | 131076 | 32 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-07000000.bin | 0x05f000000 | 262144 | 131083 | 34 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-07200000.bin | 0x05f200000 | 262144 | 131061 | 35 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-07400000.bin | 0x05f400000 | 262144 | 131076 | 37 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-07600000.bin | 0x05f600000 | 262144 | 131068 | 33 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-07800000.bin | 0x05f800000 | 262144 | 131083 | 33 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-07a00000.bin | 0x05fa00000 | 262144 | 131061 | 24 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-07c00000.bin | 0x05fc00000 | 262144 | 131076 | 25 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-07e00000.bin | 0x05fe00000 | 262144 | 131068 | 32 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-08000000.bin | 0x060000000 | 262144 | 131068 | 44 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-08200000.bin | 0x060200000 | 262144 | 131076 | 32 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-08400000.bin | 0x060400000 | 262144 | 131061 | 31 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-08600000.bin | 0x060600000 | 262144 | 131083 | 40 | 0 | 0 | 0 | encrypted_or_random |
| a53-pt-pagetable2nd-08800000.bin | 0x060800000 | 262144 | 0 | 0 | 0 | 262144 | 0 | all_sentinel |
| a53-pt-pagetable2nd-08a00000.bin | 0x060a00000 | 262144 | 0 | 0 | 0 | 262144 | 0 | all_sentinel |
| a53-pt-pagetable2nd-08c00000.bin | 0x060c00000 | 262144 | 31371 | 4144 | 0 | 1484 | 183976 | real_ptes |
| a53-pt-pagetable2nd-08e00000.bin | 0x060e00000 | 262144 | 12095 | 1062 | 0 | 174 | 232898 | mostly_zero |
| a53-pt-pagetable2nd-09000000.bin | 0x061000000 | 262144 | 39302 | 38027 | 0 | 6 | 167515 | real_ptes |
| a53-pt-pagetable2nd-09200000.bin | 0x061200000 | 262144 | 128793 | 96 | 0 | 0 | 1777 | encrypted_or_random |
| a53-pt-pagetable2nd-09400000.bin | 0x061400000 | 262144 | 124582 | 72 | 0 | 0 | 12187 | encrypted_or_random |
| a53-pt-pagetable2nd-09600000.bin | 0x061600000 | 262144 | 129761 | 29 | 0 | 2 | 2038 | encrypted_or_random |
| a53-pt-pagetable2nd-09800000.bin | 0x061800000 | 262144 | 127199 | 56 | 0 | 0 | 3539 | encrypted_or_random |
| a53-pt-pagetable2nd-09a00000.bin | 0x061a00000 | 262144 | 123622 | 63 | 0 | 0 | 1650 | encrypted_or_random |
| a53-pt-pagetable2nd-09c00000.bin | 0x061c00000 | 262144 | 123720 | 98 | 0 | 0 | 1588 | encrypted_or_random |
| a53-pt-pagetable2nd-09e00000.bin | 0x061e00000 | 262144 | 123311 | 55 | 0 | 0 | 2033 | encrypted_or_random |
| a53-pt-pagetable2nd-0a000000.bin | 0x062000000 | 262144 | 122439 | 128 | 0 | 2 | 2710 | real_ptes |
| a53-pt-pagetable2nd-0a200000.bin | 0x062200000 | 262144 | 30951 | 1237 | 0 | 708 | 192985 | real_ptes |
| a53-pt-pagetable2nd-0a400000.bin | 0x062400000 | 262144 | 100028 | 349 | 0 | 0 | 63701 | real_ptes |
| a53-pt-pagetable2nd-0a600000.bin | 0x062600000 | 262144 | 131388 | 78 | 0 | 1 | 2556 | encrypted_or_random |
| a53-pt-pagetable2nd-0a800000.bin | 0x062800000 | 262144 | 118774 | 1056 | 0 | 406 | 22280 | real_ptes |
| a53-pt-pagetable2nd-0aa00000.bin | 0x062a00000 | 262144 | 115651 | 2509 | 0 | 3 | 27911 | real_ptes |
| a53-pt-pagetable2nd-0ac00000.bin | 0x062c00000 | 262144 | 130133 | 32 | 0 | 0 | 2048 | encrypted_or_random |
| a53-pt-pagetable2nd-0ae00000.bin | 0x062e00000 | 262144 | 51922 | 28367 | 0 | 43 | 139484 | real_ptes |
| a53-pt-pagetable2nd-0b000000.bin | 0x063000000 | 262144 | 94724 | 396 | 0 | 3 | 67857 | real_ptes |
| a53-pt-pagetable2nd-0b200000.bin | 0x063200000 | 262144 | 116099 | 390 | 0 | 0 | 29269 | real_ptes |
| a53-pt-pagetable2nd-0b400000.bin | 0x063400000 | 262144 | 129918 | 26 | 0 | 0 | 2037 | encrypted_or_random |
| a53-pt-pagetable2nd-0b600000.bin | 0x063600000 | 262144 | 114232 | 58 | 0 | 2 | 34122 | encrypted_or_random |
| a53-pt-pagetable2nd-0b800000.bin | 0x063800000 | 262144 | 64559 | 679 | 0 | 36 | 129766 | real_ptes |
| a53-pt-pagetable2nd-0ba00000.bin | 0x063a00000 | 262144 | 44192 | 2615 | 0 | 9 | 75561 | real_ptes |
| a53-pt-pagetable2nd-0bc00000.bin | 0x063c00000 | 262144 | 124503 | 912 | 0 | 0 | 9314 | real_ptes |
| a53-pt-pagetable2nd-0be00000.bin | 0x063e00000 | 262144 | 96408 | 49 | 0 | 0 | 69142 | encrypted_or_random |

### Verteilung der PA-Bereiche (aus realistischen PTE-Einträgen)

| Bereich | Anzahl |
|--------|-------|
| low_32bit | 120361 |
| 36bit | 11680 |
| PAGE_2ND | 814 |
| MMPRIVATE | 199 |
| PAGE_TABLE | 139 |
| DRAM_PRE | 55 |
| SRAM_MM | 13 |
| SRAM_DATA_1 | 4 |
| SRAM_IO | 3 |
| SYSHUB_REGS | 1 |

### Einträge mit Zeigern auf bekannte A53-Bereiche

| PT-Datei | Offset | Roheintrag | Extrahierte PA | Bereich |
|---------|--------|-----------|------------|--------|
| a53-pt-pagetable-00800000.bin | 0x001508 | 0x0000000006bdf9ff | 0x000006bdf000 | MMPRIVATE |
| a53-pt-pagetable-01000000.bin | 0x0314b8 | 0x0000000060ffffff | 0x000060fff000 | PAGE_2ND |
| a53-pt-pagetable-01000000.bin | 0x034e28 | 0x000000005cffffff | 0x00005cfff000 | PAGE_2ND |
| a53-pt-pagetable-02a00000.bin | 0x0059f8 | 0x000000005f5f5f5f | 0x00005f5f5000 | PAGE_2ND |
| a53-pt-pagetable-03000000.bin | 0x001750 | 0x000000005dffffff | 0x00005dfff000 | PAGE_2ND |
| a53-pt-pagetable-03000000.bin | 0x001d10 | 0x0000000062ffffff | 0x000062fff000 | PAGE_2ND |
| a53-pt-pagetable-03000000.bin | 0x002550 | 0x0000000057ffffff | 0x000057fff000 | PAGE_TABLE |
| a53-pt-pagetable-03000000.bin | 0x0037f8 | 0x0000000060ffffff | 0x000060fff000 | PAGE_2ND |
| a53-pt-pagetable-03200000.bin | 0x003288 | 0x0000000006ffffff | 0x000006fff000 | MMPRIVATE |
| a53-pt-pagetable-03200000.bin | 0x003f98 | 0x0000000061ffffff | 0x000061fff000 | PAGE_2ND |
| a53-pt-pagetable-03200000.bin | 0x006720 | 0x0000000056ffffff | 0x000056fff000 | PAGE_TABLE |
| a53-pt-pagetable-03200000.bin | 0x007bf8 | 0x0000000061ffffff | 0x000061fff000 | PAGE_2ND |
| a53-pt-pagetable-03200000.bin | 0x0085b0 | 0x000000005affffff | 0x00005afff000 | PAGE_2ND |
| a53-pt-pagetable2nd-01400000.bin | 0x03fe00 | 0x0000000006025873 | 0x000006025000 | DRAM_PRE |
| a53-pt-pagetable2nd-01600000.bin | 0x00db00 | 0x0000000006c418cb | 0x000006c41000 | MMPRIVATE |
| a53-pt-pagetable2nd-01600000.bin | 0x020328 | 0x0000000006c2a881 | 0x000006c2a000 | MMPRIVATE |
| a53-pt-pagetable2nd-01600000.bin | 0x020358 | 0x0000000006026875 | 0x000006026000 | DRAM_PRE |
| a53-pt-pagetable2nd-01600000.bin | 0x022ab8 | 0x000000000682907d | 0x000006829000 | MMPRIVATE |
| a53-pt-pagetable2nd-01600000.bin | 0x022d60 | 0x0000000006c420cd | 0x000006c42000 | MMPRIVATE |
| a53-pt-pagetable2nd-01800000.bin | 0x017d58 | 0x000000000603d8c5 | 0x00000603d000 | DRAM_PRE |
| a53-pt-pagetable2nd-01a00000.bin | 0x000640 | 0x00000000605a536f | 0x0000605a5000 | PAGE_2ND |
| a53-pt-pagetable2nd-01a00000.bin | 0x03a3e0 | 0x000000005b983b2d | 0x00005b983000 | PAGE_2ND |
| a53-pt-pagetable2nd-01a00000.bin | 0x0413a0 | 0x0000000006037093 | 0x000006037000 | DRAM_PRE |
| a53-pt-pagetable2nd-01c00000.bin | 0x05c2b8 | 0x0000000004c13027 | 0x000004c13000 | SRAM_MM |
| a53-pt-pagetable2nd-01c00000.bin | 0x05e068 | 0x0000000006018031 | 0x000006018000 | DRAM_PRE |
| a53-pt-pagetable2nd-02000000.bin | 0x027b98 | 0x0000000006c1b837 | 0x000006c1b000 | MMPRIVATE |
| a53-pt-pagetable2nd-02000000.bin | 0x027e10 | 0x0000000004c13827 | 0x000004c13000 | SRAM_MM |
| a53-pt-pagetable2nd-02000000.bin | 0x03bd90 | 0x000000000701c839 | 0x00000701c000 | MMPRIVATE |
| a53-pt-pagetable2nd-04200000.bin | 0x09b310 | 0x17c3000056dc40fd | 0x000056dc4000 | PAGE_TABLE |
| a53-pt-pagetable2nd-05400000.bin | 0x0c3c30 | 0x1e9300005fc483fd | 0x00005fc48000 | PAGE_2ND |
| ... | ... | ... | ... | (31 more) |

## 8. Byteweiser Vergleich: DWARF gegenüber Dump

Vergleicht die Bytes der DWARF-Abschnitte mit den Bytes der Hardware-Dumpdateien an den entsprechenden Adressoffsets.
Bei unterschiedlichen Firmwareversionen sind Abweichungen zu erwarten; der Vergleich zeigt strukturelle Ähnlichkeiten.

### DWARF .text.el3.loader gegenüber el3-region.bin

```
DWARF VA:    0x00100000  (85088 bytes)
Dump size:   163840 bytes
Compared:    85088 bytes
Match:       4717 bytes (5.5%)
Mismatch:    80371 bytes
First diff:  offset 0x0000
Verdict:     NO_MATCH (different content entirely)
Ident. runs: 1 runs >= 16 bytes (longest: 40 bytes)
```

### DWARF .text.controller.dev+0x20000 gegenüber mm_ctrl_dram_text

```
DWARF VA:    0x06020000  (102400 bytes)
Dump PA:     0x884200000  (102400 bytes)
Compared:    102400 bytes
Match:       4963 bytes (4.8%)
Mismatch:    97437 bytes
First diff:  offset 0x0000
Verdict:     NO_MATCH (different content entirely) [dump contains 1490 x86 kernel pointers - NOT A53 code]
```

### DWARF .text.controller.dev+0x40000 gegenüber io_ctrl_dram_text

```
DWARF VA:    0x06040000  (170496 bytes)
Dump PA:     0x884400000  (290816 bytes)
Compared:    170496 bytes
Match:       4866 bytes (2.9%)
Mismatch:    165630 bytes
First diff:  offset 0x0000
Verdict:     NO_MATCH (different content entirely) [dump contains 554 x86 kernel pointers - NOT A53 code]
```

## 9. Tiefenanalyse des Ghidra-EL3-Dumps (Firmware 13.60)

`a53-el3-region.bin` (163840 Byte) wurde in Ghidra als Overlay-Block `el3_dump` bei
Adresse `el3_dump::00100000` innerhalb von `a53-reconstructed.elf` geladen. Der gesamte
Bereich wurde disassembliert und dekompiliert.

### 9.1 Funktionsinventar

| Kennzahl | Wert |
|--------|-------|
| Erkannte Funktionen insgesamt | 370 |
| Eindeutige Funktionen (erste Kopie) | ~185 |
| Gespiegelte Funktionen (zweite Kopie) | ~185 |
| Disassemblierte Bytes | 160832 / 163840 (98%) |
| Spiegeloffset | 0x17000 (94208 Byte) |

**Bootmuster mit doppelter Kopie**: Der EL3-Bereich enthält ZWEI identische
Kopien des Bootcodes, exakt um 0x17000 Byte versetzt. Für 15 Funktionspaare
wurden Spiegelungen mit identischer Größe bestätigt. Dies ist ein
**fehlertolerantes Redundanzmuster** — wird die erste Kopie beschädigt, bietet
die zweite einen Wiederherstellungspfad.

Bestätigte Funktionsspiegelungen (erste 15):

| Kopie A | Kopie B | Größe |
|--------|--------|------|
| 0x100098 | 0x117098 | 148 B |
| 0x10012c | 0x11712c | 60 B |
| 0x100168 | 0x117168 | 188 B |
| 0x100224 | 0x117224 | 32 B |
| 0x100244 | 0x117244 | 60 B |
| 0x100280 | 0x117280 | 116 B |
| 0x1003b0 | 0x1173b0 | 328 B |
| 0x100bc8 | 0x117bc8 | 40 B |
| 0x100bf0 | 0x117bf0 | 600 B |
| 0x100e48 | 0x117e48 | 276 B |
| 0x100f5c | 0x117f5c | 224 B |
| 0x1014ac | 0x1184ac | 36 B |
| 0x1014d0 | 0x1184d0 | 288 B |
| 0x1015f0 | 0x1185f0 | 288 B |
| 0x101710 | 0x118710 | 284 B |

### 9.2 Größte Funktionen (primäre Kopie)

| Adresse | Größe | Erkannte Aufgabe |
|---------|------|-----------------|
| 0x11149c | 7428 B | **IOMMU-Seitentabellenverwaltung** — PTE erstellen/zerstören/aktualisieren |
| 0x10cd40 | 4908 B | Große Controllerfunktion |
| 0x115ad8 | 3540 B | Sekundärer Controller |
| 0x10e06c | 3160 B | Befehlshandler (Opcode 0x21) |
| 0x110934 | 2756 B | Hilfsfunktion |
| 0x109e44 | 2000 B | Hilfsfunktion |
| 0x105758 | 1900 B | Befehls-Handler hoher Priorität |
| 0x10182c | 1860 B | **Befehlsringverarbeitung / Dispatcher** |
| 0x109744 | 1792 B | Hilfsfunktion |
| 0x106640 | 1292 B | Hilfsfunktion |
| 0x107b08 | 1092 B | Hilfsfunktion |
| 0x10c9ac | 1088 B | **GPU-Fence-/Abschlusswartefunktion** (500-ms-Timeout) |

### 9.3 Schlüsselfunktion: Befehlsringverarbeitung (0x10182c)

**FUN_el3_dump__0010182c** (1860 Byte) — Hauptbefehls-Dispatcher, der Opcodes
aus dem A53-Befehlsringpuffer liest und an Handler weiterleitet.

**Aufbau**:
- Liest Befehle über `func_0x0051b10c` / `func_0x0051b118` aus einem Ringpuffer.
- Extrahiert den Opcode aus Bits [6:0] des Befehlsworts.
- Verwendet für Opcodes im Bereich 0x24–0x32 eine **Sprungtabelle** bei Adresse `0x1918804`.
- Sonderbehandlung für Opcodes:
  - `0x21` → calls FUN_el3_dump__0010e06c (3160B command handler)
  - `0x40, 0x43` → calls `func_0x01916474` (high-priority path)
  - `0x75` → calls `func_0x005202dc` (direct dispatch)
  - `0x08` → permission check (requires bit 5 set)
  - `0x04` → conditional flag manipulation
  - `0x05, 0x06` → no-op (acknowledged)
- Referenziert Hardware-Statusregister `_DAT_02001000`, `_DAT_02002000`.
- Ruft über `func_0x005238dc`, `func_0x01971f58` SRAM-Firmware auf.
- Fehlercode `0x80000011` = nicht unterstützter/ungültiger Opcode.

**Sicherheitsrelevanz**: Diese Funktion kontrolliert, welche Vorgänge die A53
ausführt. Die Opcode-Dispatch-Tabelle und die Querverweise auf SRAM-Funktionen
legen die Befehlsschnittstelle zwischen Host und Sicherheitsprozessor offen.

### 9.4 Schlüsselfunktion: IOMMU-Seitentabellenverwaltung (0x11149c)

**FUN_el3_dump__0011149c** (7428 Byte) — Die größte Funktion im EL3-Dump.
Sie verwaltet die IOMMU-Seitentabelleneinträge der A53 — erstellt, zerstört und
aktualisiert Zuordnungen, die kontrollieren, auf welche physischen Adressen die
GPU zugreifen kann.

**Erkannte PTE-Deskriptorformate**:

| Deskriptor | Bedeutung |
|------------|---------|
| `0x200000000000003` | Gültig, vorhanden, Lesen/Schreiben (PTE-Blatt) |
| `0x200000000000103` | Gültig, vorhanden, gecacht (PTE-Blatt mit Cache-Flag) |
| `0x200000000002003` | Eintrag der zweiten Ebene |
| `0x900000000000005` | Seitentabellenzeiger (kein Blatt, nächste Ebene) |
| `0xfffffff780` mask | Maske zur Extraktion der physischen Adresse |
| `0xfffffff000` mask | 4-KiB-ausgerichtete PA-Maske |

**Operationen**:
- Verwendet `DC_CIVAC` (Daten-Cache bereinigen+invalidieren) und `DC_CVAC` (Daten-Cache bereinigen) für Cache-Kohärenz zwischen CPU und IOMMU.
- `DataSynchronizationBarrier(3,3,0)` vor/nach Cacheoperationen = vollständige systemweite DSB.
- DMA-Transfers über `FUN_el3_dump__0010c1ec` (Lesen) und `FUN_el3_dump__0010c294` (Schreiben).
- Hardware-Register `0x10271880` dient als Basis des DMA-Controllers.
- Stride `0x200000` = Seitengranularität 2 MiB.
- Bitmap-Allokator mit Bitumkehr (LZCOUNT) zur Nachverfolgung freier Seiten.
- Ruft nach PTE-Änderungen `FUN_el3_dump__001113f8` zur TLB-Invalidierung auf.
- Referenziert `param_1 + 0x2e8/0x2f8/0x300` = Grenzen des Speicherbereichs.

**Sicherheitsrelevanz**: Dies ist die zentrale IOMMU-Zuordnungsfunktion. PTE-Format,
PA-Extraktionsmasken und Seitentabellenstruktur sind nun vollständig dokumentiert.
Damit wird sichtbar, wie die A53 den GPU-Speicherzugriff steuert — die Angriffsfläche
für eine Umgehung der IOMMU.

### 9.5 Schlüsselfunktion: GPU-Fence-/Abschlusswartefunktion (0x10c9ac)

**FUN_el3_dump__0010c9ac** (1088 Byte) — Hardwaresynchronisierungsschleife, die
mit einem **500-ms-Timeout** (`500000000` Nanosekunden) auf DMA-/Befehlsabschluss wartet.

**Mechanismus**:
- Ruft in einer Schleife `FUN_el3_dump__0010ca28` auf, um den Abschlussstatus zu prüfen.
- Verarbeitet ausstehende Interrupts über `func_0x0051df50` und `FUN_el3_dump__00100bf0`.
- Aktualisiert Hardware-Taktregister:
  - `_DAT_02060018` — primärer Takt
  - `_DAT_020c7000` — sekundärer Takt
  - `_DAT_02060010` — Referenztakt
  - `_DAT_02290298` — Arbitration-Takt
- Synchronisiert die Frequenz zwischen Takten (behält das Minimum aus drei Werten).
- Bei Timeout: Aufruf `func_0xfffffffffb622c68(0x19184cd, 4)` = Fehler-/Panic-Handler.
- Gibt bei Erfolg 1 und bei Timeout 0 zurück.

**Sicherheitsrelevanz**: Timeout- und Fehlerbehandlung zeigen, was geschieht, wenn
die Hardware einen inkonsistenten Zustand erreicht. Die Taktsynchronisierungslogik
zeigt, dass die A53 aktiv mehrere Taktbereiche verwaltet.

### 9.6 Im EL3 identifizierte Hardware-Register

| Adresse | Bezeichnung | Kontext |
|---------|------|---------|
| `0x02001000` | STATUS_REG_1 | Interrupt-/Statusabfrage (Bit 1) |
| `0x02002000` | STATUS_REG_2 | Sekundärinterrupt (Bit 1) |
| `0x02010058` | TIMER_HI | Hohes Wort des 64-Bit-Timers |
| `0x0201005c` | TIMER_LO | Niedriges Wort des 64-Bit-Timers |
| `0x02060018` | CLOCK_PRIMARY | GPU-Taktfrequenz |
| `0x02060010` | CLOCK_REF | Referenztakt |
| `0x020c7000` | CLOCK_SECONDARY | Sekundärer Taktbereich |
| `0x02290298` | CLOCK_ARB | Arbitration-Takt |
| `0x022902f8` | CONFIG_FLAGS | Konfigurations-/Fähigkeitsregister |
| `0x10271880` | DMA_CTRL_BASE | DMA-Controllerbasis für IOMMU-Operationen |

### 9.7 Abweichende Funktionsoffsets: DWARF gegenüber 13.60

Die DWARF-Symbole (aus einer früheren Firmwareversion) stimmen NICHT mit dem 13.60-Dump
überein. Bekannte DWARF-Funktionsoffsets landen im 13.60-Dump mitten in einer
Instruktion. Das bestätigt eine **Neukompilierung** zwischen den Versionen mit verändertem Layout.

| DWARF-Symbol | DWARF-Offset | Status in 13.60 |
|-------------|-------------|--------------|
| el3_boot | 0x108034 | mitten in einer Instruktion |
| syshub_init | 0x1140c0 | mitten in einer Instruktion |
| mmu_init_phase1 | 0x112a84 | mitten in einer Instruktion |
| boot_config_dram_entry | 0x10a0a4 | mitten in einer Instruktion |

Die **Semantik** von Funktionen lässt sich dennoch abgleichen anhand von:
1. verwendeten Konstanten (Hardware-Registeradressen)
2. Funktionsgrößenmustern
3. Analyse der Aufrufkonvention
4. Querverweisketten

### 9.8 EL3-Aufrufkonvention

Der EL3-Code verwendet eine **nicht standardmäßige Aufrufkonvention**:
- Keine `STP x29, x30, [sp, #-N]!`-Einrichtung des Frame-Pointers (Standard-Prolog für AArch64).
- Funktionen können callee-saved-Register ohne Standard-Frame verwenden.
- Ghidras Flussanalyse fand 370 Funktionen, die ein einfacher Prolog-Scanner übersah (der erste Scan fand anhand von `STP`-Mustern nur 117).
- Dies ist typisch für Firmware, die mit `-fomit-frame-pointer` oder ähnlicher Optimierung für den Secure-Monitor-Kontext kompiliert wurde.

### 9.9 Schlüsselfunktion: Haupt-Engine-Tick (0x1010f0)

**FUN_el3_dump__001010f0** (956 Byte) — Hauptschleife des Controllers, wird bei jedem Tick aufgerufen.

**Aufrufkette**:
```
FUN_el3_dump__001010f0 (engine tick)
  ├── func_0x01971f58       (interrupt dispatch)
  ├── func_0x005238dc ×2    (ring buffer consume, channels 0 and 1)
  ├── FUN_el3_dump__001014d0 (clock sync channel 0)
  ├── FUN_el3_dump__001015f0 (clock sync channel 1)
  ├── func_0x0051df50       (command buffer status update)
  ├── FUN_el3_dump__00100bf0 (secondary buffer processing)
  ├── func_0x0197bc2c       (pre-processing hook)
  ├── FUN_el3_dump__00101710 (pre-dispatch setup)
  ├── FUN_el3_dump__0010182c ★ COMMAND RING PROCESSOR ★
  ├── FUN_el3_dump__00102044 (post-dispatch cleanup)
  ├── func_0x0051b6a8       (memory pressure check)
  └── func_0x01972ee0       (GC / memory reclaim)
```

**Zeitstempel**: Liest bei jedem Tick den 64-Bit-Hardwaretimer `_DAT_02010058:_DAT_0201005c`
und speichert ihn bei `param_1 + 0x450`.

### 9.10 DMA-Transferprimitive

Drei DMA-Funktionen bedienen alle IOMMU-Vorgänge:

| Funktion | Größe | Aufgabe | Richtung |
|----------|------|------|-----------|
| FUN_el3_dump__0010c168 | 132 B | DMA-Lesen (einfach) | Gerät → Lokal |
| FUN_el3_dump__0010c1ec | 168 B | DMA-Lesen (verfolgt) | Gerät → Lokal |
| FUN_el3_dump__0010c294 | 180 B | DMA-Schreiben | Lokal → Gerät |

**Adressverschleierung**: Alle drei DMA-Funktionen wenden dieselbe Adressumwandlung an:
```
if (address >> 19 >= 0x99):    // addresses >= ~0x4C800000
    address = address ^ 0x80000  // flip bit 19
```
Dies invertiert bei hohen Adressen das höchstwertige Bit des 20-Bit-Adressfelds im
DMA-Deskriptor. Der Schwellenwert `0x99 << 19 = 0x4C800000` liegt nahe der
SRAM_MM-Grenze (0x04C00000 in der Host-PA).

**DMA-Schreibbereichsprüfung**: Die Schreibfunktion validiert die Zieladresse:
- Obere Bits müssen ungleich null sein (`param_6 >> 0x1a != 0` = Adresse >= 0x4000000).
- Adresse muss in den Bereich passen (`param_6 + param_4 < 0xfc000001` = Ende < ~4 GB).
- Das Sonderflag `0x1000000000000` umgeht die Bereichsprüfung.

Dies schützt die **unteren 64 MB** (Boot-ROM-Bereich) und verhindert Schreibzugriffe
jenseits des physischen 4-GB-Adressraums.

**Gemeinsame DMA-Engine**: Alle drei rufen `func_0x0051b000` auf (in der SRAM-Firmware
bei 0x0051b000), die die eigentliche Syshub-DMA-Übermittlung ausführt. Der letzte
Parameter `1` kennzeichnet synchronen Modus.

### 9.11 Architektur der TLB-Invalidierung

**FUN_el3_dump__001113f8** (164 Byte) — Orchestrator der TLB-Invalidierung:
- Durchläuft `count` Seiten ab `base_address`.
- Stride = `0x4000` (Seitengranularität der IOMMU: 16 KB).
- Zwei Modi:
  - Direkt: Ruft für jede Seite `FUN_el3_dump__00108208` auf.
  - Bedingt: Prüft zuerst `FUN_el3_dump__00105f60` und invalidiert nur bei Bedarf.

**FUN_el3_dump__00108208** (384 Byte) — Kernfunktion zur TLB-Invalidierung anhand einer Adresse:
- Berechnet den auf 2 MiB ausgerichteten Seitenindex: `(va - base) >> 21`.
- Verwaltet **128-Bit-Bitmap-Einträge** (zwei 64-Bit-Wörter je 2-MiB-Bereich):
  - Bitmap at param_1+0x28: page validity
  - Bitmap at param_1+0x04: allocation state
  - Bitmap at param_1+0x08: free bitmap
  - Bitmap at param_1+0x0c: dirty bitmap
  - Bitmap at param_1+0x10: pending bitmap
- Löscht das entsprechende Bit zur Invalidierung.
- Jede Zeile (128 Bit) umfasst 128 × 16 KB = 2 MiB.
- Aktualisiert Zähler bei param_1+0x50 (allokierte Seiten) und param_1+0x58 (freie Zeilen).
- Löst über FUN_el3_dump__0010737c eine Bereinigung auf Zeilenebene aus, wenn alle Seiten einer Zeile freigegeben wurden.

### 9.12 Handler für Memory-Map-Befehl (0x10e06c)

**FUN_el3_dump__0010e06c** (3160 Byte) — Verarbeitet die Opcodes 0x21 und 0x25 aus dem
Befehlsring (wird vom Dispatcher bei 0x10182c aufgerufen).

**Zweck**: Erstellt oder aktualisiert Speicherzuordnungen in den IOMMU-Seitentabellen.

**Wichtige Operationen**:
- Extrahiert virtuelle Adresse und Attribute aus dem Befehlspaket.
- Opcode 0x21: Standardzuordnung mit Größenlimit aus `param_1+0x58`.
- Opcode 0x25: spezielle Zuordnung, die eine 128-Einträge-Ausrichtung erfordert (uVar34 & 0x7f == 0).
- Verwendet `func_0x01979ee0` / `func_0x01979e7c` zur Berechnung der PTE-Attribute.
- Flag 0x200000000000000: spezieller „Bypass“-Modus (löscht Offset 0x600000, setzt PTE-Attribute `0x88000000000486`).
- Verarbeitet Chunks mit höchstens 256 Einträgen (Limit 0x100).
- Ruft für PTE-Schreibvorgänge je Seite `FUN_el3_dump__0010cd40` (4908 B) auf.
- Bitmap-Allokation über `FUN_el3_dump__00106f80` / `FUN_el3_dump__00107154`.

**Rückgabecodes**:
- `0x40000000`: success
- `0x60000000`: failure
- `0x55000000000000`: allocation failure (out of entries)
- `0x97000000000000`: alignment check failure
- `0x4f000000000000`: DMA error during mapping

### 9.13 Handler für Mehrressourcenkontext (0x105758)

**FUN_el3_dump__00105758** (1900 Byte) — Verwaltet bei Kontextwechseln oder bei der
Verarbeitung hochpriorisierter Befehle sechs GPU-Ressourcenkanäle.

**Kanalzuordnung**:

| Kanal | Kontextoffset | Fehlercode | Beschreibung |
|---------|---------------|------------|-------------|
| 0 | param_1+0x78 | 0x0001000000000006 | Primäre Ressource |
| 1 | param_1+0x208 | 0x0401000000000006 | Sekundäre Ressource |
| 2 | param_1+0x118 | 0x0c01000000000006 | Tertiary resource |
| 3 | param_1+0xc8 | 0x0801000000000006 | Auxiliary 1 |
| 4 | param_1+0x168 | 0x1001000000000006 | Auxiliary 2 |
| 5 | param_1+0x1b8 | 0x1401000000000006 | Auxiliary 3 |

Jeder Kanal verarbeitet einen Bereichsdeskriptor aus dem Befehlspaket (Offsets 0x14–0x2a):
- Bits [15:12]: Typ-/Modusauswahl
- Bits [11:0]: Anzahl der Bereiche
- Zweiphasiger Vorgang: Bereich validieren, dann übernehmen
- Ruft Handlerpaare pro Kanal auf (z. B. FUN_el3_dump__0010a9d4 + FUN_el3_dump__0010aa6c).
- Aktualisiert Allokationsverfolgung über FUN_el3_dump__00108ed0 und func_0x0197c044.

**Sicherheitsrelevanz**: Diese sechs Kanäle entsprechen wahrscheinlich GPU-Ausführungsressourcen
(Vertex-Buffer, Texturen, Shader, Constant-Buffer usw.). Die Fehlercodes verwenden eine
3-Bit-Kanal-ID, verschoben auf Bits [42:40]. So lässt sich genau erkennen, welcher
Ressourcenkanal einen Fehler verursacht hat.

### 9.14 Initialisierung der Freiliste (0x100098)

**FUN_el3_dump__00100098** (148 Byte) — Initialisiert eine Freilisten-Datenstruktur.
- Setzt das zugrunde liegende Array über `func_0x00526c30` mit 0xFF.
- Richtet am Ende einen Sentinel-Eintrag ein.
- Verkettet alle Einträge über FUN_el3_dump__0010012c (Einfügen in die verkettete Liste).
- Eintragsgröße: 16 Byte je Slot (berechnet als `param_3 * 0x10 - 8`).
- Dient der Verwaltung von IOMMU-PTE-Allokationsslots.

### 9.15 Zentraler IOMMU-PTE-Schreiber (0x10cd40) — 4908 Byte

**FUN_el3_dump__0010cd40** — Die größte und sicherheitskritischste Funktion im EL3-Dump.
Dies ist der zentrale Seitentabelleneintrags-Schreiber, den der Memory-Map-Handler
(0x10e06c) aufruft, um IOMMU-Seitentabellen per DMA zu befüllen.

**Mehrstufige Seitentabellenarchitektur**:
- First-level PT base: `param_1 + 0xb8`
- Second-level PT base: `param_1 + 0x158`
- Allocation table: `param_1 + 0x248`
- PTE data buffer: `param_1 + 0x580 → +0xa90` (the "context" structure)

**Erstellte PTE-Formate**:

| Wert | Typ | Beschreibung |
|-------|------|-------------|
| `0xf0000000000007` | First-level directory | Points to 2nd-level table |
| `0x2000000000000005` | Second-level directory | Points to leaf page table |
| `0x900000000000005` | Page table pointer | Points to next-level table |
| `uVar26 \| 0x100` | Cached leaf | Valid page with caching enabled |
| `uVar26 \| 0x200` | Second-level leaf | 2nd-level PTE |
| `0x88000000000486` | Bypass PTE | Used when 0x200000000000000 flag set |

**Cache-Kohärenzprotokoll**:
- `DC_CIVAC` (bereinigen und invalidieren) vor DMA-Lesezugriffen.
- `DC_CVAC` (bereinigen) vor DMA-Schreibzugriffen.
- `DataSynchronizationBarrier(3,3,0)` = vollständige systemweite Barriere.
- `DataSynchronizationBarrier(3,2,0)` = nur Schreibbarriere.
- Dies ist wesentlich: Die A53 muss ihren Daten-Cache leeren, bevor die DMA-Engine
  die geschriebenen PTEs sieht, und vor dem Lesen von DMA-Ergebnissen invalidieren.

**Seitenallokation**:
- `FUN_el3_dump__001083e0`: allokiert eine neue Seitentabellenseite (gibt einen 16-Bit-Index oder bei Fehler 0xFFFF zurück).
- `FUN_el3_dump__0010cc9c`: gibt eine Seitentabellenallokation frei.
- `func_0x019072c0` / `func_0x019072ec`: berechnen die PA aus dem Seitenindex.

**Bitmap-basierte Verwaltung der zweiten Ebene**:
- Bitmap `local_11c` verfolgt, welche Einträge der zweiten Ebene neue Seitentabellenzeiger benötigen.
- Verwendet Bitumkehr + LZCOUNT, um das niedrigste gesetzte Bit zu finden (CTZ-Äquivalent).
- Schreibt Seitentabellenzeiger `0x900000000000005` für neue Einträge der zweiten Ebene.

**Innere Schleife — 4-Seiten-Stride**:
Die zentrale PTE-Schreibschleife verarbeitet pro Iteration 4 IOMMU-Seiten (16 Einträge):
```
puVar72[0..3]  = page 0 entries (base + offsets)
puVar72[4..7]  = page 1 entries (base + stride)
puVar72[8..11] = page 2 entries (base + 2*stride)
puVar72[12..15] = page 3 entries (base + 3*stride)
*puVar48       = 2nd-level PTE for this group
```

**Rückgabecodes**:
| Code | Bedeutung |
|------|---------|
| `0x00000000` | Erfolg |
| `0x97000000000000` | Ausrichtungsprüfung fehlgeschlagen |
| `0x5d000000000000` | Seitenallokation fehlgeschlagen (keine Seiten verfügbar) |
| `0x4f000000000000` | DMA-Kollision / Zuordnungskonflikt |

### 9.16 IOMMU-Unmap / -Abbau (0x115ad8) — 3540 Byte

**FUN_el3_dump__00115ad8** — Gegenstück zum Memory-Map-Handler: hebt Zuordnungen
eines Bereichs von IOMMU-PTEs auf, gibt Ressourcen frei und aktualisiert GPU-Kanäle.

**DMA mit Doppelbuffer**: Verwendet zwei abwechselnde DMA-Buffer, indiziert durch `local_e0`
(wechselt zwischen 0/1). Buffer A liest, während Buffer B verarbeitet wird — DMA-Latenz
wird mit CPU-Arbeit überlappt.

**Ablauf des PTE-Abbaus**:
1. Vorhandene PTEs per DMA lesen (FUN_el3_dump__0010c1ec).
2. Für jedes PTE im Bereich:
   - Leer/Leaf (PA-Bits = 0 oder Format = 0x200000000000003): Fehler 0x8f.
   - Sentinel/Poison (Format = 0xc8000000000006): Fehler 0xa7 (Double-Free).
   - Gültig: FUN_el3_dump__0011409c für den Abbau je Eintrag aufrufen.
3. Freie PTEs mit **Poisonwert** `0xc8000000000486` beschreiben.
4. Zusammenhängende freigegebene PA-Bereiche über FUN_el3_dump__00115aac zusammenfassen.

**Poison-PTE-Wert** `0xc8000000000486`:
- Format: Bits [2:0] = 0x6, Bits [9:0] = 0x486.
- Erkennung: `(pte & 0xc8000000000007) == 0xc8000000000006`.
- **Sicherheitshinweis**: Bei einem Use-after-free von IOMMU-PTEs würde dieser
  Poisonwert als gültiges PTE behandelt, das mit bestimmten Attributen auf PA 0 zeigt.
  Die Sentinel-Prüfung im Unmap-Pfad verhindert Double-Free, aber NICHT die Verwendung
  eines veralteten TLB-Eintrags, falls die TLB-Invalidierung fehlschlägt.

**Aktualisierung der sechs GPU-Ressourcenkanäle** (wie beim Abschluss des Abbaus):
Nach Abschluss aller Unmap-Vorgänge werden alle sechs GPU-Ressourcenkanäle über
eigene Aktualisierungsfunktionen benachrichtigt (func_0x0197aedc bis func_0x0197bbf8).

### 9.17 IOMMU-PTE-Attributmodifikator (0x110934) — 2756 Byte

**FUN_el3_dump__00110934** — Ändert Attribute vorhandener IOMMU-Seitentabelleneinträge,
ohne Zuordnungen zu erstellen oder zu zerstören.

**Wichtige Unterschiede zu map/unmap**:
- Liest PTEs der ersten UND zweiten Ebene gleichzeitig (zwei DMA-Lesezugriffe je Batch mit gepaarten Buffern an Offsets +0x200 und +0x000).
- Ruft `FUN_el3_dump__0010ecc4` zur Attributänderung je Eintrag auf.
- Attributfelder in param_8: Typ (Bits 11:8), Anzahl (Bits 26:12), zusätzliche Flags (Bits 31:27).

**Gleiche Muster**: DMA mit Doppelbuffer, Batch-Limit von 32 Einträgen, Aktualisierung
der sechs GPU-Kanäle beim Abschluss, TLB-Flush über FUN_el3_dump__00105ec4.

### 9.18 Seitenallokationsplaner (0x109744) — 1792 Byte

**FUN_el3_dump__00109744** — Durchläuft Seitenallokationsbitmaps, um zusammenhängende
Bereiche freier Seiten im IOMMU-Seitentabellenbereich zu finden und zu allokieren.

**Vier Bitmaptypen** (Zugriff über `func_0x0197708c`):
| Typ | Zweck |
|------|---------|
| 0 | Gültigkeit (Seite vorhanden) |
| 1 | Allokationszustand (in Verwendung) |
| 3 | Geändert/verdrängbar |
| 3 | Sekundär geändert (dieselbe Instanz erneut verwendet) |

**Suchalgorithmus für freie Seiten**:
1. Bitumkehr + LZCOUNT = niedrigstes gesetztes Bit finden (CTZ auf AArch64 ohne RBIT).
2. 64-Bit-Bitmapwörter durchlaufen und vollständig allokierte Wörter überspringen.
3. Zusammenhängende freie Bereiche zusammenfassen.
4. Wenn keine sauberen Seiten gefunden wurden, Dirty-Bitmap auf Verdrängungskandidaten prüfen.

**Unterstützung der Verdrängung**: Wenn keine freien Seiten existieren, werden aufgerufen:
- `FUN_el3_dump__00108fdc`: Verdrängung je Seite (markiert Seite als zurückgewinnbar).
- `FUN_el3_dump__00108d8c`: eigentliche Seitenallokation nach Verdrängung.
- `FUN_el3_dump__00108638`: Allokation übernehmen.

**Durchlaufen der verketteten Liste** (für die LRU-Verdrängungsreihenfolge):
- `FUN_el3_dump__001002f4`: Iterator initialisieren.
- `FUN_el3_dump__001004f8`: prüfen, ob das Ende erreicht ist.
- `FUN_el3_dump__00100374`: zum nächsten Element gehen.
- `FUN_el3_dump__0010050c`: aktuellen Eintragswert abrufen.

### 9.19 Bitmap-Allokator für Seitentabellen der zweiten Ebene (0x107b08) — 1092 Byte

**FUN_el3_dump__00107b08** — Verwaltet 128-Bit-Bitmap-Einträge zur Nachverfolgung
der Seitentabellenallokation der zweiten Ebene. Jede Zeile umfasst einen 2-MiB-Bereich
(128 Seiten zu je 16 KB).

**Layout der 128-Bit-Bitmap**: Zwei aufeinanderfolgende 64-Bit-Wörter pro Zeile:
- Word 0 (`*puVar1`): Seiten 0–63
- Word 1 (`puVar1[1]`): Seiten 64–127

**Operationen**:
- **Bereich allokieren** (param_6 Bit 0 = 0): Setzt Bits für den angeforderten Bereich und schlägt fehl, wenn bereits ein Bit gesetzt ist (Kollision = vorhandene Zuordnung).
- **Bereich überschreiben** (param_6 Bit 0 = 1): Durchläuft vorhandene gesetzte Bits über `FUN_el3_dump__00105f84` und löst Kollisionen durch Invalidierung alter Einträge.
- **Grenzüberschreitung**: Bei param_5 > 0x80 umfasst der Bereich zwei Bitmap-Zeilen; Zeile N und N+1 werden getrennt behandelt.

**Nachverfolgung des Zeilenstatus**:
- `FUN_el3_dump__00106f58(_, index, 2)`: markiert die Zeile als teilweise allokiert
- `FUN_el3_dump__00106f58(_, index, 3)`: markiert die Zeile als vollständig allokiert (alle 128
  bits set, both 64-bit words are 0xFFFFFFFFFFFFFFFF)
- Teilweise belegte Zeilen setzen außerdem ein Dirty-Bit in der Bitmap bei `param_1 + 0xc`

**Rückgabewert**: 128 Bit (zwei 64-Bit-Wörter):
- `[0:8]`: Basisadresse des allokierten 2-MiB-Bereichs.
- `[8:16]`: Größen-/Bereichsinformation (für die Seitenanzahl um 14 Bit verschoben).
- Beide null = Allokation fehlgeschlagen.

## 10. Analyse der Hardware-Dumpdateien (238-MB-Dumpsatz)

Aus dem Hardware-Erfassungssatz mit 238 MB wurden über 130 Dumpdateien geladen und analysiert.
Ghidra-Overlays wurden für IOMMU-MMIO, Befehlsringe und mmprivate-Bereiche erstellt.

### 10.1 Inventar der Dumpdateien

| Kategorie | Dateien | Gesamtgröße | Inhaltszustand |
|----------|-------|------------|---------------|
| EL3-Bereich | 1 | 160 KB | **Analysierbar** — ausführbarer AArch64-Live-Code |
| IOMMU-MMIO | 1 | 16 KB | **Analysierbar** — dünn besetzter Register-Schnappschuss |
| Befehlsringe | 1 | 64 KB | **Analysierbar** — 6 Ringeinträge |
| Möglicher DRAM-Text (mm_ctrl, io_ctrl, ctrl) | 3 | 536 KB | Strukturierte Allokationsdatensätze; Identität/Umwandlung der Erfassung ungeklärt |
| DRAM-Daten (mm_ctrl, io_ctrl, ctrl) | 3 | 12 KB | Dünn besetzt |
| Seitentabelle 1. Ebene | ~16 × 2 MB | 32 MB | Gemischte Sentinel-, Null-, Poison- und PTE-ähnliche Inhalte; Eigentümer/Wurzel ungeklärt |
| Seitentabelle 2. Ebene | ~68 × 2 MB | 136 MB | **Genullt** — allokierte, aber ungenutzte Seiten |
| mmprivate | 3 × 2 MB + 320 KB | 6.3 MB | **Teilweise analysierbar** — Chunk bei Offset 0x200000 ist dünn besetzt (0,7 % ungleich null) und enthält echte Kernel-Daten |
| mmdriverparam | 1 × 320 KB | 320 KB | Hohe Entropie; Inhaltsidentität/Umwandlung ungeklärt |
| physmap/physavail | 2 | Klein | Adresskarten im Binärformat |

### 10.2 IOMMU-MMIO-Registerdump (a53-pt-iommummio-00000000.bin)

Bei Ghidra-Overlay `iommu_mmio::0xFDD88000` geladen (16.384 Byte).

**Zustand bei der Erfassung**: Nahezu alle Register waren genullt. Im gesamten
16-KB-Bereich wurden nur 2 Werte ungleich null erkannt. Das deutet darauf hin,
dass die IOMMU entweder:
- zum Erfassungszeitpunkt inaktiv/untätig war,
- gerade zurückgesetzt worden war oder
- nur minimalen Zustand im MMIO hält (die meiste Konfiguration befindet sich in Seitentabellen).

**Sicherheitshinweis**: Der dünn besetzte MMIO-Zustand legt nahe, dass die Zugriffskontrolle
der IOMMU vollständig über Seitentabellen erfolgt und nicht durch Register gesperrt ist.
Die Seitentabellen SIND die Sicherheitsgrenze — ein zusätzliches MMIO-Sperrregister gibt es nicht.

### 10.3 Befehlsringpuffer (a53-pt-rings-00000000.bin)

Bei Ghidra-Overlay `cmd_rings::0x7F800000` geladen (65.536 Byte).

**Ringeinträge bei +0x8000** (Stride 16 Byte; bestätigt die sechs GPU-Ressourcenkanäle
aus der dekompilierten Funktion FUN_el3_dump__00105758):

| Ring | Offset | G6-VA | Hinweise |
|------|--------|-------|-------|
| 0 | +0x8000 | 0xC0000000 | Primäre Ringbasis |
| 1 | +0x8010 | 0xC0010000 | +64 KB gegenüber Ring 0 |
| 2 | +0x8020 | 0xC0000000 | Wie Ring 0 (Alias/Schatten) |
| 3 | +0x8030 | 0xC0000000 | Wie Ring 0 |
| 4 | +0x8040 | 0xC0000000 | Wie Ring 0 |
| 5 | +0x8050 | 0x40000001 | Abweichende VA, Bit 0 gesetzt (Aktiv-Flag?) |

**Analyse**: Nur Ring 1 hat einen eindeutigen Adressoffset (+64 KB).
Die Ringe 0 und 2–4 teilen dieselbe Basis 0xC0000000 — wahrscheinlich Aliase der
Befehlsübermittlung. Bei Ring 5 ist im Wert 0x40000001 Bit 0 gesetzt; dies deutet
auf ein Aktivierungs-/Statusflag statt einer reinen VA hin. Die Basis 0x40000000
liegt in der unteren Hälfte des G6-Adressraums und unterscheidet sich vom primären Ringbereich 0xC0000000.

### 10.4 Mögliche DRAM-Text-Erfassungen — Inhaltsidentität ungeklärt

Three candidate DRAM-text extents were captured at these host PAs:

| Abschnitt | Host-PA | Größe | Entropie (Bit/Byte) |
|---------|---------|------|---------------------|
| mm_ctrl_dram_text | 0x884200000 | 100 KB | ~4.3 |
| io_ctrl_dram_text | 0x884400000 | 284 KB | ~5.5 |
| ctrl_dram_text | 0x884900000 | 140 KB | ~4.3 |

Die Dateien enthalten strukturierte Allokationsdatensätze und stimmen derzeit
nicht mit den Controller-Instruktionen überein, die SRAM-Referenzen nahelegen.
Entropie- und Instruktionsmusterwerte identifizieren die Ursache nicht. Das separate
XOR von Bit 19 in ausgewählten A53-DMA-Hilfspfaden belegt weder ein XOR des
Speichercontrollers noch eine Umwandlung von x86-`kernel_copyout()`-Erfassungen.
Identität der Erfassung und mögliche Inhaltsumwandlung bleiben ungeklärt; diese
Bytes dürfen ohne unabhängige Dekodierung oder Beleg des Erfassungspfads nicht als
verschlüsselt oder hardwareseitig verschleiert bezeichnet werden.

### 10.5 Zustand der Seitentabelle erster Ebene

16 Chunks × 2 MB bei PA 0x54000000 (Allokation insgesamt 64 MB).

**Chunk 0 (pagetable-00000000)**: Vollständig mit dem Sentinelwert
`0x1212121212121212` gefüllt — dem memset-Muster für nicht allokierte
Seitentabellenseiten. Alle 262.144 8-Byte-Einträge haben diesen Wert.

**Chunks 1+ (ab pagetable-00400000)**: laut Dump-Inventar gemischt; einige Chunks
enthalten PTE-ähnliche Einträge, Nullen oder Poison, ein separater Bereich hat hohe
Entropie. Ein flaches Histogramm niedriger Bits über ein Aggregat kann für sich
genommen keine Hardwareverschleierung belegen, insbesondere bei gemischten Seiten:
- 0x40: 565,888 entries (highest count — coincidence, not a PTE type)
- 0x7F: 249,168 entries
- 0x2C: 138,715 entries
- 0x20: 136,074 entries

Kandidatenseiten müssen vor einer Zuordnung zu einer Seitentabellenebene oder der
Bezeichnung „verschleiert“ einzeln anhand bekannter Deskriptorformate und Querverweise
validiert werden. Diese Allokationsübersicht identifiziert nicht die aktive
Übersetzungswurzel der A53-CPU.

### 10.6 Seitentabellen zweiter Ebene

68 Chunks × 2 MB ab Offset 0x01400000 (insgesamt 136 MB).

**Alle Chunks sind vollständig genullt** — dies sind vorallokierte, aber nicht
zugeordnete Seitentabellenseiten der zweiten Ebene. Die IOMMU allokiert solche
Seiten bei Bedarf (über Bitmap-Allokator FUN_el3_dump__00107b08), füllt sie aber
zunächst mit Nullen. Zum Erfassungszeitpunkt waren keine Seitentabelleneinträge
der zweiten Ebene geschrieben.

### 10.7 Analyse des mmprivate-Heaps — SCE-Modul gefunden

Der mmprivate-Dump bei Offset 0x200000 (2 MB, in das Ghidra-Overlay
`mmprivate::0x06200000` geladen) enthält nur zu 0,7 % Nichtnullwerte — ein
spärlicher Heap-Schnappschuss mit Metadaten aktiver Allokationen.

**Sony SCE Module Strings Found:**

| Offset | Zeichenkette | Zweck |
|--------|--------|---------|
| +0x0D03D0 | `SceNpAdvppMemory` | Kennung des NP-Advanced++-Speicherbereichs |
| +0x0D05F0 | `SceNpAdvppWorkQueue` | NP-Advanced++-Arbeitswarteschlange |
| +0x0F43D0 | `SceLibSsl` | SSL-Bibliothekskontext (×7 Instanzen) |
| +0x0FC3D0 | `SceLibHttp2` | HTTP/2-Bibliothekskontext (×4) |
| +0x1183D0 | `SceLibHttp` | HTTP/1.x-Bibliothekskontext (×4) |
| +0x1043D0 | `SceNpWebApi2_000A` | NP-Web-API-Instanz A |
| +0x13C3D0 | `SceNpWebApi2_000B` | NP-Web-API-Instanz B |
| +0x1783D0 | `SceNpWebApi2_000C` | NP-Web-API-Instanz C |
| +0x1D43D0 | `SceNpWebApi2_000D` | NP-Web-API-Instanz D |
| +0x1047A0 | `SceNpAdvpp` | NP-Advanced++-Modul |
| +0x1203D0 | `SceNpAic` | NP-KI-/Cloud-Modul |
| +0x13C7A0 | `SceNpAicWebApi2` | NP-KI-/Cloud-Web-API |
| +0x1787A0 | `SceNpPapcMgr` | Manager für Datenschutz und Kindersicherung |
| +0x1B83D0 | `SceNpPbtc` | Client für Push-basierte Telemetrie |
| +0x1D47A0 | `SceNpPbtcMgr` | PBTC-Manager |

**Firmware Version User-Agent (at +0x0FE740)**:
```
NpWebApi2/13.60 (SceNpAdvpp) libhttp2/13.60 (PlayStation 5)
```
Nullterminiert, gefolgt von Füllbytes `0xAF` (Heap-Schutzmuster).
Diese Zeichenkette wird während der PSN-Kommunikation in HTTP-Headern
übertragen und bestätigt Firmwareversion 13.60.

**Service State Strings**:
- `np:service:advpp:requested` — NP-Dienstzustandsmarkierung (×2 Instanzen)
- `insufficientData` — Fehler-/Statusrückgabewert (×2)

**Heap Allocator Patterns**:
- **Schutzbytes**: `0xAFAFAFAF...` nach freigegebenen/allokierten Bereichen
- **Poison-Wert**: `0x0000000058585858` ("XXXX") am festen Offset +0x58
  in wiederkehrenden Strukturen (23 Vorkommen mit Schrittweite 0x8000/0xC000)
- **Struktur-Canary**: `0x8149B442EE8DBDC3` erscheint an Strukturgrenzen,
  vermutlich ein Cookie zur Erkennung von Stack-/Heap-Beschädigungen

**Verteilung der Host-PA-Zeiger** (insgesamt 2.465 Zeiger):
- 0x8xxxxxxxx: 2.309 (93,7 %) — primärer Host-Adressraum physischer Adressen
- 0x7xxxxxxxx: 132 (5,4 %) — sekundärer Allokationsbereich
- 0x6xxxxxxxx: 19 — auf DRAM abgebildeter A53-Bereich
- Sonstige: 5 (verteilt)

### 10.8 Sicherheitsauswirkungen der Dumpanalyse

**1. Information Exposure via User-Agent**:
Die Firmware enthält `NpWebApi2/13.60 (SceNpAdvpp) libhttp2/13.60 (PlayStation 5)`
als User-Agent-Zeichenkette, die bei PSN-API-Aufrufen übertragen wird. Sie gibt
Folgendes preis:
- Genaue Firmwareversion (13.60)
- Internen Modulnamen (SceNpAdvpp)
- Bibliotheksversion (libhttp2/13.60)
- Plattformidentität

**2. Internal Architecture Disclosure**:
Die über 15 SCE-Modulnamen-Zeichenketten (SceNpAdvpp, SceNpAic, SceNpPapcMgr,
SceNpPbtc usw.) geben Sonys interne Benennung und Hierarchie der Softwaremodule
preis. Jedes Modul ist einem bestimmten PS5-Subsystem zugeordnet (Netzwerk,
KI-Cloud, Kindersicherung, Telemetrie).

**3. Host PA Disclosure via Memory Management Metadata**:
Im mmprivate-Heap befinden sich 2.465 physische Host-Adressen im Bereich
0x6–0x8 GB. Zusammen mit der IOMMU-Seitentabellenstruktur geben diese PAs den
physischen Speicheraufbau des GPU-/IOMMU-Adressraums der PS5 preis. Diese
Information könnte zur Umgehung von ASLR auf PA-Ebene dienen, falls der
Dump-Mechanismus zugänglich ist.

**4. High-entropy and structured dump regions (classification unresolved)**:
Der Dumpsatz enthält Bereiche hoher Entropie, strukturierte Datensätze zu
Controller-Allokationen, Poison-Werte, Nullen und PTE-ähnliche Seiten. Diese
Beobachtungen belegen weder ein XOR-Schema des Speichercontrollers noch
identifizieren sie Chiffretext. Das separate Bit-19-XOR, das für ausgewählte
A53-DMA-Hilfsfunktionen beschrieben ist, ist eine Adressumwandlung in diesen
Firmwarepfaden; hier gibt es keinen Beleg, dass sie auf Host-`kernel_copyout()`-
Lesevorgänge oder auf DRAM-Inhalte im Ruhezustand angewandt wird. Jeder Bereich
muss anhand seines Erfassungspfads, seiner Adresszuordnung sowie des erzeugenden
und konsumierenden Codes aufgelöst werden, bevor ihm eine Umwandlung zugewiesen wird.

**5. Heap Hardening Evidence**:
Die Schutzbytes `0xAF` und die Canary-Werte `0x8149B442EE8DBDC3` zeigen, dass
die Erkennung von Heap-Beschädigungen aktiv ist. Das Schutzmuster ist jedoch
deterministisch und wird nicht pro Allokation randomisiert — ein Angreifer, der
das Muster kennt, kann Überläufe so gestalten, dass die Schutzbytes erhalten bleiben.

### 10.9 Ghidra-Sitzungszustand (nach dem Laden)

13 memory segments in `a53-reconstructed.elf`:

| Segment | Adresse | Größe | Berecht. | Inhalt |
|---------|---------|------|------|---------|
| segment_0 | 04C00000 | 108 KB | R-X | SRAM code (primary) |
| segment_2 | 04E28000 | 232 KB | R-X | SRAM code (secondary) |
| segment_1 | 0501B000 | 52 KB | R-X | SRAM code (tertiary) |
| segment_5 | 04085000 | 196 KB | RW- | SRAM data |
| segment_4 | 04468000 | 4 KB | RW- | SRAM data |
| segment_6 | 046B6000 | 40 KB | RW- | SRAM data |
| segment_3 | 04862000 | 12 KB | RW- | SRAM data |
| **el3_dump** | 00100000 | 160 KB | R-X | EL3 live dump (overlay) |
| **iommu_mmio** | FDD88000 | 16 KB | RW- | IOMMU registers (overlay) |
| **cmd_rings** | 7F800000 | 64 KB | RW- | GPU command rings (overlay) |
| **mmprivate** | 06200000 | 2 MB | RW- | Heap der Speicherverwaltung (Overlay) |

Ghidra-Instanz: Port 8193, Projekt `secret`.
Im Overlay el3_dump sind 126 Funktionen definiert (primäre und sekundäre Kopien).
Alle Overlays wurden mit dem Ghidra-Skript `LoadBinaryOverlay.java` erstellt.

---

## 11. EL3-Dekompilierung — Runde 2: Analyse sicherheitskritischer Pfade

Detaillierte Dekompilierung von 20 weiteren Funktionen im Overlay el3_dump mit
Schwerpunkt auf Autorisierungssperren, Interrupt-Verteilung, Kontextwechsel,
DMA-Zuordnung und Ressourcenverwaltung. Alle Funktionen wurden in Ghidra mit
aussagekräftigen Symbolnamen versehen.

### 11.1 AUTHID Gate — `authid_gate_cmd_dispatch` (0x102458)

Die zentrale Autorisierungsprüfung für jeden GPU-Befehl:

```
softc = *(long *)(param_1 + 0x10);
authid = *(uint *)(softc + 0x4b8);        // AUTHID from device open
bitmap_26 = *(uint *)(softc + 0x4b0);     // 26-bit permission bitmap

if ((authid >> 5 & 1) != 0) { ... }       // audit bit 5
if ((authid >> 0xc & 1) != 0) { ... }     // audit bit 12
if ((authid >> 0xd & 1) != 0) { ... }     // audit bit 13
```

**Security finding**: AUTHID is captured at device open from ucred+0xBC and stored
at softc+0x4B8. It persists across GPU context switches without re-validation.
Die 26-Bit-Berechtigungsbitmap bei +0x4B0 legt fest, welche Befehlsklassen zulässig sind.

### 11.2 Hardware Timer — `hw_timer_read_64` (0x1014ac)

```c
lo = *(uint *)0x02010058;
hi = *(uint *)0x0201005c;
return (ulong)hi << 0x20 | (ulong)lo;
```

64-Bit-Hardware-Timer-Lesezugriff auf MMIO-Register 0x02010058/0x0201005C.
Wird in der Firmware zur Durchsetzung von Zeitüberschreitungen verwendet.

### 11.3 Command Ring Consumer — `cmd_ring_consumer` (0x1014d0)

Ringpuffer-Konsument mit Doorbell-Protokoll:

```c
engine_status = *(uint *)0x02060000;
if ((engine_status & 2) == 0) return -1;   // engine not ready
head = *(uint *)0x02060018;                 // doorbell / head pointer
ring_size_bits = (config >> 0x15) & 7;     // bits[21:23] = power-of-2 size
ring_mask = (1 << ring_size_bits) - 1;
```

**Wichtige Register**: 0x02060000 (Engine-Status), 0x02060018 (Ring-Doorbell).
Die Ringgröße ist in den Konfigurationsbits [21:23] als Zweierpotenz codiert.

### 11.4 Completion Ring Consumer — `completion_ring_consumer` (0x1015f0)

Three-way completion synchronization:

```c
comp1 = *(uint *)0x020C7000;
comp2 = *(uint *)0x02060010;
comp3 = *(uint *)0x02290298;
min_comp = MIN(comp1, MIN(comp2, comp3));
```

Das Minimum der drei Hardware-Abschlusszähler bestimmt den tatsächlichen
Abschlusspunkt — ein hardwareseitig erzwungener Konsens, der die Übereinstimmung
aller drei Subsysteme verlangt.

### 11.5 GPU Context Save/Restore — `gpu_ctx_save_restore` (0x1031b4)

```c
authid = *(uint *)(softc + 0x4b8);
// AUTHID persists through context switch — no re-validation
// Context saved/restored includes IOMMU page table state
```

**Sicherheitsbefund**: Die AUTHID eines GPU-Kontexts bleibt beim Wechsel in den
nächsten erhalten. Beim Speichern/Wiederherstellen findet keine erneute Prüfung
statt; dadurch werden die AUTHID-Berechtigungen eines kompromittierten Kontexts
übernommen.

### 11.6 Audit Logger — `authid_gated_audit_log` (0x103464)

Bedingte Protokollierung, gesteuert durch AUTHID-Auditbits:

```c
if ((authid >> 5 & 1) != 0) {
    // Log the command for audit
}
```

Die Bits 5, 12 und 13 der AUTHID bestimmen, welche Befehle protokolliert werden.
Eine AUTHID, bei der diese Bits gelöscht sind, arbeitet ohne Audit-Spuren.

### 11.7 10-Command Dispatch Table — `cmd_dispatch_table_10` (0x103da8)

Switch-Verteilung über Sprungtabelle in der DRAM bei 0x191887C für Befehle 4–13:

| Index | Befehl | Handler-Typ |
|-------|---------|-------------|
| 0 | Befehl 4 | Steuerung |
| 1 | Befehl 5 | Einrichtung |
| 2 | Befehl 6 | Abbau |
| 3 | Befehl 7 | Reserviert |
| 4 | Befehl 8 (0x08) | DMA-Operation |
| 5 | Befehl 9 | Reserviert |
| 6 | Befehl 10 | Ressourcenallokation |
| 7 | Befehl 11 | Ressourcenfreigabe |
| 8 | Befehl 12 | Kontextwechsel |
| 9 | Befehl 13 | Privilegierte Operation |

### 11.8 Interrupt Handler Dispatch — `interrupt_handler_dispatch` (0x102eb4)

Verteilt Hardware-Interrupts über die DRAM-Sprungtabelle bei 0x1918867 an 15 Handler.
Jeder Handler erhält den Interrupt-Kontext und den softc-Zeiger.

### 11.9 15-Way Interrupt Handler — `interrupt_handler_15way` (0x10304c)

Sekundäre Verteilung für die 15 Interruptquellen. Behandelt:
- GPU-Abschlussinterrupts
- DMA-Abschlussinterrupts
- Fehler-/Fault-Interrupts
- Timer-Interrupts
- Kontextwechsel-Interrupts

### 11.10 8-Way Event Router — `event_router_8way` (0x102d18)

Leitet 8 Ereignistypen über die DRAM-Sprungtabelle bei 0x191885F weiter:
- Ringpufferereignisse (Aktualisierungen von Head/Tail)
- Abschlussereignisse
- Fehlerereignisse
- Steuerungsereignisse

### 11.11 Resource 6-Channel Init — `resource_6ch_init` (0x104f14)

Initialisiert 6 GPU-Ressourcenkanäle für den Kontextwechsel:

```c
for (i = 0; i < 6; i++) {
    channel[i].state = 0;
    channel[i].context = NULL;
    channel[i].ring_base = base + i * stride;
}
```

**Durch drei unabhängige Quellen bestätigt**: Ring-Dump, dieser Initialisierer
und die Ereignisverteilungsfunktion verweisen alle auf genau 6 Kanäle.

### 11.12 Resource Event Dispatch — `resource_event_dispatch` (0x1050a0)

Zweipfad-Verteilung über DRAM-Tabellen bei 0x1918886 (gerade) und 0x191888C
(ungerade). Leitet Ressourcenereignisse anhand der Parität der Ressourcen-ID an
kanalspezifische Handler weiter.

### 11.13 Privileged DMA Map — `dma_map_privileged` (0x105ec4)

Erstellt privilegierte DMA-Zuordnungen mit gesetztem Bit 48:

```c
target = 0xD6000000 | (resource_id & 0x7FFF);
pte_flags = pte_flags | (1ULL << 48);    // privileged bit
```

**Sicherheitsbefund**: Das privilegierte Bit (Bit 48) gewährt erweiterten
DMA-Zugriff. Zieladressen verwenden das Format 0xD6000000 | resource_id und
ermöglichen bis zu 32K unterschiedliche privilegierte Ressourcen.

### 11.14 Resource Slot Allocator — `resource_slot_alloc` (0x1064d4)

Allokiert Ressourcenslots aus einer Freiliste mit Bereichsprüfung:

```c
if (slot_index >= max_slots) return -1;
slot = &slot_table[slot_index];
slot->in_use = 1;
slot->owner_authid = current_authid;
```

### 11.15 IOMMU 2nd-Level PT Mapper — `iommu_2ndlvl_pt_mapper` (0x106640)

Ordnet Einträge der IOMMU-Seitentabelle zweiter Ebene mit 16-KiB-Granularität
(0x4000) zu:

```c
pte_offset = (va >> 14) & 0x7FF;          // 11-bit index, 16KB pages
pte_base = pt_base + pte_offset * 8;      // 8 bytes per PTE
*pte_base = pa | flags;                    // Write PTE
DC_CVAC(pte_base);                         // Cache clean
```

Beobachtete PTE-Deskriptorformate:
- `0x200000000000003`: Gültiges Blatt (Lesen/Schreiben, nicht gecacht)
- `0x200000000000103`: Gecachtes Blatt (Lesen/Schreiben, gecacht)
- `0x200000000002003`: Tabellenzeiger der zweiten Ebene
- `0xc8000000000486`: Poison-Wert (freigegebener Eintrag)

### 11.16 DMA Transfer Cache-Coherent — `dma_xfer_cache_coherent` (0x108638)

DMA-Transfer mit Durchsetzung der Cache-Kohärenz:

```c
// Before DMA read: invalidate cache
DC_CIVAC_range(buffer, size);
DataSynchronizationBarrier();

// Before DMA write: clean cache
DC_CVAC_range(buffer, size);
DataSynchronizationBarrier();
```

**DMA-Adressverschleierung**: XOR von Bit 19, wenn `address >> 19 >= 0x99`.
**Prüfung des DMA-Schreibbereichs**: auf `[0x4000000, 0xFC000000]` beschränkt.

### 11.17 Bitmap Iterator Invalidate — `bitmap_iter_invalidate` (0x10811c)

Verwendet Kernighans Bit-Löschalgorithmus zur TLB-Invalidierung:

```c
while (bitmap != 0) {
    lowest_bit = bitmap & (-bitmap);       // isolate lowest set bit
    bitmap = bitmap & (bitmap - 1);        // Kernighan's clear
    // ... invalidate TLB entry for this bit position
}
```

Verwendet außerdem CTZ über RBIT + LZCOUNT — ein Muster aus der Zeit vor ARMv8.1,
um nachgestellte Nullen ohne dedizierte CTZ-Instruktion zu zählen.

### 11.18 6-Way Channel Dispatch — `channel_dispatch_6way` (0x108d8c)

Verteilt Operationen über die DRAM-Sprungtabelle bei 0x1918892 auf 6 Kanäle.
Jeder Kanal besitzt einen unabhängigen Zustand und kann Befehle gleichzeitig verarbeiten.

### 11.19 Hardware Register Setup — `hw_register_setup` (0x102044)

Konfiguriert Hardware-Register während der Initialisierung:

```c
*(uint *)0x020C1000 = config;              // Configuration register
bit31 = (*(uint *)0x020C1000 >> 31) & 1;  // Extract bit 31
*(uint *)0x10271880 = base_value;          // Base register
```

### 11.20 Complete Hardware Register Catalog

| Adresse | Register | Funktion |
|---------|----------|----------|
| 0x02010058 | Timer LO | Hardware-Timer (niedrige 32 Bit) |
| 0x0201005C | Timer HI | Hardware-Timer (hohe 32 Bit) |
| 0x02060000 | Engine-Status | Bit 1 = Engine bereit |
| 0x02060010 | Abschluss 2 | Abschlusszähler (3-Wege-Synchronisierung) |
| 0x02060018 | Doorbell | Head-Zeiger des Befehlsrings |
| 0x020C1000 | Konfiguration | Konfiguration (Extraktion von Bit 31) |
| 0x020C7000 | Abschluss 1 | Abschlusszähler (3-Wege-Synchronisierung) |
| 0x02290298 | Abschluss 3 | Abschlusszähler (3-Wege-Synchronisierung) |
| 0x10271880 | Basisregister | Basisregister für Adressberechnung |

### 11.21 Adressen der DRAM-Sprungtabellen

| Adresse | Tabelle | Einträge | Verwendet von |
|---------|-------|---------|---------|
| 0x191885F | Ereignisrouter | 8 | event_router_8way |
| 0x1918867 | Interruptverteilung | 15 | interrupt_handler_dispatch |
| 0x191887C | Befehlsverteilung | 10 | cmd_dispatch_table_10 |
| 0x1918886 | Ressourcenereignisse (gerade) | var | resource_event_dispatch |
| 0x191888C | Ressourcenereignisse (ungerade) | var | resource_event_dispatch |
| 0x1918892 | Kanalverteilung | 6 | channel_dispatch_6way |

---

## 12. DWARF-Querverweise — interne Sony-Symbolnamen

Abgleich der EL3-Dump-Dekompilierung mit DWARF-Symbolen aus `a53_dwarf`
und `a53_0100.elf` (Firmware 01.00), die vollständige Sony-Debugsymbole enthalten.

### 12.1 Sony-Klassenhierarchie (aus DWARF)

Das A53-IOMMU-/GPU-Subsystem verwendet eine C++-Klassenhierarchie:

```
A53::MMC::MmController                    // Main IOMMU controller
  ├── A53::MMC::MmController::execute()   // Main execution loop
  ├── A53::MMC::MmController::executeCommands()
  ├── A53::MMC::MmController::allocateCommandsToPipeline()
  ├── A53::MMC::MmController::updatePtdmaQueues()
  └── ...

A53::MMC::MmPipelineApp                   // Pipeline stage manager
  ├── allocateCommandToPipeline_Map()     // Map operation
  ├── allocateCommandToPipeline_Unmap()   // Unmap operation
  ├── allocateCommandToPipeline_MultiMap() // Multi-map
  ├── allocateCommandToPipeline_MapDirect() // Direct map
  ├── updateMap() / updateUnmap() / updateMultimap()
  ├── executePdeStage()                   // PDE pipeline stage
  ├── executePteAndGpuVmPtStage_Map()     // PTE pipeline stage
  ├── executeDvmStage_Map()               // DVM stage
  └── submitDvmTlbi()                     // TLB invalidation
```

### 12.2 Key DWARF Functions and Their EL3 Dump Equivalents

| DWARF-Name (01.00) | DWARF-Adresse | Entsprechung im EL3-Dump | EL3-Adresse |
|---------------------|------------|---------------------|----------|
| `syshub_init` | 0x1140C0 | — (SRAM only) | — |
| `syshub_tlb_init_iommu` | 0x114198 | — (SRAM only) | — |
| `mp4_timer_get_cnt` | 0x114868 | `hw_timer_read_64` | 0x1014AC |
| `gic_read_GICC_IAR` | 0x113784 | (interrupt path) | 0x102EB4 |
| `mmu_page_table_map_range_be` | 0x111BDC | `iommu_2ndlvl_pt_mapper` | 0x106640 |
| `mmu_page_table_get_ppte` | 0x111B04 | (PTE accessor) | 0x10CD40 |
| `aarch64_DC_CIVAC_range_be` | 0x1184B8 | `dma_xfer_cache_coherent` | 0x108638 |
| `mm_controller_dram_entry` | 0x06003DA4 | — (DRAM) | — |
| `A53::MMC::executeDvmIommu` | 0x0600432C | — (DRAM) | — |
| `A53::MMC::submitDvmTlbi` | 0x0600403C | `tlb_invalidate` | 0x1113F8 |
| `A53::MMC::vaAttributeToPte` | 0x0600B04C | `iommu_pte_writer_core` | 0x10CD40 |
| `A53::MMC::vaAttributeToPde` | 0x0600AAD8 | `pte_attr_modifier` | 0x110934 |
| `el3_boot` | 0x108034 | `main_engine_tick` | 0x1010F0 |
| `el0_support` | 0x10A894 | — (SRAM only) | — |
| `mp4_iommu_map_info_print` | 0x110E30 | — (debug only) | — |

### 12.3 DWARF Type Definitions (Security-Relevant)

Aus den DWARF-Debuginformationen stammen die von Sony definierten Typen für IOMMU-Operationen:

```c
// PTE pipeline ring types
MmControllerPipelinePdeRing              // Page Directory Entry ring
MmControllerPipelinePte16KiBRing         // 16 KiB PTE ring
MmControllerPipeline16KiBPagePresentBitsRing  // Page present bitmap
MmControllerPipelineGpuVmPde0Ring        // GPU VM PDE level 0
MmControllerPipelineGpuVmPt0Ring         // GPU VM PT level 0
MmControllerPipelineGpuVmPt1Ring         // GPU VM PT level 1
MmControllerPipelineGcrPageLockRing      // GCR page lock ring
MmControllerPipelineFreePtRing           // Free page table ring

// Key structures
MmController_BootConfiguration           // Boot config for MM controller
IoController_BootConfiguration           // Boot config for IO controller
ControllerRings                          // Ring buffer set
ControllerStaticConfiguration            // Static config
PtdmaVqState                             // PTDMA virtual queue state
```

### 12.4 DVM/IOMMU Pipeline Stages (from DWARF)

Die DWARF-Informationen zeigen, dass die IOMMU als mehrstufige Pipeline arbeitet:

```
Stufe 1: PDE (Page-Directory-Eintrag)
  → executePdeStage() / checkPdeStageCompletion()
  → Liest/schreibt PDE per DMA aus der DRAM

Stufe 2: PTE + GPU-VM-Seitentabelle
  → executePteAndGpuVmPtStage_Map()
  → Schreibt gleichzeitig 16-KiB-PTEs und GPU-VM-Seitentabellen
  
Stufe 3: GCR (Graphics-Cache-Bereich)
  → handleGcr() / issueGcr() / notifyGcrCompletion()
  → Seitensperrung für Cache-Kohärenz

Stufe 4: DVM-TLBI (TLB-Invalidierung)
  → submitDvmTlbi() / notifyDvmTlbiCompletion()
  → Invalidiert veraltete TLB-Einträge nach Änderungen an Zuordnungen

Stufe 5: Abschluss
  → handleCommandCompleted() / setCommandRingExecutingCommandCompleted()
  → Signalisiert dem Host den Abschluss über den Completion-Ring
```

### 12.5 Security Implications from DWARF Cross-Reference

1. **Die Pipeline-Komplexität schafft Race-Fenster**: Aufgrund der fünf Stufen
   wird eine Zuordnungsänderung erst wirksam, wenn alle Stufen abgeschlossen sind.
   Zwischen Stufe 2 (PTE-Schreibvorgang) und Stufe 4 (TLB-Invalidierung) können
   veraltete TLB-Einträge weiterhin alte Zuordnungen bereitstellen.

2. **Umgehung der GCR-Seitensperre**: Der GcrPageLockRing verwaltet gesperrte
   Seiten. Wird die Sperre einer Seite während einer Zuordnungsänderung nicht
   korrekt gehalten, könnte gleichzeitiges DMA unter der alten Zuordnung auf
   die Seite zugreifen.

3. **Referenzzählung bei Mehrfachzuordnungen**: `increment16KiBPaPageMultimapCount`
   und `decrement16KiBPaPageMultimapCount` zählen, wie viele VA-Zuordnungen auf
   dieselbe PA zeigen. Ein Unterlauf beim Dekrementieren würde eine weiterhin
   zugeordnete Seite freigeben.

4. **Kontextwechsel während der Pipeline**: `updateSaveContext` /
   `updateRestoreContext` können mitten in der Pipeline erfolgen. Wird der
   Pipeline-Zustand nicht korrekt gespeichert, könnte ein wiederhergestellter
   Kontext veraltete Pipeline-Einträge übernehmen.

5. **Reihenfolge der PTDMA-Rückrufe**: DMA-Abschlussrückrufe
   (`callback_dmaCmdCompleted`, `callback_dmaReadCmdCompleted`,
   `callback_dmaWriteCmdCompleted`) müssen in der richtigen Reihenfolge ausgeführt
   werden. Falsch geordnete Rückrufe könnten PTE-Schreibvorgänge vor der
   PDE-Allokation auslösen.

### 12.6 Complete Ghidra Symbol Table (25 Functions Renamed)

| Adresse | Ghidra-Symbol | Sony-Entsprechung | Subsystem |
|---------|--------------|-----------------|-----------|
| 0x100098 | free_list_init | (Initialisierungsfunktionen) | Speicher |
| 0x1010F0 | main_engine_tick | el3_boot variant | Core |
| 0x1014AC | hw_timer_read_64 | mp4_timer_get_cnt | Timer |
| 0x1014D0 | cmd_ring_consumer | (Ring-Konsument) | Befehl |
| 0x1015F0 | completion_ring_consumer | (Abschlusssynchronisierung) | Befehl |
| 0x102044 | hw_register_setup | (HW-Initialisierung) | Konfiguration |
| 0x102458 | authid_gate_cmd_dispatch | (AUTHID-Sperre) | Sicherheit |
| 0x102D18 | event_router_8way | (event dispatch) | Dispatch |
| 0x102EB4 | interrupt_handler_dispatch | GIC-Handler | Interrupt |
| 0x10304C | interrupt_handler_15way | (15-Wege-Handler) | Interrupt |
| 0x1031B4 | gpu_ctx_save_restore | updateSaveContext | Kontext |
| 0x103464 | authid_gated_audit_log | (Audit-Protokollierer) | Sicherheit |
| 0x103DA8 | cmd_dispatch_table_10 | (10-cmd table) | Dispatch |
| 0x104F14 | resource_6ch_init | (6-Kanal-Initialisierung) | Ressource |
| 0x1050A0 | resource_event_dispatch | (Ereignisverteilung) | Ressource |
| 0x105758 | multi_resource_ctx_handler | (mehrere Ressourcen) | Ressource |
| 0x105EC4 | dma_map_privileged | (privileged DMA) | IOMMU |
| 0x1064D4 | resource_slot_alloc | (Slot-Allokation) | Ressource |
| 0x106640 | iommu_2ndlvl_pt_mapper | mmu_page_table_map | IOMMU |
| 0x107B08 | pt_bitmap_allocator_2nd | (Bitmap-Allokation) | IOMMU |
| 0x108208 | tlb_invalidate_core | (TLB inval core) | IOMMU |
| 0x108638 | dma_xfer_cache_coherent | DC_CIVAC/CVAC | DMA |
| 0x10811C | bitmap_iter_invalidate | (Kernighan iter) | IOMMU |
| 0x108D8C | channel_dispatch_6way | (6ch dispatch) | Dispatch |
| 0x109744 | page_alloc_scheduler | (Seitenallokation) | IOMMU |
| 0x10C9AC | gpu_fence_wait | (GPU fence/500ms) | GPU |
| 0x10CD40 | iommu_pte_writer_core | vaAttributeToPte | IOMMU |
| 0x10E06C | mmap_cmd_handler | (mmap handler) | IOMMU |
| 0x110934 | pte_attr_modifier | vaAttributeToPde | IOMMU |
| 0x1113F8 | tlb_invalidate | submitDvmTlbi | IOMMU |
| 0x11149C | iommu_pt_manager | (PT manager) | IOMMU |
| 0x115AD8 | iommu_unmap_handler | (unmap handler) | IOMMU |
| 0x10182C | cmd_ring_processor | (Ringverarbeitung) | Befehl |

---

## 13. EL3-Dekompilierung, Runde 3: Befehlspipeline und PTE-Erstellung

### 13.1 Command Parameter Decoder (0x1036E4 → pipeline_entry_create)

Erstellt Pipeline-Einträge durch Aufruf der DRAM-Funktionen bei 0x0051B194 und
0x0051E670. Leitet Befehlsparameter in die IOMMU-Pipeline-Infrastruktur.

### 13.2 Ring Buffer Compaction (0x10397C → ring_compaction_defrag)

Defragmentiert den Befehlsring durch Kompaktierung der Einträge und verwaltet
währenddessen den PTE-Lebenszyklus. Behandelt den Ringumlauf und verknüpft noch
aktive Einträge erneut.

### 13.3 MAP Command PTE Constructor (0x104158 → map_cmd_pte_construct)

**Sicherheitskritisch**: Erstellt IOMMU-PTEs aus MAP-Befehlen:
- **PA-Bereichsprüfung**: Prüft die PA gegen den zulässigen Host-Bereich `[softc+0x2E8, softc+0x2F0]`
- Erzwingt eine **16-KiB-Granularität** (Schrittweite 0x4000)
- **Berechtigungsdurchsetzung**: 3 Berechtigungsmodi aus Parameterbits
- **Behandlung des Privilegienbits**: Sonderpfade für privilegierte und nicht privilegierte PTEs
- Gibt Fehler 0x8088 (Bereich), 0x808E (Berechtigung), 0x808F (Validierung) zurück

### 13.4 MAP Direct Pipeline Entry (0x104384 → map_direct_pipeline_entry)

Innere Pipeline-Funktion: erstellt nach der Validierung den eigentlichen
MAP-Eintrag. Übergibt der Pipeline die physische Adresse und Berechtigungsbits.

### 13.5 Page Permission Bitmap Lookup (0x106B4C → page_permission_bitmap_get)

Gibt den 2-Bit-Berechtigungswert pro Seite aus einer Bitmap bei softc+0x34 zurück:
- 0 = nicht zugeordnet
- 1 = schreibgeschützt
- 2 = nur schreibbar
- 3 = les- und schreibbar

### 13.6 Page Deallocator with 4-Bitmap System (0x106C08 → page_dealloc_bitmap_clear)

Löscht den Seitenzustand in **4 separaten Bitmap-Arrays**:
- Bitmap +0x04: Allokationsverfolgung
- Bitmap +0x08: Nutzungsverfolgung
- Bitmap +0x0C: Verfolgung geänderter Seiten
- Bitmap +0x10: Verfolgung der Schreibberechtigung

**Sicherheitsauswirkung**: Durch das Design mit 4 Bitmaps wird der Seitenzustand
feingranular verfolgt. Ein Race zwischen Freigabe und DMA-Abschluss könnte
veraltete Zuordnungen hinterlassen, wenn die Bitmaps nicht atomar aktualisiert werden.

### 13.7 Free List Operations (0x106D48, 0x106D88 → freelist_remove_node, freelist_insert_node)

Operationen für doppelt verkettete Listen zur Verfolgung freier Seiten:
- **Entfernen**: Löst einen Knoten aus der Freiliste bei param_1+0x3C und aktualisiert Vorwärts-/Rückwärtszeiger
- **Einfügen**: Fügt einen Knoten mit Steuerung der Kopf-/Endposition über param_4 ein

Beide verwenden gepackte 16-Bit-Knotenindizes in einer Tabellenstruktur.

### 13.8 IOMMU Page Table Update Engine (0x10ECC4 → iommu_pt_update_engine)

**DIE GRÖSSTE FUNKTION DER FIRMWARE (~2500 Zeilen)**. Sie bildet den Kern des
IOMMU-Subsystems und entspricht `A53::MMC::MmPipelineApp::updateMap` in DWARF:

**PTE-Deskriptorformate**:
- `0x900000000000005`: Seitentabellenzeiger (zweite Ebene)
- `0x0F0000000000007`: Verzeichniseintrag der ersten Ebene
- `0x200000000000003`: Gültige PTE-Blattzuordnung
- `0x200000000000103`: Gecachte PTE-Blattzuordnung

**Zwei Haupt-Codepfade**:
1. **Erstzuordnung** (Bit 0x36 gesetzt): Allokiert neue Seitentabelleneinträge,
   erstellt PTEs der zweiten Ebene und verknüpft sie mit PDEs der ersten Ebene
2. **Erneute Zuordnung**: Aktualisiert vorhandene PTEs und behandelt Berechtigungsänderungen

**Operationen pro Zuordnung**:
- 4 separate DMA-Schreibvorgänge in die DRAM über dma_write_scrambled (0x10C294)
- Vollständiger Cache-Kohärenzzyklus: DC_CVAC → DSB → DMA → DC_CIVAC → DSB
- Seitenallokation über 0x107758
- Bitmap-Scan mit RBIT+LZCOUNT (CTZ-Muster aus der Zeit vor ARMv8.1)
- Mehrstufiger Aufbau der Seitentabelle: 16-KiB-Seiten + 2-MiB-Superseiten

**PA-Bereichsprüfung**: Zweifache Prüfung gegen `[softc+0x2E8, softc+0x2F0]` und
`[softc+0x2E8, softc+0x300]` — zwei Prüfbereiche für unterschiedliche Zuordnungsmodi.

### 13.9 Completion Ring Event Processor (0x10C3E4 → completion_ring_processor)

Verarbeitet GPU-Befehlsabschlüsse aus dem Hardware-Completion-Ring:
- Durchläuft Ringeinträge ab softc+0x580
- Prüft den Befehlstyp anhand von Bit 29
- **Typ 0x1E**: Fehlermeldung → ruft DRAM-Funktion 0x100E48 auf
- **Typ 0x15**: Abschlussrückruf → ruft DRAM-Funktion 0x0051E2D4 auf
- Löscht verarbeitete Einträge durch Schreiben von 0

---

## 14. EL3-Dekompilierung, Runde 4: DMA-Primitive und Engine-Kern

### 14.1 DMA Read with Address Scrambling (0x10C168 → dma_read_scrambled)

Die grundlegende DMA-Leseprimitivfunktion:
```
Address scrambling: addr[19:0] ^= 0x80000  when (addr >> 19) >= 0x99
```
- Ruft für den eigentlichen Transfer die DRAM-Funktion 0x0051B000 auf
- **Ausrichtungsprüfung**: 8-Byte-ausgerichtet, maximal 256 Byte pro Transfer
- Referenzzähler bei descriptor+0x0E (muss ungleich null sein)
- Verringert den Referenzzähler nach dem Transfer

### 14.2 DMA Write with Address Scrambling (0x10C294 → dma_write_scrambled)

Die grundlegende DMA-Schreibprimitivfunktion mit **Bereichsprüfung**:
```
PA range check:
  (addr & 0xFFFF000000000000) == 0x1000000000000  (special flag)
  OR
  addr + size < 0xFC000001  AND  addr >> 0x1A != 0  (range: [0x4000000, 0xFC000000])
```
- Dieselbe Adressverschleierung wie beim DMA-Lesevorgang
- Referenzzähler bei descriptor+0x2E
- Gibt bei fehlgeschlagener Bereichsprüfung 0xFFFFFFFF zurück

### 14.3 DMA Write Direct — No Scrambling (0x10C348 → dma_write_direct)

**Alternativer DMA-Schreibpfad OHNE Adressverschleierung**:
- Dieselbe PA-Bereichsprüfung wie dma_write_scrambled
- Ruft DRAM-Funktion 0x0051BE34 statt 0x0051B000 auf
- Wird für Seitentabellenaktualisierungen verwendet, die unveränderte Adressen ansprechen
- **Sicherheitsauswirkung**: Zwei getrennte DMA-Schreibpfade mit unterschiedlichen
  Adressumwandlungen — der verschleierte Pfad für Daten, der direkte Pfad für Metadaten

### 14.4 DMA Read with Error Tracking (0x10C1EC → dma_read_error_track)

Variante von dma_read_scrambled, die zusätzlich Fehlerverfolgungseinträge löscht:
- Maskiert das Ergebnis nach dem DMA-Transfer mit descriptor+0x10
- Löscht das Fehlerbit im Verfolgungsarray bei param_3[0] + (result >> 5) * 4
- Wird für DMA-Lesevorgänge zur Fehlerbehebung verwendet

### 14.5 Batch TLB Invalidation (0x10CC9C → tlb_invalidate_batch)

Invalidiert N aufeinanderfolgende 16-KiB-Seiten über tlb_invalidate_core:
- Löscht optional über FUN_05F60 die Seitenberechtigungen (Flag-Bit 0)
- Verwendet softc+0x2E0 als Basisadresse für TLB-Operationen
- Schrittweite 0x4000 pro Seite (16-KiB-Granularität bestätigt)

### 14.6 Engine Polling Loop (0x10C9B8 → engine_polling_loop)

**DIE ZENTRALE HARDWARE-INTERAKTIONSSCHLEIFE** — der Herzschlag der IOMMU-Engine:

**Bei jeder Iteration abgefragte Hardware-Register**:
| Register | Zweck |
|----------|---------|
| 0x02010058/5C | 64-Bit-Hardware-Timer |
| 0x02002000 | Engine-Status (Bit 1: Dienst erforderlich) |
| 0x02001000 | DMA-Status (Bit 1: Abschluss bereit) |
| 0x02060018 | Doorbell des Befehlsrings / Head-Zeiger |
| 0x020C7000 | Abschlusszähler 1 |
| 0x02060010 | Abschlusszähler 2 |
| 0x02290298 | Abschlusszähler 3 |
| 0x022902F8 | Fehler-/Statusflags |

**Ablauf der Schleife**:
1. Prüft den Fehlerstatus (Muster 0x800C0000)
2. Verarbeitet den Completion-Ring über completion_ring_processor()
3. Gleicht 3 Abschlusszähler ab: `min(0x020C7000, 0x02060010, 0x02290298)`
4. Aktualisiert die Doorbell des Befehlsrings bei 0x02060018
5. Prüft auf Fehlerflags bei 0x022902F8
6. **Zeitüberschreitung nach 500 ms**: wechselt zum DRAM-Panic-Handler 0xFB622C68

**Sicherheitsauswirkung**: Wegen der Zeitüberschreitung nach 500 ms mit Panic-Fallback
könnte ein Denial-of-Service-Angriff auf die Abschlusszähler den Panic-Pfad auslösen.

### 14.7 Command Completion Notify (0x10CA50 → cmd_completion_notify)

Schließt Befehle endgültig ab:
- Leert Befehls- und Completion-Ring (wartet, bis head == tail)
- Leitet anhand von Bit 48 in param_8 entweder an DRAM-Funktion 0x01970AE8 oder 0x01970C00 weiter
- Protokolliert den Abschluss mit umfangreichen Metadaten einschließlich Berechtigungsbits

### 14.8 Ring Empty Check (0x10CA28 → ring_empty_check)

Einfache Bedingung: Gibt true zurück, wenn `(*ptr ^ *ptr >> 8) & 0xFF == 0`.
Vergleicht Ring-Head- und -Tail-Zeiger, die in einem 32-Bit-Wort gepackt sind.

### 14.9 Ring Range Validator (0x10A614 → ring_range_validator)

Prüft die Schreibposition anhand der Ringgrenzen:
- Gibt bei Erfolg 0 und bei Überlauf 3 zurück
- Klassische Grenzprüfung eines Ringpuffers mit Behandlung des Umlaufs

### 14.10 Ring Entry Encoder (0x10A684 → ring_entry_encoder)

Kodiert einen Befehl in einen Ringeintrag:
- Schreibt über DRAM-Funktion 0x019770C4 **7 Felder** pro Eintrag:
  - Feld 0: Adressierungsflag
  - Feld 1: Berechtigungsflag
  - Feld 2: Dirty-Flag
  - Feld 3: Schreibfreigabe-Flag
  - Felder 4–6: Konfigurationsflags
- Adressumsetzung durch 22-Bit-Maskierung
- Schreibt die physische Adresse nach `base + slot * 4`
- Optionale sekundäre Adresse bei `base + offset + slot * 4`

### 14.11 Page Range DMA Initiator (0x10A928 → page_range_dma_init)

Berechnet die Seitenanzahl und startet einen gebündelten DMA-Transfer:
- Wendet die DMA-Adressrückumwandlung an (dasselbe XOR von Bit 19)
- Verwendet eine konfigurierbare Verschiebung für die Seitengröße aus den Deskriptorbits 0–3
- Ruft die Batch-Übermittlung bei 0x108ED0 auf

### 14.12 Map Pipeline Executor (0x1091A0 → map_pipeline_executor)

**Pipeline-Hauptfunktion mit 13 Parametern** (entspricht `A53::MMC::MmPipelineApp::mapCommand`):
1. Prüft den Ringzustand (Head-/Tail-/Grenzprüfungen)
2. Berechnet den Transferbereich anhand der Ringeinträge
3. Optionaler Callback-Filter (Funktionszeiger param_13)
4. Führt den DMA-Transfer über FUN_1089C4 aus
5. Aktualisiert den Ring-Head-Zeiger
6. Signalisiert bei Auslösung den Abschluss über DRAM-Funktion 0x0051BDEC

### 14.13 DMA Command Dispatchers (0x10AA6C, 0x10A9D4)

Kanalspezifische Befehlsrouter:
- **Typ 1**: Weiterleitung an map_pipeline_executor oder page_alloc_scheduler
- **Typ 2/3**: Weiterleitung an einfachere Batch-Befehlspfade
- **Sonstige**: Rückgabe 0xFFFFFFFF (ungültiger Befehl)

### 14.14 6-Channel Virtual Table Pattern

Der Bereich 0x10A000–0x10C000 enthält **kanalspezifische Kopien** identischer Funktionen:

| Funktion | Kanal 1 | Kanal 2 | Kanal 3 |
|----------|--------|--------|--------|
| page_range_dma_init | 0x10A928 | 0x10AE30 | 0x10B154 |
| batch_submit | 0x10B5D4 | 0x10BBD8 | 0x10C0BC |
| dma_cmd_dispatch | 0x10AA6C | 0x10A9D4 | (others) |

Jeder Kanal ist eine `MmPipelineApp`-Instanz mit virtuellen Methodenslots.
Die Batch-Übermittler unterscheiden sich nur darin, welchen Statusprüfer sie
verwenden (FUN_037CC oder FUN_037E0), entsprechend unterschiedlichen Hardware-Abschlusspfaden.

### 14.15 Resource Reclaim GC (0x1090B8 → resource_reclaim_gc)

Garbage Collector für DMA-Ressourcen:
- Durchläuft die Rückgewinnungsliste bei param_1+0x20
- Sucht Einträge über DRAM-Funktion 0x0197C9CC (Feld 6)
- Löscht Feld 6 für jeden gefundenen Slot
- Extrahiert die 22-Bit-Teiladresse und gibt sie über DRAM-Funktion 0x0197CAB8 frei
- Gibt 1 zurück, wenn Ressourcen zurückgewonnen wurden

---

## 15. Vollständige Ghidra-Symboltabelle (56+ Funktionen)

| Adresse | Ghidra-Symbol | Subsystem | Runde |
|---------|--------------|-----------|-------|
| 0x100098 | free_list_init | Speicher | R1 |
| 0x1010F0 | main_engine_tick | Core | R1 |
| 0x1014AC | hw_timer_read_64 | Timer | R2 |
| 0x1014D0 | cmd_ring_consumer | Befehl | R2 |
| 0x1015F0 | completion_ring_consumer | Befehl | R2 |
| 0x10182C | cmd_ring_processor | Befehl | R2 |
| 0x102044 | hw_register_setup | Konfiguration | R2 |
| 0x102458 | authid_gate_cmd_dispatch | Sicherheit | R2 |
| 0x102D18 | event_router_8way | Dispatch | R2 |
| 0x102EB4 | interrupt_handler_dispatch | Interrupt | R2 |
| 0x10304C | interrupt_handler_15way | Interrupt | R2 |
| 0x1031B4 | gpu_ctx_save_restore | Kontext | R2 |
| 0x103464 | authid_gated_audit_log | Sicherheit | R2 |
| 0x1036E4 | pipeline_entry_create | Befehl | R3 |
| 0x103DA8 | cmd_dispatch_table_10 | Dispatch | R2 |
| 0x10397C | ring_compaction_defrag | Befehl | R3 |
| 0x104158 | map_cmd_pte_construct | IOMMU | R3 |
| 0x104384 | map_direct_pipeline_entry | IOMMU | R3 |
| 0x104F14 | resource_6ch_init | Ressource | R2 |
| 0x1050A0 | resource_event_dispatch | Ressource | R2 |
| 0x105758 | multi_resource_ctx_handler | Ressource | R2 |
| 0x105EC4 | dma_map_privileged | IOMMU | R2 |
| 0x1064D4 | resource_slot_alloc | Ressource | R2 |
| 0x106640 | iommu_2ndlvl_pt_mapper | IOMMU | R2 |
| 0x106B4C | page_permission_bitmap_get | IOMMU | R3 |
| 0x106C08 | page_dealloc_bitmap_clear | IOMMU | R3 |
| 0x106D48 | freelist_remove_node | Speicher | R3 |
| 0x106D88 | freelist_insert_node | Speicher | R3 |
| 0x107B08 | pt_bitmap_allocator_2nd | IOMMU | R2 |
| 0x10811C | bitmap_iter_invalidate | IOMMU | R2 |
| 0x108208 | tlb_invalidate_core | IOMMU | R2 |
| 0x108638 | dma_xfer_cache_coherent | DMA | R2 |
| 0x108D8C | channel_dispatch_6way | Dispatch | R2 |
| 0x1090B8 | resource_reclaim_gc | Ressource | R4 |
| 0x1091A0 | map_pipeline_executor | IOMMU | R4 |
| 0x109744 | page_alloc_scheduler | IOMMU | R2 |
| 0x10A614 | ring_range_validator | Befehl | R4 |
| 0x10A684 | ring_entry_encoder | Befehl | R4 |
| 0x10A928 | page_range_dma_init | IOMMU | R4 |
| 0x10A9D4 | dma_cmd_dispatch_chan2 | Dispatch | R4 |
| 0x10AA6C | dma_cmd_dispatch | Dispatch | R4 |
| 0x10AE30 | page_range_dma_init_chan2 | IOMMU | R4 |
| 0x10AF7C | dma_cmd_handler_type2 | Dispatch | R4 |
| 0x10B154 | page_range_dma_init_chan3 | IOMMU | R4 |
| 0x10B5D4 | batch_submit_chan_a | DMA | R4 |
| 0x10BBD8 | batch_submit_chan_b | DMA | R4 |
| 0x10C0BC | batch_submit_chan_c | DMA | R4 |
| 0x10C168 | dma_read_scrambled | DMA | R4 |
| 0x10C1EC | dma_read_error_track | DMA | R4 |
| 0x10C294 | dma_write_scrambled | DMA | R4 |
| 0x10C348 | dma_write_direct | DMA | R4 |
| 0x10C3E4 | completion_ring_processor | Befehl | R3 |
| 0x10C9AC | gpu_fence_wait | GPU | R2 |
| 0x10C9B8 | engine_polling_loop | Core | R4 |
| 0x10CA28 | ring_empty_check | Befehl | R4 |
| 0x10CA50 | cmd_completion_notify | Befehl | R4 |
| 0x10CC9C | tlb_invalidate_batch | IOMMU | R4 |
| 0x10CD40 | iommu_pte_writer_core | IOMMU | R2 |
| 0x10E06C | mmap_cmd_handler | IOMMU | R2 |
| 0x10ECC4 | iommu_pt_update_engine | IOMMU | R3 |
| 0x110934 | pte_attr_modifier | IOMMU | R2 |
| 0x1113F8 | tlb_invalidate | IOMMU | R2 |
| 0x11149C | iommu_pt_manager | IOMMU | R2 |
| 0x115AD8 | iommu_unmap_handler | IOMMU | R2 |

### 15.1 Function Coverage by Subsystem

| Subsystem | Funktionen | Abdeckung |
|-----------|-----------|----------|
| IOMMU | 20 | Lebenszyklus der Seitentabelle: erstellen → schreiben → aktualisieren → invalidieren → Zuordnung aufheben |
| DMA | 7 | Lese-/Schreibprimitive, verschleiert/direkt, Batch, Fehlerverfolgung |
| Befehle | 10 | Ringverwaltung, Kodierung, Verarbeitung, Abschluss, Validierung |
| Dispatch | 7 | Mehrkanal-Routing, Ereignisverteilung, 6-/8-/15-Wege-Tabellen |
| Ressourcen | 5 | Slot-Allokation, Rückgewinnungs-GC, 6-Kanal-Initialisierung, Kontextverwaltung |
| Core | 2 | Haupttakt der Engine, Engine-Abfrageschleife |
| Sicherheit | 2 | AUTHID-Sperre, Audit-Protokollierer |
| Kontext | 1 | GPU-Kontext speichern/wiederherstellen |
| Interrupt | 2 | 15-Wege-Handler, Verteilung |
| Konfiguration | 1 | HW-Registerkonfiguration |
| Timer | 1 | 64-Bit-HW-Timer-Lesezugriff |
| Speicher | 3 | Freiliste initialisieren/einfügen/entfernen |
| GPU | 1 | Fence-Warten (Zeitüberschreitung nach 500 ms) |

### 15.2 Firmware DMA Address Transform — Observed in Selected Helpers

Alle DMA-Primitiven wenden dieselbe Umwandlung an:
```
if (addr >> 19) >= 0x99:
    scrambled = addr[19:0] ^ 0x80000
else:
    scrambled = addr[19:0]
```

Das Bit-19-XOR ist eine Adressumwandlung, die von den analysierten A53-Firmware-
Hilfsfunktionen (`dma_read_scrambled`, `dma_write_scrambled`, `dma_read_error_track`,
`page_range_dma_init`) angewandt wird. Der Pfad `dma_write_direct` überspringt sie
für seinen Metadatenfall. Daraus folgt nicht, dass DRAM-Bytes im Ruhezustand
verschleiert sind oder dass x86-Lesezugriffe über `kernel_copyout()` diese
Umwandlung durchlaufen.

### 15.3 DMA Write Range Validation

Sowohl der verschleierte als auch der direkte Schreibpfad erzwingen:
```
VALID if:
  (addr & 0xFFFF000000000000) == 0x1000000000000    # special flag bit 48
  OR
  addr + size < 0xFC000001                            # max PA
  AND addr >> 0x1A != 0                               # min PA ~= 0x4000000
  AND (addr & 0xFFFF000000000000) == 0                # no high bits
```

**Effektiver Bereich**: [0x04000000, 0xFC000000] — umfasst DRAM, schließt SRAM und MMIO jedoch aus.

---

## 16. Vollständiger DWARF→EL3-Querverweis (Sony-Klassennamen zugewiesen)

### 16.1 Methodik

DWARF-Symbole aus `a53_dwarf` (FW 01.00, 1858 Funktionen) wurden systematisch
mit dekompilierten EL3-Funktionen aus `a53-reconstructed.elf` (FW 13.60)
abgeglichen. Eine direkte Adresszuordnung ist unmöglich (unterschiedliche
Firmwareversionen); die Entsprechung wurde daher anhand folgender Kriterien ermittelt:

1. **Abgleich von Verhaltensmustern**: Parameteranzahl, Aufrufkonventionen, Registerverwendung
2. **Strukturanalyse**: Klassenhierarchie, VTable-Aufbau, Reihenfolge der Pipelinestufen
3. **Ähnlichkeit des Aufrufgraphen**: Aufrufer-/Aufgerufenen-Beziehungen, Muster der Verteilungstabellen
4. **Abgleich von Konstanten**: Hardware-Registeradressen, Magic Values, Bitmap-Größen

### 16.2 Sony-Klassenhierarchie (aus DWARF, 159 Klassen im A53-Namensraum)

**Zentrale IOMMU-Pipeline:**
- `A53::MMC::MmController` — zentrale Speicherverwaltungseinheit
- `A53::MMC::MmPipelineApp` — Pipeline-Anwendung (IOMMU-Engine mit 5 Stufen)
- `A53::MMC::MmControllerPipelineSramMetadata` — Verwaltung von SRAM-Seitenmetadaten
- `A53::MMC::Metadata` — Metadaten-Basistyp

**Ringpuffertypen (DMA-Ringe pro Stufe):**
- `A53::MmControllerPipelineRwRing` — Basistyp des Rings (DMA-Lesen/-Schreiben, Kodierung)
- `A53::MmControllerPipelinePdeRing` — Ring der PDE-Stufe (Page-Directory-Eintrag)
- `A53::MmControllerPipelinePte16KiBRing` — Ring der PTE-Stufe (16-KiB-Seiten)
- `A53::MmControllerPipeline16KiBPagePresentBitsRing` — Ring der Seiten-Präsenzbits
- `A53::MmControllerPipelineGpuVmPde0Ring` — GPU-VM-PDE-Ring
- `A53::MmControllerPipelineGpuVmPt0Ring` — GPU-VM-Seitentabellenring 0
- `A53::MmControllerPipelineGpuVmPt1Ring` — GPU-VM-Seitentabellenring 1
- `A53::MmControllerPipelineGcrPageLockRing` — GCR-Seitensperrenring
- `A53::MmControllerPipelineFreePtRing` — Freie-Seitentabellen-Ring

**E/A-Controller:**
- `A53::IOC::IoController` — E/A-Controller (Flash-/NVMe-Befehle)
- `A53::IOC::BandwidthCounter` — Messung der E/A-Bandbreite
- `A53::IOC::NvmCompletionQueue` / `NvmSubmissionQueue` — NVMe queue management

### 16.3 Confirmed DWARF → EL3 Function Mappings

| # | Sony-DWARF-Name (FW 01.00) | DWARF-Adresse | EL3-Adresse | Ghidra-Symbol | Sicherheit |
|---|---------------------------|------------|-------------|---------------|------------|
| 1 | `mm_controller_run` | 0x060129dc | 0x1010F0 | mm_controller_run | HIGH |
| 2 | `MmPipelineApp::updateMap` | 0x06007dbc | 0x10ECC4 | MmPipelineApp_updateMap | HIGH |
| 3 | `MmPipelineApp::updateMapDirect` | 0x06008348 | 0x10E06C | MmPipelineApp_updateMapDirect | HIGH |
| 4 | `MmPipelineApp::updateUnmap` | 0x06008464 | 0x115AD8 | MmPipelineApp_updateUnmap | HIGH |
| 5 | `MmPipelineApp::updateMultimap` | 0x06008158 | 0x108000 | MmPipelineApp_updateMultimap | MEDIUM |
| 6 | `MmPipelineApp::updateRemap` | 0x06008560 | 0x1409C | MmPipelineApp_updateRemap | MEDIUM |
| 7 | `MmPipelineApp::allocateCommandToPipeline_Map` | 0x060076d0 | 0x104158 | MmPipelineApp_allocateCommandToPipeline_Map | HIGH |
| 8 | `MmPipelineApp::allocateCommandToPipeline_MapDirect` | 0x06007900 | 0x104384 | MmPipelineApp_allocateCommandToPipeline_MapDirect | HIGH |
| 9 | `MmPipelineApp::submitDvmTlbi` | 0x060097e8 | 0x1113F8 | MmPipelineApp_submitDvmTlbi | HIGH |
| 10 | `MmPipelineApp::notifyPtdmaCompletion` | 0x06008718 | 0x10C3E4 | MmPipelineApp_notifyPtdmaCompletion | HIGH |
| 11 | `MmPipelineApp::updateRings` | 0x06009314 | 0x10397C | MmPipelineApp_updateRings | HIGH |
| 12 | `MmPipelineApp::createPipelineEntry` | 0x06007438 | 0x1036E4 | MmPipelineApp_createPipelineEntry | MEDIUM |
| 13 | `MmPipelineApp::updatePtManager` | 0x060099b8 | 0x11149C | MmPipelineApp_updatePtManager | HIGH |
| 14 | `MmPipelineApp::executeFinalWorkStage_Map` | 0x06008b14 | 0x1091A0 | MmPipelineApp_executeFinalWorkStage_Map | HIGH |
| 15 | `MmPipelineApp::tlbInvalidateBatch` | 0x06009658 | 0x10CC9C | MmPipelineApp_tlbInvalidateBatch | HIGH |
| 16 | `MmControllerPipelineRwRing::issueDmaRead` | 0x060103c8 | 0x10C168 | MmControllerPipelineRwRing_issueDmaRead | HIGH |
| 17 | `MmControllerPipelineRwRing::issueDmaWrite` | 0x060107f0 | 0x10C294 | MmControllerPipelineRwRing_issueDmaWrite | HIGH |
| 18 | `MmControllerPipelineRwRing::issueDmaWriteDirect` | — | 0x10C348 | MmControllerPipelineRwRing_issueDmaWriteDirect | MEDIUM |
| 19 | `MmControllerPipelineRwRing::update` | 0x06010c2c | 0x10A684 | MmControllerPipelineRwRing_encodeRingEntry | HIGH |
| 20 | `MmControllerPipelineRwRing::handleConsecutiveOdma` | 0x06010f68 | 0x10AF7C | MmControllerPipelineRwRing_handleOdma | HIGH |
| 21 | `MmControllerPipelineRwRing::validateRange` | — | 0x10A614 | MmControllerPipelineRwRing_validateRange | MEDIUM |
| 22 | `SramMetadata::free16KiBPa` | 0x0600ca24 | 0x106C08 | SramMetadata_free16KiBPa | HIGH |
| 23 | `SramMetadata::allocate16KiBPaBlock` | 0x0600c18c | 0x107B08 | SramMetadata_allocate16KiBPaBlock | HIGH |
| 24 | `SramMetadata::removeFromPaPageGroupList` | 0x0600be28 | 0x106D48 | SramMetadata_removeFromPaPageGroupList | HIGH |
| 25 | `SramMetadata::pushToPaPageGroupList` | 0x0600bc7c | 0x106D88 | SramMetadata_pushToPaPageGroupList | HIGH |
| 26 | `MMC::vaAttributeToPte` | 0x0600b04c | 0x10CD40 | MMC_vaAttributeToPte | HIGH |
| 27 | `MMC::vaAttributeToPde` | 0x0600aad8 | 0x110934 | MMC_vaAttributeToPde | HIGH |

### 16.4 Kanalspezifische Pipelinestufenfunktionen (6-Kanal-VTable-Muster)

DWARF bestätigt, dass für jede Pipelinestufe identische Kopien pro Kanal vorliegen.
3 Kanäle wurden zugeordnet; DWARF weist bis zu 6 Kanäle aus.

| Stufe | Kanal 0 | Kanal 1 | Kanal 2 |
|-------|-----------|-----------|-----------|
| PDE-Stufe (executePdeStage_Map) | 0x10A928 | 0x10AE30 | 0x10B154 |
| PT-Stufe (executePtStage_Map) | 0x10B5D4 | 0x10BBD8 | 0x10C0BC |
| RwRing::update (Verteilung je Ring) | 0x10AA6C | 0x10A9D4 | — |

### 16.5 IOMMU-Pipeline mit 5 Stufen (durch DWARF-Methodennamen bestätigt)

```
Stufe 1: PDE
  DWARF: executePdeStage_Map, checkPdeStageCompletion
  Ring:  MmControllerPipelinePdeRing

Stufe 2: PtPresent + GpuVmPde0
  DWARF: executePtPresentAndGpuVmPde0Stage_Map
  Rings: MmControllerPipeline16KiBPagePresentBitsRing, GpuVmPde0Ring

Stufe 3: PTE + GpuVmPt
  DWARF: executePteAndGpuVmPtStage_Map
  Rings: MmControllerPipelinePte16KiBRing, GpuVmPt0Ring, GpuVmPt1Ring

Stufe 4: Abschlussarbeiten
  DWARF: executeFinalWorkStage_Map, checkFinalWorkStageCompletion_Map
  Rings: MmControllerPipelineGcrPageLockRing, FreePtRing

Stufe 5: DVM (TLB-Invalidierung)
  DWARF: executeDvmStage_Map, dvmTlbiCompletion, dvmCompletion
  Function: MmPipelineApp_submitDvmTlbi (0x1113F8)
```

### 16.6 DWARF-Abdeckungsstatistik

| Kategorie | DWARF-Funktionen | EL3 zugeordnet | Abdeckung |
|----------|----------------|------------|----------|
| MmPipelineApp methods | ~45 | 15 | 33% |
| MmControllerPipelineRwRing | ~20 | 7 | 35% |
| SramMetadata | ~15 | 4 | 27% |
| MMC namespace utilities | ~10 | 2 | 20% |
| IOC::IoController | ~25 | 0 | 0% (DRAM-only) |
| System/boot/EL3 | ~40 | 5 | 12% |
| **Insgesamt benannt** | **1858** | **~65** | **~3,5 %** |

**Gründe für die geringe Abdeckung:**
1. DWARF enthält insgesamt 1858 Funktionen, davon liegen jedoch etwa 1200 in der DRAM (0x06000000+), nicht im SRAM.
2. Viele SRAM-Funktionen aus FW 01.00 wurden in FW 13.60 inline eingebunden oder umorganisiert.
3. Der EL3-Dump umfasst nur den SRAM-Teil — DRAM-Funktionen laufen an anderen Adressen.
4. Die verbleibenden etwa 95 FUN_-Funktionen im SRAM sind wahrscheinlich kleine Hilfsfunktionen,
   Inline-Erweiterungen oder in DWARF nicht vorhandene Subsysteme (EL3-Ausnahmehandler,
   Sicherheitssperren, Audit-Protokollierung).

### 16.7 Aufschlüsselung der verbleibenden unbenannten Funktionen

Von etwa 160 verbleibenden FUN_-Funktionen im SRAM-Bereich (0x04C0XXXX):

| Adressbereich | Anzahl | Wahrscheinliches Subsystem |
|---------------|-------|------------------|
| 0x04C00000-0x04C00FFF | ~15 | Boot/Initialisierung, Heap-Verwaltung |
| 0x04C01000-0x04C02FFF | ~8 | Befehlsring, Timer, Konfiguration |
| 0x04C03000-0x04C04FFF | ~6 | Hilfsfunktionen für Pipeline-Einträge |
| 0x04C05000-0x04C06FFF | ~15 | Ressourcenverwaltung, IOMMU |
| 0x04C07000-0x04C08FFF | ~20 | Bitmap-Operationen, TLB, DMA-Hilfsfunktionen |
| 0x04C09000-0x04C0AFFF | ~8 | Seitenallokation, Ringoperationen |
| 0x04C0A000-0x04C0CFFF | ~15 | Kanalspezifische Ringvarianten |
| 0x04C15000-0x04C1BFFF | ~20 | Zuordnungsaufhebung, IOC, späte Boot-Initialisierung |
| 0x04E28000-0x04E28FFF | ~15 | DRAM-HW-Dump-Funktionen |

---

## 17. Querverweise zum IOC-Subsystem

### 17.1 IOC-DWARF-Klassenhierarchie

Laut DWARF-Debugsymbolen der Firmware 01.00 umfasst das IOC-Subsystem (IO Controller):

| DWARF-Klasse | Funktion |
|------------|------|
| `A53::IOC::IoController` | Zentraler IO-Controller — Verarbeitung von NVMe-Flash-Befehlen |
| `A53::IOC::BandwidthCounter` | IO-Bandbreitenmessung pro Kanal |
| `A53::IOC::NvmCompletionQueue` | Verwaltung der NVMe-Abschlusswarteschlange |
| `A53::IOC::NvmSubmissionQueue` | Verwaltung der NVMe-Einreichungswarteschlange |
| `A53::IOC::NvmTtnNotificationBuffer` | NVMe-TTN-Puffer (Timeout/Tag/Benachrichtigung) |
| `A53::IOC::NvmDriver` | NVMe-Treiber niedriger Ebene (SQ/CQ, Doorbell-Schreibvorgänge) |
| `A53::IOC::ZcnDriver` | Treiber der ZCN-Kryptografie-Engine |
| `A53::PtdmaVqState` | Zustand der virtuellen PTDMA-Warteschlange |
| `A53::InputRing` / `A53::OutputRing` | Generische Ringpufferprimitive |
| `A53::SramRing` / `A53::SramRingView` | SRAM-basierte Ringstrukturen |
| `A53::HashTable` | Hashtabelle zur Suche nach Tags/Befehlen |

Wichtige DWARF-Einstiegspunkte:
- `IoController::execute` (0x06036030) — main IOC tick function
- `IoController::executeCommands` (0x06037ac8) — command processing loop
- `IoController::startup` (0x0602b204) — hardware initialization
- `io_controller_dram_entry` (0x06033db4) — DRAM boot entry

### 17.2 Confirmed IOC → EL3 Function Mappings

**DRAM-HW-Dump-Funktionen (0x04E28XXX)**:

| EL3-Adresse | Ghidra-Symbol | Beleg |
|------------|--------------|----------|
| 0x04E28110 | `IOC_nvmDriverIsSqSpaceAvailable` | Prüft NVMe-SQ mit `param_2 & 0xFFFF`; gibt bei Fehler 0xFFFFFFFF zurück |
| 0x04E281C4 | `IOC_ptdmaPutCommandCopy` | Magic 0x54263CD0, Offsets +0x1200/+0x11A0 für den PTDMA-Befehlsring |
| 0x04E28264 | `IOC_clearNsidPartitionBit` | Löscht 17-Bit-Maske bei obj+0x11E0, zwei 32-Bit-Hälften |
| 0x04E2829C | `IOC_dmaReadCmdDiscard` | Einfache Verwerfungs-Wrapperfunktion für DMA-Lesebefehle |
| 0x04E282C4 | `IOC_NvmSubmissionQueue_putSqe` | Fügt NVMe-SQ-Eintrag ein |
| 0x04E282D0 | `IOC_setCommandRingExecutingCommandCompleted` | 11-Bit-Feld (Maske 0x7FF) bei obj+0x4A8; löscht Bits [27:24] bei obj+0x310 |
| 0x04E28334 | `IOC_setPipelineCommandDataHeaderState` | Indizierter Ring (Schrittweite 0xC), gepackte 11-Bit- und 1-Bit-Felder |
| 0x04E28398 | `IOC_validateFlashRange` | Prüft Bit 2 bei obj+0x3EDC, 0x3FFF-Seitengrenze und Bereich < 0x40000 |
| 0x04E28444 | `IOC_setIoDeviceOpBitmap` | Setzt Bitmap der IO-Geräteoperationen |
| 0x04E284C8 | `IOC_sramCacheRefDecrement` | Verringert Referenzzähler bei param_2+4; Sonderfall 0x81 löst Bereinigung aus |
| 0x04E28510 | `IOC_ringElementAddress` | Berechnet Ringelementadresse (Basis + Index * Schrittweite) |
| 0x04E28540 | `IOC_flashBlockSizeDecode` | `1 << (*param_1 >> 24 & 0xF)` oder `9 << (shift-3)`, wenn Bit 28 gesetzt ist |
| 0x04E285B8 | `IOC_isNvmQueueSpaceAvailable` | Vergleich zweier ushort-Paare bei obj+0x3C90..0x3C96 |
| 0x04E28618 | `IOC_isDeviceChannelReady` | Bitverschiebungsvergleich mit Rückfallprüfung |
| 0x04E28658 | `IOC_getCommandRingEntryPipelineId` | Extrahiert 11-Bit-Pipeline-ID (Maske 0x7FF) |
| 0x04E28688 | `IOC_allocateFlashCommand` | Umhüllt Flash-Befehlsallokation mit Flag 0x10000 |
| 0x04E286CC | `IOC_bandwidthCounterUpdate` | Schrittweite 0xC bei +0x1304, Schrittweite 2 bei +0x1556, Inkrement und Umlauf |

**SRAM-IOC-Funktionen**:

| EL3-Adresse | Ghidra-Symbol | Beleg |
|------------|--------------|----------|
| 0x04C16994 | `IOC_nvmControllerEnable` | HW-Register-Schreibzugriffe bei 0x04468800–0x04468814 (NVMe aktivieren/deaktivieren) |
| 0x04C169F0 | `io_controller_dram_entry` | Sequenzielle Initialisierungsaufrufe bei 0x00122C00 mit DRAM-Konstanten 0x0641XXXX |
| 0x04C17098 | `IOC_ringInit` | Initialisiert Ringpuffer: Schrittweite 0x10, memset 0xFF, verkettete Liste |
| 0x04C1712C | `IOC_ringInsertFreeElement` | Doppelt verkettete 16-Bit-Indizes in 32-Bit-Wörtern |
| 0x04C17168 | `IOC_hashTableInsert` | Hashindex über VTable-Funktionszeiger, Kollisionsverkettung |
| 0x04C17244 | `IOC_ringRemoveFreeElement` | Entfernt Element aus doppelt verketteter Liste |
| 0x04C17280 | `IOC_hashTableLookup` | Durchläuft Hashkette und gibt zugehörigen Wert oder -1 zurück |
| 0x04C172F4 | `IOC_hashTableFind` | Iteratorartige Suche mit Sentinel 0x8FFFFFFF |
| 0x04C173B0 | `IOC_hashTableRemove` | Entfernt vollständig aus Hashkette und korrigiert Verknüpfungen |
| 0x04C184AC | `IOC_hwTimerRead64` | Liest 64-Bit-HW-Timer aus 0x0201005C:0x02010058 |
| 0x04C184D0 | `IOC_processNvmCompletions` | Verarbeitet NVMe-Abschlüsse über HW-Register 0x02060018 |
| 0x04C185F0 | `IOC_updateForNvmIoCompletions` | Minimum aus drei HW-Registern (0x020C7000, 0x02060010, 0x02290298) |
| 0x04C18710 | `IOC_execute` | **IOC-Haupttakt**: liest DAT_04468810 und ruft Befehlsprozessor auf |
| 0x04C1882C | `IOC_executeCommands` | **Befehls-Hauptschleife**: PTDMA-VQ-Abschlüsse, Ringverarbeitung, Opcode-Verteilung |
| 0x04C18FFC | `IOC_ringReadEntry` | Liest indizierten Ringeintrag mit Berechnung der Größenverschiebung |
| 0x04C19028 | `IOC_ptdmaVqProcessCompletions` | Verarbeitet PTDMA-VQ-Abschlüsse (Schrittweite 0xC, Statusbit 0x40) |
| 0x04C19124 | `IOC_authidGatedFlashDispatch` | **AUTHID-gesperrte Verteilung von Flash-Befehlen** |
| 0x04C19254 | `IOC_executePipelineLoop` | Pipeline-Ausführung mit doppelter AUTHID-Sperre |
| 0x04C1ABA4 | `IOC_commandDispatch10way` | 10-Wege-Sprungtabelle bei 0x640DBC8, Befehle 4–13 |

### 17.3 KRITISCHER BEFUND: IOC-Autorisierungsmodell mit AUTHID

Das IOC-Subsystem verwendet **dasselbe AUTHID-basierte Autorisierungsmodell** wie das MMC-(IOMMU-)Subsystem:

```
IOC-Autorisierungssperre (in IOC_authidGatedFlashDispatch, 0x04C19124):

  channel = (param_5 >> 27) & 0x1F          // 5-bit channel from bits 31:27
  capability = *(obj + 0x4B8)               // capability flags
  bitmap = *(obj + 0x4B0) & 0x3FFFFFF       // 26-bit permission bitmap

  // Capability check: 0x1000 = flash-read, 0x2000 = flash-write
  if (param_5 & 0x200):  required = 0x2000  // write operation
  else:                   required = 0x1000  // read operation

  if (required & capability) == 0: DENY
  if ((1 << channel) & bitmap) == 0: DENY

  → dispatch command only if BOTH checks pass
```

Dies ist strukturell identisch mit der MMC-Autorisierung bei `softc+0x4B0`/`softc+0x4B8`:

| Feld | MMC (IOMMU) | IOC (NVMe-Flash) |
|-------|------------|-----------------|
| Offset +0x4B0 | 26-Bit-Kanalbitmap | 26-Bit-Kanalbitmap |
| Offset +0x4B8 | AUTHID (beim Öffnen erfasst) | Capability-Flags (0x1000/0x2000) |
| Sperrlogik | `(1 << channel) & bitmap` | `(1 << channel) & bitmap` |
| Prüfungsart | DVM-/SDP-Steuerung pro Prozess | Flash-Lesen/-Schreiben pro Prozess |

**Sicherheitsauswirkung**: Beide Subsysteme verwenden denselben `softc`-Strukturaufbau
an den Offsets 0x4B0–0x4B8. Die beim Öffnen des Geräts erfasste AUTHID bestimmt,
auf welche Kanäle ein Prozess sowohl in der IOMMU als auch im NVMe-Flash-Controller
zugreifen kann. Eine einzelne AUTHID steuert den Zugriff auf:
1. GPU-Zuordnung des virtuellen Speichers (MMC-Seite)
2. NVMe-Flash-Lese-/Schreibvorgänge (IOC-Seite)
3. SRAM-Cache-Verwaltung
4. DMA-Transferautorisierung

### 17.4 IOC Command Processing Architecture

```
IOC Command Flow:
                                                                 
  ┌─────────────────┐   ┌────────────────────┐   ┌──────────────────────┐
  │ io_controller_   │──▶│ IOC_execute        │──▶│ IOC_executeCommands  │
  │ dram_entry       │   │ (0x04C18710)       │   │ (0x04C1882C)         │
  │ (0x04C169F0)     │   │ Main IOC tick      │   │ Command loop         │
  └─────────────────┘   └────────────────────┘   └──────────┬───────────┘
                                                             │
                    ┌────────────────────────────────────────┼────────────────┐
                    │                                        │                │
       ┌────────────▼──────────┐  ┌──────────────▼───────┐  ▼                │
       │ IOC_ptdmaVqProcess-   │  │ IOC_executePipeline- │  Opcode dispatch: │
       │ Completions           │  │ Loop (0x04C19254)    │  0x21=NvmRead     │
       │ (0x04C19028)          │  │ AUTHID-gated         │  0x40=Admin       │
       └───────────────────────┘  └──────────┬───────────┘  0x43=IO          │
                                             │              0x24-0x32=table  │
                                  ┌──────────▼───────────┐                   │
                                  │ IOC_authidGated-     │◀──────────────────┘
                                  │ FlashDispatch        │
                                  │ (0x04C19124)         │
                                  │ bitmap[+0x4B0] gate  │
                                  └──────────────────────┘
```

**NVMe Hardware Registers Identified**:

| Register | Adresse | Verwendung |
|----------|---------|-------|
| NVMe Controller Enable | 0x04468800-0x04468814 | Enable/disable via IOC_nvmControllerEnable |
| NVMe-Controllerstatus | 0x04468810 | Wird von IOC_execute zur Zustandsänderung gelesen |
| NVMe-CQ-Abschlussindex | 0x02060018 | Wird von IOC_processNvmCompletions gelesen |
| NVMe-IO-CQ 1 | 0x020C7000 | Wird von IOC_updateForNvmIoCompletions gelesen |
| NVMe-IO-CQ 2 | 0x02060010 | Wird von IOC_updateForNvmIoCompletions gelesen |
| NVMe-IO-CQ 3 | 0x02290298 | Wird von IOC_updateForNvmIoCompletions gelesen |
| HW-Timer | 0x02010058-0x0201005C | 64-Bit-Systemtimer |

### 17.5 IOC Data Structure Layout

```
IoController object layout (partial, from decompilation):
  +0x0140  [field]        Referenced by IOC_execute context setup
  +0x0200  [field]        Referenced by IOC_execute context setup
  +0x02C0  [field]        NVMe controller state input
  +0x02E4  [int]          NVMe controller state change flag
  +0x0300  [field]        Ring control structure
  +0x0310  [field]        Command ring, bits [27:24] cleared on completion
  +0x0344  [field]        Pipeline state array (stride 0xC)
  +0x0380  [field]        Ring completion tracking
  +0x038C  [field]        Ring completion tracking 2
  +0x0390  [field]        Command ring base
  +0x0394  [ulong]        Ring producer/consumer indices (packed)
  +0x0398  [uint]         Ring entry count (& 0x1FFFF)
  +0x039C  [field]        Secondary command ring
  +0x03A8  [field]        Pipeline state B
  +0x03B0  [field]        Ring context C
  +0x03EDC [byte]         Flash range validation flags (bit 2)
  +0x0410  [field]        DMA transfer context
  +0x0468  [field]        Completion ring context
  +0x0474  [uint]         Control flags (bit 11 = halt)
  +0x0475  [byte]         Control flags 2 (bit 3 = inhibit)
  +0x0478  [field]        Auxiliary ring context
  +0x0480  [field]        Authorization context
  +0x04A8  [field]        Executing command bitmap (11-bit, 0x7FF mask)
  +0x04B0  [uint64]       **AUTHID channel permission bitmap** (26-bit, & 0x3FFFFFF)
  +0x04B8  [uint64]       **Capability flags** (0x1000=read, 0x2000=write)
  +0x04C0  [field]        Pipeline execution state (4-entry, stride 8)
  +0x04D0  [ulong]        Channel active bitmap
  +0x04D8  [ulong]        NVMe completion ring state
  +0x04EC  [uint]         NVMe completion base address
  +0x04F0  [uint]         NVMe IO completion ring state
  +0x04FC  [uint64]       IOC configuration parameter
  +0x0504  [uint]         IOC configuration parameter 2
  +0x0508  [field]        Error/audit context
  +0x076C  [uint]         Pipeline halt state (& 7, == 5 stops loop)
  +0x1304  [array]        Bandwidth counter data (stride 0xC)
  +0x1556  [array]        Bandwidth counter indices (stride 2)
  +0x11BF  [byte]         NVMe queue config flags (bit 1)
  +0x11E0  [uint64]       NSID partition bitmap (17-bit halves)
  +0x3C8C  [int]          NVMe queue mode flag
  +0x3C90  [ushort]       NVMe queue capacity pair A.low
  +0x3C92  [ushort]       NVMe queue capacity pair A.high
  +0x3C94  [ushort]       NVMe queue capacity pair B.low
  +0x3C96  [ushort]       NVMe queue capacity pair B.high
```

### 17.6 IOC Coverage Statistics

| Kategorie | Anzahl |
|----------|-------|
| Benannte DRAM-HW-Dump-Funktionen | 17 |
| Benannte SRAM-IOC-Funktionen | 19 |
| **Insgesamt benannte IOC-Funktionen** | **36** |
| Identifizierte IOC-DWARF-Klassen | 11 |
| Identifizierte NVMe-HW-Register | 7 |
| Sicherheitskritische Befunde | 1 (AUTHID-Sperre) |

---

---

## 18. Bootpfad und Analyse der niedrigen SRAM-Datenstrukturen

### 18.1 Architekturbefund: Speicheraufteilung von Boot und Laufzeit

Der SRAM-Dump ab `0x04C00000` erfasst **ausschließlich den Laufzeitzustand der
Firmware**. Der Bootpfad-Code befindet sich nur im ROM-/Flash-Bereich der DWARF-Binärdatei:

| Komponente | Adressbereich | Im SRAM-Dump? | In DWARF? |
|-----------|--------------|---------------|-----------|
| EL3_VBAR_ASM | 0x00001000 | Nein (Flash) | Ja |
| _boot | 0x00002000 | Nein (Flash) | Ja |
| _serror | 0x000021E4 | Nein (Flash) | Ja |
| invalidate_dcaches | 0x00002214 | Nein (Flash) | Ja |
| EL3_VBAR | 0x00107000 | Nein (Flash) | Ja |
| aarch64_psci | 0x00107A90 | Nein (Flash) | Ja |
| el3_boot | 0x00108034 | Nein (Flash) | Ja |
| mmu_init_phase1 | 0x00112A84 | Nein (Flash) | Ja |
| syshub_init | 0x001140C0 | Nein (Flash) | Ja |
| ~50 sysreg-Stubs | 0x00107948+ | Nein (Flash) | Ja |

**Folgerung**: Eine Sicherheitsanalyse des Bootvorgangs (Secure-Boot-Kette,
MMU-Erstkonfiguration, Installation des EL3-Ausnahmevektors) ist nur anhand der
DWARF-Binärdatei möglich, nicht anhand von Live-SRAM-Dumps. Der SRAM-Dump beginnt
am Einstiegspunkt der Laufzeit-Firmware.

### 18.2 Niedriger SRAM: generische Datenstrukturen (0x04C00000-0x04C00510)

Die niedrigsten SRAM-Adressen enthalten **Basisimplementierungen** von
Datenstrukturen, die von den MMC- und IOC-Subsystemen gemeinsam genutzt werden:

#### Hashtabellenoperationen (A53::HashTable)

| Adresse | Symbol | Beschreibung |
|---------|--------|-------------|
| 0x04C00168 | `MMC_hashTableInsert` | Hashen und Einfügen mit Kollisionsverkettung über Freiliste; VTable-basierte Hashfunktion |
| 0x04C00244 | `MMC_hashTableUnlinkEntry` | Löst Eintrag aus Kollisionskette und repariert Vorwärts-/Rückwärtszeiger |
| 0x04C00280 | `MMC_hashTableLookup` | Hashen und lineare Suche in der Kette; gibt Wert oder 0xFFFFFFFF zurück |
| 0x04C002F4 | `MMC_hashTableFind` | Initialisiert Iteratorstruktur, ruft Hashfunktion auf und delegiert an IterAdvance |
| 0x04C00374 | `MMC_hashTableIterAdvance` | Setzt Iterator in der Kette bis zum Schlüssel oder Sentinel 0xFFFF fort |
| 0x04C003B0 | `MMC_hashTableRemove` | Vollständiges Entfernen: löst aus Kette und gibt Slot an Freiliste zurück |
| 0x04C004F8 | `MMC_iteratorIsEnd` | Sentinel-Prüfung: `*(ptr+0x10) == 0x8FFFFFFF` |

**Aufbau der Hashtabelle** (laut Dekompilierung):
```
struct HashTable {
    code *hash_function;     // +0x00: vtable pointer to hash function
    void *bucket_array;      // +0x08: pointer to bucket storage
    ushort num_buckets;      // +0x10: bucket count (divisor for hash)
    uint   free_list_offset; // +0x14: offset to free-list in bucket_array
};
```

Jeder Bucket-Eintrag ist 8 Byte groß:
```
[31:0]  = key (int)
[47:32] = value (ushort)  
[63:48] = next_index (ushort, 0xFFFF = end of chain)
```

#### Ringpufferoperationen (A53::InputRing / A53::OutputRing)

| Adresse | Symbol | Beschreibung |
|---------|--------|-------------|
| 0x04C0012C | `MMC_ringInsertFreeElement` | Gibt Element an Freiliste zurück (repariert Vorwärts-/Rückwärtszeiger) |
| 0x04C00224 | `MMC_ringRemoveFreeElement` | Allokiert vom Kopf der Freiliste |
| 0x04C00BC8 | `MMC_ringWriteCommandSlot` | Schreibt Befehl an den berechneten Offset eines Ringslots |
| 0x04C02200 | `MMC_ringReadCommandSlot` | Liest Befehl aus Ringslot (Umkehrung des Schreibvorgangs) |

Formel für die Ring-Slot-Adresse: `base + slot_index * 4 + (8 << (config >> 21 & 7)) + 0x10`

### 18.3 Befehlsübermittlungspipeline (0x04C008D4)

`MMC_submitMapCommand` — die zentrale Funktion zur Übermittlung von IOMMU-Zuordnungsbefehlen:

**Adressprüfung**:
```c
if ((param_4 <= param_3 || (param_3 & 0xffff00000000007f) != 0x1000000000000) ||
    (param_4 & 0xffff00000000007f) != 0x1000000000000))
    return ERROR;
```
- Bit 48 muss gesetzt sein (`0x1000000000000`) — Kennung der Adressdomäne
- Bits [63:49] und [6:0] müssen null sein — Erzwingung der Ausrichtung
- start < end — Gültigkeit des Bereichs

**Kapazitätsprüfung für zwei Ringe**:
- Konfiguration von Ring 1 aus `_DAT_022902C0`: Größenmaske 0x3FFFFFFF, gültiger Bereich [0x40, 0x1000]
- Konfiguration von Ring 2 aus `_DAT_022902A8`: Größenmaske 0x7FFF, gültiger Bereich [0x100, 0x8000]
- Beide müssen Zweierpotenzen sein (an anderer Stelle mittels Popcount geprüft)
- Der Low-Water-Mark setzt das Flag „fast voll“ mit `*param_2 |= 0x40000`

**Befehlsdeskriptor**, geschrieben in die DRAM bei 0x022900B8–0x022900F0:
```
0x022900B8: flags (from param_5)
0x022900BC: param_6 (opcode)
0x022900C0: param_7 (sub-opcode)
0x022900C8: start_address (aligned)
0x022900D0: end_address (aligned)
0x022900F0: packed flags + 0xFFFF sentinel
```

**Rückgabecodes**: 0=Erfolg, 1=Ring 1 voll, 2=Ring 2 voll, 3=nicht initialisiert, 4=Sequenzfehler

### 18.4 DMA-Transfer mit Adressverschleierung (0x04C00BF0)

`MMC_issueDmaForRing` — eine weitere Stelle, an der die Firmware-DMA-Adressumwandlung angewandt wird:

```c
uVar5 = (ulong)puVar6 & 0xfffff ^ 0x80000;
if (uVar2 < 0x4c7fff8) {
    uVar5 = (ulong)puVar6 & 0xfffff;  // No scramble for low addresses
}
```
- Wendet `XOR 0x80000` auf Bits [19:0] nur an, wenn die Adresse >= 0x04C80000 ist
- Der Schwellenwert liegt an der SRAM-/DRAM-Grenze
- Verwendet vor DMA zur Cache-Kohärenz `DC_CVAC` (Clean by VA to PoC) + DSB
- Schreibt die Magic Values `0xA0001001` (Leseabschluss) und `0xA0001E00` (Schreibabschluss)

### 18.5 Prüfung des Hardware-Ringzeigers (0x04C00E48)

`MMC_syncRingConsumerPointer` — prüft die Hardware-Ringkonfiguration mit **Popcount**:

```c
// Classic Hamming weight to verify power-of-2
uVar3 = uVar1 - (uVar1 >> 1 & 0x55555555);
uVar3 = (uVar3 & 0x33333333) + (uVar3 >> 2 & 0x33333333);
popcount = (uVar3 + (uVar3 >> 4) & 0x0F0F0F0F) * 0x01010101 >> 24;
if (popcount > 1) halt_baddata();  // Not power-of-2 → firmware fault
```

Verwendet `DC_CIVAC` (Clean and Invalidate by VA to PoC), um den von der Hardware
aktualisierten Consumer-Zeiger cachekohärent zu lesen. Bei erkannter Beschädigung
→ `halt_baddata()`.

### 18.6 KRITISCH: zweite AUTHID-Sperre im Abschlusspfad (0x04C02328)

`MMC_completionAuthidGate` — **zweite AUTHID-Autorisierungsprüfung**, die als
Callback aus `MMC_processDmaCompletions` (0x04C0222C) aufgerufen wird:

```c
// Decode channel from command bits [31:27]
channel = (param_5 >> 27) & 0x1F;

// AUTHID CHECK — SAME PATTERN AS authid_gate_cmd_dispatch
if (((capability_mask & *(ulong *)(softc + 0x4B8)) != 0) &&
    ((1 << channel & (uint)*(uint64 *)(softc + 0x4B0) & 0x3FFFFFF) != 0))
{
    // Authorized — proceed to process completion
    FUN_04c03c4c(softc, param_block, ...);
}
```

**Auswahl der Capability-Maske**:
- `0x1000` für Leserichtung (`param_5 & 0x200 == 0`)
- `0x2000` für Schreibrichtung (`param_5 & 0x200 != 0`)

**Sicherheitsauswirkungen**:
1. **Mehrschichtige Absicherung**: Die Autorisierung wird sowohl beim Übermitteln als auch beim Abschluss geprüft.
2. **Gleiche Angriffsfläche**: Beide Prüfungen lesen aus demselben ungeschützten `softc+0x4B0/0x4B8`.
3. **TOCTOU-Risiko**: Wird `softc` zwischen Verteilung und Abschluss verändert, kann die Abschlussprüfung
   anders entscheiden als die Verteilungsprüfung.
4. **Keine Sperren**: Keine der beiden Prüfungen verwendet ein Synchronisationsprimitiv.

### 18.7 Initialisierung der DMA-Engines (0x04C00F5C)

`MMC_initDmaEngines` — initialisiert zwei DMA-Kanäle aus `softc`:

- Liest DMA-Engine-Register bei `0x02001000` und `0x02002000`
- Konfiguriert Ringgrößen aus `softc+0x418` und `softc+0x438` mit der Verschiebung `1 << (byte - 5)`
- Ruft `func_0x06471f58` (in der DRAM befindliche HW-Initialisierung) auf, wenn eine der Engines aktiv ist
- Registriert Abschluss-Callbacks bei `LAB_04c0103c`, `LAB_04c01090`, `LAB_04c010c0`

### 18.8 Pipeline-Ausführung (0x04C01710)

`MMC_executePipeline` — richtet die MMC-Hauptpipeline ein und erstellt den vollständigen Ausführungskontext:

**Verwendete Softc-Offsets** (alle relativ zur einzelnen Basis `param_1`):
```
+0x140  Ring/buffer context A
+0x200  Ring/buffer context B
+0x2C0  Completion tracking structure
+0x2E4  Sequence counter
+0x300  Channel config A
+0x310  Channel config B
+0x344  Per-channel status array base
+0x380  Timer/watchdog context
+0x38C  Timer config
+0x3A8  DMA channel A config
+0x3B0  Pipeline state
+0x410  DMA engine A
+0x430  DMA engine B
+0x468  TLB invalidation context
+0x478  Completion ring
+0x480  AUTHID context (bitmap + capability)
+0x4C0  Pipeline app context
+0x4D8  Statistics/counters
+0x4FC  Configuration word pair
+0x504  Configuration word
```

Liest das Hardware-Register `DAT_04468810 & 0x3FFFFFFF` (NVMe-Completion-Doorbell).
Der Magic-Wert `0x10271880` wird als Pipeline-Ausführungstoken gespeichert.

### 18.9 Updated Function Count

| Kategorie | Zuvor benannt | Neu benannt | Gesamt |
|----------|-----------------|-------------|-------|
| MMC-Datenstrukturen | 3 (aus DWARF) | 9 | 12 |
| MMC-Befehlspipeline | ~65 | 5 | ~70 |
| MMC-Sicherheit | 1 | 1 | 2 |
| IOC-Subsystem | 36 | 0 | 36 |
| **Gesamtsumme** | **~105** | **15** | **~120** |

---

## 19. ZCN-Kryptografie-Engine-Subsystem (DWARF-Querverweis)

### 19.1 Architekturübersicht

ZCN (Zcrypt-/Komprimierungs-Engine auf Titania) ist die Hardware-Krypto- und
Komprimierungs-Engine, die das IOC-Subsystem für alle Flash-Verschlüsselungs- und
Entschlüsselungsvorgänge verwendet. Sie befindet sich an der MMIO-Basisadresse
**0x022E0000** und bietet:

- **AES-XTS-Verschlüsselung/-Entschlüsselung** (Flash-Speicherverschlüsselung)
- **SHA-256-Hashing** (Datenintegrität, trotz interner Bezeichnung „SHA3“)
- **CMAC-Authentifizierung** (Nachrichtenauthentifizierungscodes)
- **ZLIB-Dekomprimierung** (Paketdaten)
- **19 virtuelle Warteschlangen** (VQs) mit Weighted-Fair-Queue-Planung (WFQ)
- **PASID-basierte Adressraumisolation** pro Befehl

### 19.2 DWARF-Funktionskatalog (über 50 Funktionen aus a53_dwarf FW 01.00)

**ZCN-Treiberkern (Initialisierung, Start, Verwaltung):**

| DWARF-Adresse | Funktionsname | Zweck |
|---------------|--------------|---------|
| 0x06033118 | `zcnDriverClear` | Löscht den ZCN-Treiberzustand |
| 0x06033120 | `zcnDriverInitializeConfiguration` | Konfiguriert die ZCN-Engine |
| 0x06033224 | `zcnDriverGetSramCacheRequiredSizeAtEndOfSramCache` | SRAM-Größenbestimmung |
| 0x06033358 | `zcnDriverInitializeSramQueuesAtEndOfSramCache` | Initialisiert SRAM-Warteschlangen |
| 0x06033504 | `zcnDriverInitializeSramCommandInfo` | Initialisiert Befehlsinformationen |
| 0x06033590 | `zcnDriverInitializeSramSha3Context` | **Initialisiert SHA-256-IV (fälschlich „Sha3“ genannt)** |
| 0x06033654 | `zcnDriverStartup` | Vollständiger Start der ZCN-Engine |
| 0x060338A8 | `ZcnVqState::init` | Initialisiert Zustand der virtuellen Warteschlange |
| 0x0603392C | `zcnDriverInitializeTimers` | Timer-Initialisierung |
| 0x060339B0 | `zcnDriverScrubCommandInfo` | Bereinigt Befehlsinformationen |
| 0x06033AE4 | `zcnDriverDebugTraceZcnCommandCompletion` | Abschlussverfolgung |
| 0x06033AE8 | `zcnDriverDebugTraceZcnCommandError` | Fehlerverfolgung |
| 0x0601AC54 | `zcnDriverAddCommandsCopyBuffer` | Kopierpufferbefehl |
| 0x0601BF50 | `zcnDriverAllocateZcnOutputBuffer` | Allokiert Ausgabepuffer |
| 0x0601F47C | `zcnDriverAddMissToZcnOuterBlockCache` | Cache-Miss-Handler |

**ZCN Virtual Queue & Control:**

| DWARF-Adresse | Funktionsname | Zweck |
|---------------|--------------|---------|
| 0x0602CEE4 | `ZcnVqState::discardHeadCommand` | Queue head discard |
| 0x0602CF94 | `zcnSetVqd_Control` | VQ-Deskriptor-Steuerregister |
| 0x0602D020 | `zcnGetCommandPasid` | **Extrahiert PASID aus dem Befehl** |
| 0x0602CFC4 | `IoController::getZcnCommandSource` | Verfolgung der Befehlsquelle |
| 0x0602CFF0 | `IoController::clearZcnCommandSource` | Löscht die Befehlsquelle |
| 0x0602C9BC | `IoController::handleAllZcnErrors` | **ZCN-Fehlerhandler (sicherheitskritisch)** |
| 0x0602C780 | `IoController::scrubZcnCommandSource` | Bereinigt die Befehlsquelle |
| 0x06034388 | `IoController::getZcnVaTitania` | ZCN-VA für Titania-Chip |
| 0x06034370 | `IoController::getPasidKernel` | Ermittelt Kernel-PASID |
| 0x0603437C | `IoController::getPasidPaDebug` | Ermittelt Debug-PASID |
| 0x06029C54 | `IoController_BootConfiguration_getZcnVaTitaniaAndSyshubMmio` | MMIO-Einrichtung beim Boot |
| 0x0602F398 | `IoController_BootConfiguration_Titania_getZcnVaTitaniaAndSyshubMmio` | Titania-MMIO |

**ExtFs Crypto Commands (use ZCN engine):**

| DWARF-Adresse | Funktionsname | Kryptografieoperation |
|---------------|--------------|-----------------|
| 0x06024870 | `allocateCommandToPipeline_ExtFs_Decrypt` | AES decrypt |
| 0x06024AC0 | `executeCommand_ExtFs_Decrypt` | AES-Entschlüsselung ausführen |
| 0x06024ED4 | `allocateCommandToPipeline_ExtFs_DecryptAndVerifySha` | Decrypt + SHA verify |
| 0x0602514C | `executeCommand_ExtFs_DecryptAndVerifySha` | Entschlüsselung + SHA ausführen |
| 0x06025730 | `allocateCommandToPipeline_ExtFs_VerifySha` | SHA verify only |
| 0x0602594C | `executeCommand_ExtFs_VerifySha` | SHA-Prüfung ausführen |
| 0x06025D04 | `allocateCommandToPipeline_ExtFs_CalculateSha` | SHA calculate |
| 0x06025F00 | `executeCommand_ExtFs_CalculateSha` | SHA berechnen |
| 0x06026184 | `allocateCommandToPipeline_ExtFs_Encrypt` | AES encrypt |
| 0x0602618C | `executeCommand_ExtFs_Encrypt` | AES-Verschlüsselung ausführen |
| 0x060261AC | `allocateCommandToPipeline_ExtFs_EncryptAndCalculateSha` | Encrypt + SHA |
| 0x06026408 | `executeCommand_ExtFs_EncryptAndCalculateSha` | Verschlüsselung + SHA ausführen |
| 0x060268DC | `allocateCommandToPipeline_ExtFs_Decompress` | ZLIB decompress |
| 0x06026B78 | `executeCommand_ExtFs_Decompress` | ZLIB-Dekomprimierung ausführen |
| 0x06026EE4 | `allocateCommandToPipeline_ExtFs_DecompressContinue` | Continuation |
| 0x06027114 | `executeCommand_ExtFs_DecompressContinue` | Fortsetzung ausführen |

**Flash Read/Write with Encryption:**

| DWARF-Adresse | Funktionsname | E/A + Kryptografie |
|---------------|--------------|-------------|
| 0x0601DA98 | `executeCommand_OpIssue_FlashReadDecrypt` | Lesen + AES-Entschlüsselung |
| 0x0601DC24 | `executeCommand_OpConsume_FlashReadDecrypt` | Completion handler |
| 0x0601E7AC | `executeCommand_OpIssue_FlashReadDecryptAndVerifySha` | Lesen + Entschlüsselung + SHA |
| 0x0601E938 | `executeCommand_OpConsume_FlashReadDecryptAndVerifySha` | Completion |
| 0x06020CB0 | `executeCommand_OpIssue_FlashWriteEncrypt` | Schreiben + AES-Verschlüsselung |
| 0x0602124C | `executeCommand_OpConsume_FlashWriteEncrypt` | Completion |
| 0x06021848 | `executeCommand_OpIssue_FlashWriteEncryptAndCalculateSha` | Schreiben + Verschlüsselung + SHA |
| 0x06021EF0 | `executeCommand_OpConsume_FlashWriteEncryptAndCalculateSha` | Completion |

### 19.3 ZCN-Hardwarearchitektur (laut Dekompilierung)

**Registerzuordnung (MMIO-Basis 0x022E0000):**

```
0x022E0004  Mp4ZcnCmd_Queue_Priority0    — Queue priority bits [2:0] per VQ, 10 VQs
0x022E0008  Mp4ZcnCmd_Queue_Priority1    — Queue priority bits [2:0] per VQ, 9 VQs
0x022E000C  Mp4ZcnReqID_Config0          — Request ID config (ZEROED AT INIT)
0x022E0010  Mp4ZcnReqID_Config1          — Request ID config (ZEROED AT INIT)

Register pro VQ (Basis + iVq * 0x1000):
0x022E1000  Mp4ZcnVqd_Control            — VQ descriptor control
0x022E1004  Mp4ZcnVqd_Tail_Lo            — Queue tail pointer
0x022E10XX  Mp4ZcnVqd_Head_Lo            — Queue head pointer
0x022E1100  Mp4ZcnCmd_Status             — Command status / error code
0x022E1124  Mp4ZcnCmd_WFQ_Command_ID     — WFQ command ID
0x022E112C  Mp4ZcnCmd_AxUSER             — AXI user signal (set to 0x8000)
0x022E11XX  Mp4ZcnCmd_AxCACHE            — AXI cache attributes (set to 0x444)
```

**Befehlsformat (je 32 Byte / 0x20):**
- Dword[0]: Bits[25:21] = Befehlstyp, Bit[26] = Privilegienflag (erzwingt PASID=0)
- Dword[1]: Quelladresse (niedrige Bits)
- Dword[2]: Zieladresse, Bits[49:38] = niedrige 12 PASID-Bits
- Dword[3]: Steuerungs-/hohe PASID-Bits, Bits[47:43] = PASID-Bits [15:12]

**Warteschlangenkonfiguration:**
- Maximal 19 virtuelle Warteschlangen (0x13), davon 15 aktiv (Index 0–14)
- Benannte Warteschlange: `kZcnQueueIdmaAes` (Warteschlange 0) — interne DMA-AES-Operationen
- Jede VQ hat eigene Head-/Tail-Zeiger, Befehlsanzahl, Priorität und SRAM-Speicher
- WFQ-Planung mit Prioritätsstufen pro Warteschlange

### 19.4 Dekompilierungsbelege

**1. SHA-256 IV Constants (from zcnDriverInitializeSramSha3Context @ 0x06033590):**

Obwohl der Funktionsname „Sha3“ enthält, handelt es sich bei den Initialisierungswerten
um die standardmäßigen **SHA-256**-Initialhashwerte:

```c
*(uint64_t*)(base + 0xC8) = 0x1f83d9ab5be0cd19;  // H7, H6
*(uint64_t*)(base + 0xD0) = 0x510e527f9b05688c;  // H5, H4
*(uint64_t*)(base + 0xD8) = 0x3c6ef372a54ff53a;  // H3, H2
*(uint64_t*)(base + 0xE0) = 0x6a09e667bb67ae85;  // H1, H0
```

Dies sind SHA-256-IVs gemäß FIPS 180-4: H0=0x6a09e667, H1=0xbb67ae85, H2=0x3c6ef372,
H3=0xa54ff53a, H4=0x510e527f, H5=0x9b05688c, H6=0x1f83d9ab, H7=0x5be0cd19.

**2. PASID-Extraktionslogik (aus zcnGetCommandPasid @ 0x0602D020):**

```c
bool zcnGetCommandPasid(uint64_t vaQueue, uint32_t iCmd, uint16_t *out_pasid) {
    uint64_t *cmd = (vaQueue + iCmd * 0x20);
    if ((cmd[0] >> 26) & 1) {
        *out_pasid = 0;              // BIT 26 SET → PASID FORCED TO ZERO
    } else if ((cmd[0] & 0x1F00000) == 0x300000) {
        *out_pasid = (uint16_t)cmd[3];
    } else {
        *out_pasid = ((cmd[2] >> 50) & 0xFFF) | (((cmd[3] >> 47) & 0xF) << 12);
    }
}
```

**3. ZCN-Fehlercode-Aufzählung (aus handleAllZcnErrors @ 0x0602C9BC):**

| Fehlercode | Name | Zuordnung zum Systemfehler |
|-----------|------|---------------------|
| varies | `kZcnError_ILLEGAL_KMB_ACCESS` | UsageError_IllegalKmbIndex |
| varies | `kZcnError_IDMA0_AXI_SLVERR/DECERR` | PageFaultRd_Zcn_KernelBuffer |
| varies | `kZcnError_IDMA1_AXI_SLVERR/DECERR` | PageFaultRd_Zcn_KernelBuffer |
| varies | `kZcnError_ODMA0_AXI_SLVERR/DECERR` | PageFaultWr_Zcn_KernelBuffer |
| varies | `kZcnError_ODMA1_AXI_SLVERR/DECERR` | PageFaultWr_Zcn_KernelBuffer |
| varies | `kZcnError_ZLIBVHB_AXI_SLVERR/DECERR` | (recovery path) |
| varies | `kZcnError_CMAC_VERIF_ERROR` | DataIntegrity_MacValidationFailed |
| varies | `kZcnError_UNSHUFFLE_PATTERN_ERROR` | UsageError_InvalidPackageMetadata |
| varies | `kZcnError_ZLIB_UNEXPECTED_EOM` | DataIntegrity_ZlibSizeMismatch |
| varies | `kZcnError_ZLIB_EXTRA_DATA` | DataIntegrity_ZlibSizeMismatch |
| varies | `kZcnError_ZLIB_BTYPE` | DataIntegrity_ZlibValidationFailed |
| varies | `kZcnError_ZLIB_CHECKSUM_MISMATCH` | DataIntegrity_ZlibValidationFailed |
| varies | `kZcnError_WFQ_TIMEOUT` | (continues, no halt) |
| varies | `kZcnError_CMD_TIMEOUT` | (continues, no halt) |

### 19.5 Sicherheitsbefunde der ZCN-Analyse

**BEFUND ZCN-1: PASID-Umgehung durch Befehlsbit 26 (hoch)**

In `zcnGetCommandPasid` wird die PASID auf 0 gesetzt, wenn Bit 26 des ersten
Dwords eines Befehls gesetzt ist, unabhängig von der tatsächlichen Befehlsquelle.
PASID 0 ist die PASID des Kernels. Kann ein Angreifer ZCN-Befehle mit gesetztem
Bit 26 erstellen, kann er die PASID-basierte Adressraumisolation umgehen und
über die DMA-Engine auf Kernel-Speicherbereiche zugreifen.

Beleg: `zcnGetCommandPasid` bei DWARF 0x0602D020.

**BEFUND ZCN-2: Request-ID-Konfiguration auf null gesetzt (mittel)**

Während `zcnDriverStartup` werden sowohl `Mp4ZcnReqID_Config0` als auch
`Mp4ZcnReqID_Config1` auf 0 gesetzt. Diese Register steuern die Filterung/Prüfung
der Request-ID für DMA-Transaktionen. Eine Nullkonfiguration könnte die
Request-ID-Prüfung deaktivieren.

Beleg: `zcnDriverStartup` bei DWARF 0x06033654 — `_DAT_022e000c = 0; _DAT_022e0010 = 0;`

**BEFUND ZCN-3: Ungültiger KMB-Zugriff ist behebbar (mittel)**

Die Funktion `handleAllZcnErrors` behandelt `kZcnError_ILLEGAL_KMB_ACCESS` als
„Nutzungsfehler“ statt als schwerwiegenden Sicherheitsverstoß. Der Fehlerhandler
setzt die Verarbeitung nach der Benachrichtigung der Befehlsquelle fort. In einem
sicheren Design sollte ein unzulässiger Zugriff auf den Key Management Block
sofort zum Anhalten führen.

Beleg: `handleAllZcnErrors` bei DWARF 0x0602C9BC.

**BEFUND ZCN-4: SHA-256 fälschlich als SHA-3 bezeichnet (informativ)**

Die Funktion `zcnDriverInitializeSramSha3Context` initialisiert SHA-256-IV-Konstanten,
nicht SHA-3 (Keccak). Der tatsächlich für die Flash-Datenintegrität verwendete Hash ist SHA-256.

Beleg: Die IV-Konstanten 0x6a09e667, 0xbb67ae85 usw. entsprechen SHA-256 nach FIPS 180-4.

### 19.6 EL3-SRAM-Querverweis

Der ZCN-Kryptografiecode (DWARF 0x0601XXXX–0x0603XXXX) befindet sich in einem
DRAM-Bereich, der im EL3-SRAM-Dump **NICHT erfasst** ist. Der Dump enthält:
- **SRAM**: 0x04C00000–0x04C1BFFF (Verteilungs-Stubs, Pipeline-Verwaltung)
- **DRAM-Fenster**: 0x04E28000–0x04E28FFF (nur Hilfsfunktionen)

SRAM-Funktionen leiten über Funktionszeiger an nicht erfassten ZCN-Code in der DRAM weiter:

| SRAM-Adresse | Benannte Funktion | Ruft DRAM-Adresse auf |
|-------------|---------------|-------------------|
| 0x04C19B14 | `IOC_subcommandDispatch8way` | Jump table at 0x04C19B60 |
| 0x04C19CB0 | `IOC_pipelineCommandHandler` | 0x04FB52D4, 0x04FBACA8, 0x04FBAA84, 0x04FBA9C4 |
| 0x04C1AA48 | `IOC_traceEventCapture` | 0x0641715C, 0x06397BA0 |
| 0x04C1AF54 | `IOC_flashRangeValidate` | (halts on out-of-bounds) |
| 0x04C1ABA4 | `IOC_commandDispatch10way` | Jump table at 0x04C1AC4C (types 4-13) |

### 19.7 Zusammenfassung

| Kennzahl | Anzahl |
|--------|-------|
| DWARF ZCN functions cataloged | 50+ |
| Identifizierte Kryptografieoperationen | 8 (Verschlüsseln, Entschlüsseln, SHA, CMAC, Dekomprimieren usw.) |
| ZCN error codes enumerated | 14+ |
| Sicherheitsbefunde | 4 (1 hoch, 2 mittel, 1 informativ) |
| Benannte EL3-Funktionen (dieser Abschnitt) | 4 |
| Dokumentierte DRAM-Funktionszeiger | 9 |

---

*Bericht erstellt: 2026-11-17. Der EL3-Live-Dump der Firmware 13.60 wurde mit
DWARF-Symbolen der Firmware 01.00 abgeglichen. In Ghidra wurden über vier
Dekompilierungsrunden sowie DWARF-Querverweise, IOC-Subsystemanalyse, Bootpfad- und
Niedrig-SRAM-Analyse sowie ZCN-Kryptografie-Engine-Analyse **etwa 125 Funktionen
dekompiliert und benannt**. 27 MMC-Funktionen tragen durch DWARF bestätigte
Sony-Klassennamen. 36 IOC-Funktionen wurden identifiziert und benannt. Es wurden
4 ZCN-Kryptografie-Sicherheitsbefunde dokumentiert (1 hoch, 2 mittel, 1 informativ).
Über 50 ZCN-DWARF-Funktionen wurden katalogisiert. Das gemeinsame AUTHID-
Autorisierungsmodell für MMC (IOMMU) und IOC (NVMe-Flash) wurde bestätigt,
einschließlich einer zweiten AUTHID-Sperre im Abschlusspfad. Die ZCN-
Kryptografie-Pipeline verwendet AES-XTS-Verschlüsselung, SHA-256-Hashing,
CMAC-Authentifizierung und ZLIB-Komprimierung. Alle Symbole wurden überprüft,
im Projekt `secret` gespeichert und sowohl auf SRAM- (0x04C0XXXX) als auch
el3_dump-Overlay-Adressräume angewandt.*

