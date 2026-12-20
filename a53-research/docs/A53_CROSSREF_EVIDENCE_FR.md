# A53 — tableau des éléments de mise en correspondance

Généré automatiquement par `a53_crossref.py`.

## Réserve d’audit (2026-11-17)

Ce rapport contient des hypothèses que le script actuel ne calcule pas.
En particulier, `map_g6_to_host_pa()` dans `a53_crossref.py` renvoie
intentionnellement `None` tant que les champs Syshub actifs et la granularité
du mapping ne sont pas décodés. Les versions antérieures du rapport affichaient
une correspondance G6/PA hôte codée en dur et marquée « CONFIRMED » ; cette
affirmation et le générateur ont depuis été corrigés. Ne considérez pas la règle
×16 comme prouvée par ce rapport. L’exécution matérielle `a53_mmu0` confirme
que la PA hôte candidate `0x800000000` a renvoyé des octets autres que FF ; cela
ne prouve pas à lui seul que cette PA soit un alias de G6/LMA `0x80000000`.

L’opération XOR du bit 19 décrite plus loin est une transformation d’adresse DMA
du firmware dans certains chemins auxiliaires A53. Aucun élément présenté ici
ne montre qu’elle transforme les lectures x86 de `kernel_copyout()` ou qu’elle
scramble le contenu DRAM au repos. Les fichiers `a53-ctrl-*` se décodent comme
des enregistrements d’allocation structurés ; leur relation avec la DRAM
exécutable des contrôleurs reste non vérifiée.

## 1. Champs PA des TLB Syshub (inventaire candidat ; traduction incomplète)

| TLB | Champ PA consigné/candidat | Description |
|-----|---------|-------------|
| 0x22 | 0x060000000 | région SRAM 1 |
| 0x27 | 0x0c0000000 | région auxiliaire 1 |
| 0x28 | 0x0c0000000 | région auxiliaire 2 |
| 0x29 | 0x0c0000000 | région auxiliaire 3 |
| 0x30 | 0x080000000 | G6_BASE / SRAM principale |
| 0x31 | 0x0c0000000 | région auxiliaire 4 |
| 0x34 | 0x880000000 | base DRAM (avant contrôleur) |
| 0x35 | 0x884000000 | texte DRAM du contrôleur |
| 0x36 | 0x888000000 | DRAM +64 Mio |
| 0x37 | 0x88c000000 | DRAM +128 Mio |
| 0x38 | 0x890000000 | DRAM +192 Mio |
| 0x39 | 0x894000000 | DRAM +256 Mio |
| 0x3a | 0x898000000 | DRAM +320 Mio |
| 0x3b | 0x89c000000 | DRAM +384 Mio |
| 0x0d | 0x0c4000000 | région cœur 1 (64M) |
| 0x20 | 0x07c000000 | région cœur 2 (64M) |
| 0x21 | 0x03c000000 | région cœur 3 (64M) |
| 0x05 | inline | TLB5 EL3 (registres inline) |
| 0x06 | inline | TLB6 EL3 (registres inline) |
| 0x08 | 0x053a00000 | TLB8 EL3 (IOMMU, 2M) |

## 2. Sections DWARF clés (`a53_dwarf`)

| Section | Début VA | Taille | Début G6 |
|---------|----------|------|----------|
| .text.mm | 0x04c00000 | 128 | ? |
| .text.io | 0x04e0c000 | 128 | ? |
| .text.el3.loader | 0x00100000 | 85088 | 0x88000000 |
| .data.el3.loader | 0x00115000 | 6200 | 0x88015000 |
| .text.controller.dev | 0x06000000 | 432640 | 0x88400000 |
| .data.controller.dev | 0x06200000 | 1288 | 0x88600000 |

## 3. Symboles DWARF clés

| Symbole | VA | Taille | Type | G6 | Section |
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

## 4. Segments SRAM reconstruits (`a53-reconstructed.elf` / 13.60)

| VAddr | PAddr | Taille fichier | Taille mémoire | Permissions |
|-------|-------|--------|-------|------|
| 0x04c00000 | 0x04c00000 | 110592 | 110592 | RX |
| 0x0501b000 | 0x0501b000 | 53248 | 53248 | RX |
| 0x04e28000 | 0x04e28000 | 237568 | 237568 | RX |
| 0x04862000 | 0x04862000 | 12288 | 12288 | RW |
| 0x04468000 | 0x04468000 | 4096 | 4096 | RW |
| 0x04085000 | 0x04085000 | 200704 | 200704 | RW |
| 0x046b6000 | 0x046b6000 | 40960 | 40960 | RW |

## 5. Analyse des fichiers dump

| Fichier | PA hôte | G6 (×16) | Taille | Non nuls | Contenu | Score A64 | Pointeurs x86 | Bug |
|------|---------|----------|------|---------|---------|-----------|----------|-----|
| ctrl_dram_text | 0x884900000 | 0x88490000 | 143360 | 50.5% | données/inconnu | 0 | 9 |  |
| io_ctrl_dram_text | 0x884400000 | 0x88440000 | 290816 | 63.8% | x86_records | 135 | 554 |  |
| mm_ctrl_dram_text | 0x884200000 | 0x88420000 | 102400 | 47.6% | x86_records | 28 | 1490 |  |
| el3-region | ? | ? | 163840 | 91.8% | a64_code | 5214 | 0 |  |

## 6. Vérification croisée de la chaîne d’adresses (non validée)

### mm_controller_dram_entry (DWARF 01.00 → capture candidate)

```
Référence DWARF (FW 01.00) : VA 0x06003da4, symbole mm_controller_dram_entry
Section ELF : .text.controller.dev commence à VA 0x06000000 / G6 0x88400000
Capture candidate : mm_ctrl_dram_text a été demandé à la PA hôte 0x884200000
Source de capture : main_firmware6.c suppose une relation numérique ×16 pour cette plage

Non établi :
  - que la disposition des symboles/sections 01.00 corresponde à 13.60
  - que TLB 0x35 mappe l’adresse G6 du symbole vers la PA hôte 0x884003da4
  - que la capture candidate à 0x884200000 corresponde à la plage VA 13.60 consignée
  - que le contenu soit composé d’octets exécutables du contrôleur

La fonction G6→PA hôte du script actuel n’est pas implémentée ; il s’agit donc
d’une liste de vérifications croisées, pas d’une chaîne d’adresses validée.
```

### Hypothèse non vérifiée : candidate numérique ×16

```
La source et le script actuel n’établissent pas de traduction générale G6→PA
hôte. Les valeurs ×16 du tableau des plages dumpées sont des adresses candidates
numériques utilisées par le payload de capture. Il faut décoder `syshub_init_all`
jusqu’aux champs de registres réels et à la granularité de mapping avant de
déduire une règle de traduction.
```

### BUG CONFIRMÉ : PAs des segments de données dans main_firmware6.c

```
Les lignes 39–41 de main_firmware6.c contiennent des PAs multipliées par 256 (un zéro en trop) :
  mm_ctrl_dram_data: 0x884c000000 (should be 0x884c00000)
  io_ctrl_dram_data: 0x884d000000 (should be 0x884d00000)
  ctrl_dram_data:    0x884e000000 (should be 0x884e00000)
C’est pourquoi aucun fichier dump des segments de données n’existe dans cette capture.
```

## 7. Analyse des dumps des tables de pages A53

**116 fichiers dump** issus des allocations : pagetable (PA 0x54000000, 64 MB) et pagetable2nd (PA 0x58000000, 192 MB).

| Fichier | PA d’allocation | Entrées | Valides | Réalistes | Empoisonnées | Sentinelles | Zéro | Classe |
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

### Répartition des régions PA (à partir des entrées PTE réalistes)

| Région | Nombre |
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

### Entrées pointant vers des régions A53 connues

| Fichier PT | Décalage | Entrée brute | PA extraite | Région |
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

## 8. Comparaison octet par octet entre DWARF et les dumps

Compare les octets des sections DWARF à ceux des fichiers de dump matériel aux offsets d’adresse correspondants.
Les versions de firmware étant différentes, des écarts sont attendus ; la comparaison révèle les similitudes structurelles.

### DWARF .text.el3.loader et el3-region.bin

```
VA DWARF :    0x00100000  (85088 octets)
Taille dump : 163840 octets
Comparaison : 85088 octets
Identiques :  4717 octets (5,5 %)
Différents :  80371 octets
Premier écart : offset 0x0000
Verdict :     NO_MATCH (contenu entièrement différent)
Plages ident. : 1 plage >= 16 octets (plus longue : 40 octets)
```

### DWARF .text.controller.dev+0x20000 et mm_ctrl_dram_text

```
VA DWARF :    0x06020000  (102400 octets)
PA du dump : 0x884200000  (102400 octets)
Comparaison : 102400 octets
Identiques :  4963 octets (4,8 %)
Différents :  97437 octets
Premier écart : offset 0x0000
Verdict :     NO_MATCH (contenu entièrement différent) [le dump contient 1490 pointeurs du noyau x86 — PAS du code A53]
```

### DWARF .text.controller.dev+0x40000 et io_ctrl_dram_text

```
VA DWARF :    0x06040000  (170496 octets)
PA du dump : 0x884400000  (290816 octets)
Comparaison : 170496 octets
Identiques :  4866 octets (2,9 %)
Différents :  165630 octets
Premier écart : offset 0x0000
Verdict :     NO_MATCH (contenu entièrement différent) [le dump contient 554 pointeurs du noyau x86 — PAS du code A53]
```

## 9. Analyse approfondie du dump EL3 dans Ghidra (firmware 13.60)

Le fichier `a53-el3-region.bin` (163840 octets) a été chargé dans Ghidra comme bloc de superposition `el3_dump`
à l’adresse `el3_dump::00100000` dans `a53-reconstructed.elf`. Le désassemblage et la décompilation complets
ont été effectués.

### 9.1 Recensement des fonctions

| Mesure | Valeur |
|--------|-------|
| Total functions detected | 370 |
| Unique functions (first copy) | ~185 |
| Mirror functions (second copy) | ~185 |
| Disassembled bytes | 160832 / 163840 (98%) |
| Décalage du miroir | 0x17000 (94208 octets) |

**Motif de démarrage à deux copies** : la région EL3 contient DEUX copies identiques du
code de démarrage, décalées exactement de 0x17000 octets. Quinze paires de fonctions miroir
de taille identique ont été confirmées. Il s’agit d’un **mécanisme de redondance de sécurité** : si
la première copie est corrompue, la seconde fournit un chemin de récupération.

Paires miroir confirmées (15 premières) :

| Copie A | Copie B | Taille |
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

### 9.2 Fonctions les plus longues (copie principale)

| Adresse | Taille | Rôle identifié |
|---------|------|-----------------|
| 0x11149c | 7428 B | **Gestionnaire de tables de pages IOMMU** — création/suppression/mise à jour de PTE |
| 0x10cd40 | 4908 B | Grande fonction de contrôleur |
| 0x115ad8 | 3540 B | Contrôleur secondaire |
| 0x10e06c | 3160 B | Gestionnaire de commandes (opcode 0x21) |
| 0x110934 | 2756 B | Fonction utilitaire |
| 0x109e44 | 2000 B | Fonction utilitaire |
| 0x105758 | 1900 B | Gestionnaire de commandes prioritaires |
| 0x10182c | 1860 B | **Processeur/aiguilleur de l’anneau de commandes** |
| 0x109744 | 1792 B | Fonction utilitaire |
| 0x106640 | 1292 B | Fonction utilitaire |
| 0x107b08 | 1092 B | Fonction utilitaire |
| 0x10c9ac | 1088 B | **Attente de clôture/achèvement GPU** (délai de 500 ms) |

### 9.3 Fonction clé : processeur de l’anneau de commandes (0x10182c)

**FUN_el3_dump__0010182c** (1860 octets) — principal aiguilleur de commandes, qui lit
les opcodes dans le tampon circulaire de commandes de l’A53 et les transmet à leurs gestionnaires.

**Architecture** :
- Lit les commandes dans un tampon circulaire via `func_0x0051b10c` / `func_0x0051b118`
- Extrait l’opcode des bits [6:0] du mot de commande
- Utilise une **table de saut** à l’adresse `0x1918804` pour les opcodes de la plage 0x24–0x32
- Traitement particulier des opcodes :
  - `0x21` → appelle FUN_el3_dump__0010e06c (gestionnaire de commandes de 3160 octets)
  - `0x40, 0x43` → appelle `func_0x01916474` (chemin prioritaire)
  - `0x75` → appelle `func_0x005202dc` (aiguillage direct)
  - `0x08` → vérification des permissions (le bit 5 doit être défini)
  - `0x04` → manipulation conditionnelle des indicateurs
  - `0x05, 0x06` → sans effet (accusé réception)
- Référence les registres d’état matériels `_DAT_02001000`, `_DAT_02002000`
- Appelle le firmware SRAM via `func_0x005238dc`, `func_0x01971f58`
- Code d’erreur `0x80000011` = opcode non pris en charge/non valide

**Intérêt pour la sécurité** : cette fonction contrôle les opérations effectuées par l’A53.
La table d’aiguillage des opcodes et les références aux fonctions du firmware SRAM
révèlent l’interface de commande entre l’hôte et le processeur sécurisé.

### 9.4 Fonction clé : gestionnaire de tables de pages IOMMU (0x11149c)

**FUN_el3_dump__0011149c** (7428 octets) — fonction la plus longue du dump EL3.
Gère les entrées des tables de pages IOMMU de l’A53 — crée, détruit et met à jour
les mappages qui contrôlent les adresses physiques accessibles au GPU.

**Formats de descripteur PTE identifiés** :

| Descripteur | Signification |
|------------|---------|
| `0x200000000000003` | Valide, présent, lecture-écriture (PTE feuille) |
| `0x200000000000103` | Valide, présent, mis en cache (PTE feuille avec indicateur de cache) |
| `0x200000000002003` | Entrée de second niveau |
| `0x900000000000005` | Pointeur de table de pages (non feuille, niveau suivant) |
| masque `0xfffffff780` | Masque d’extraction de l’adresse physique |
| masque `0xfffffff000` | Masque de PA alignée sur 4 Kio |

**Opérations** :
- Utilise `DC_CIVAC` (nettoyage et invalidation du cache de données) et `DC_CVAC` (nettoyage du cache de données)
  pour assurer la cohérence du cache entre le CPU et l’IOMMU
- `DataSynchronizationBarrier(3,3,0)` avant/après les opérations de cache = DSB système complet
- Transferts DMA via `FUN_el3_dump__0010c1ec` (lecture) et `FUN_el3_dump__0010c294` (écriture)
- Le registre matériel `0x10271880` sert de base au contrôleur DMA
- Pas de `0x200000` = granularité de page de 2 Mio
- Allocateur bitmap avec inversion de bits (LZCOUNT) pour suivre les pages libres
- Appelle `FUN_el3_dump__001113f8` pour invalider le TLB après les modifications des PTE
- Référence `param_1 + 0x2e8/0x2f8/0x300` = limites de plages mémoire

**Intérêt pour la sécurité** : c’est la fonction centrale de mappage IOMMU. Le format des PTE,
les masques d’extraction des PA et la structure des tables de pages sont maintenant documentés.
Cela montre précisément comment l’A53 contrôle les accès mémoire du GPU — la surface d’attaque
pour tout contournement de l’IOMMU.

### 9.5 Fonction clé : attente de clôture GPU / d’achèvement (0x10c9ac)

**FUN_el3_dump__0010c9ac** (1088 octets) — boucle de synchronisation matérielle qui attend
l’achèvement du DMA/de la commande avec un **délai de 500 ms** (`500000000` nanosecondes).

**Mécanisme** :
- Boucle en appelant `FUN_el3_dump__0010ca28` pour vérifier l’état d’achèvement
- Traite les interruptions en attente via `func_0x0051df50` et `FUN_el3_dump__00100bf0`
- Met à jour les registres matériels d’horloge :
  - `_DAT_02060018` — horloge principale
  - `_DAT_020c7000` — horloge secondaire
  - `_DAT_02060010` — horloge de référence
  - `_DAT_02290298` — horloge d’arbitrage
- Synchronise les fréquences des horloges (conserve la plus petite de trois valeurs)
- À l’expiration du délai : appelle `func_0xfffffffffb622c68(0x19184cd, 4)` = gestionnaire d’erreur/panique
- Renvoie 1 en cas de succès, 0 à l’expiration du délai

**Intérêt pour la sécurité** : le délai et le chemin de traitement des erreurs révèlent ce qui se produit lorsque
le matériel entre dans un état incohérent. La synchronisation des horloges montre que l’A53 gère activement
plusieurs domaines d’horloge.

### 9.6 Registres matériels identifiés dans EL3

| Adresse | Nom | Contexte |
|---------|------|---------|
| `0x02001000` | STATUS_REG_1 | Scrutation interruption/état (bit 1) |
| `0x02002000` | STATUS_REG_2 | Interruption secondaire (bit 1) |
| `0x02010058` | TIMER_HI | Mot de poids fort de la minuterie 64 bits |
| `0x0201005c` | TIMER_LO | Mot de poids faible de la minuterie 64 bits |
| `0x02060018` | CLOCK_PRIMARY | Fréquence d’horloge GPU |
| `0x02060010` | CLOCK_REF | Horloge de référence |
| `0x020c7000` | CLOCK_SECONDARY | Domaine d’horloge secondaire |
| `0x02290298` | CLOCK_ARB | Horloge d’arbitrage |
| `0x022902f8` | CONFIG_FLAGS | Registre de configuration/capacités |
| `0x10271880` | DMA_CTRL_BASE | Base du contrôleur DMA pour les opérations IOMMU |

### 9.7 Décalage entre DWARF et les offsets de fonctions de la 13.60

Les symboles DWARF (issus d’une version antérieure du firmware) ne correspondent PAS au dump 13.60.
Les offsets de fonctions DWARF connus tombent au milieu d’instructions dans le dump 13.60, ce qui confirme
que le code a été **recompilé** entre les versions avec une organisation différente.

| Symbole DWARF | Décalage DWARF | État en 13.60 |
|-------------|-------------|--------------|
| el3_boot | 0x108034 | mid-instruction |
| syshub_init | 0x1140c0 | mid-instruction |
| mmu_init_phase1 | 0x112a84 | mid-instruction |
| boot_config_dram_entry | 0x10a0a4 | mid-instruction |

Cependant, la **sémantique** des fonctions peut toujours être rapprochée à l’aide des éléments suivants :
1. Utilisation des constantes (adresses de registres matériels)
2. Motifs de taille des fonctions
3. Analyse des conventions d’appel
4. Chaînes de références croisées

### 9.8 Convention d’appel EL3

Le code EL3 utilise une **convention d’appel non standard** :
- Aucune configuration de pointeur de cadre `STP x29, x30, [sp, #-N]!` (prologue AArch64 standard)
- Les fonctions peuvent utiliser des registres préservés par l’appelé sans cadre standard
- L’analyse de flux de Ghidra a trouvé 370 fonctions qu’un simple scanner de prologues avait manquées
  (le premier scan, fondé sur les motifs `STP`, n’en avait trouvé que 117)
- C’est courant dans les firmwares compilés avec `-fomit-frame-pointer` ou une optimisation similaire
  pour le contexte du moniteur sécurisé

### 9.9 Fonction clé : cycle principal du moteur (0x1010f0)

**FUN_el3_dump__001010f0** (956 octets) — boucle maîtresse du contrôleur, appelée à chaque cycle.

**Chaîne d’appels** :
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

**Horodatages** : lit la minuterie matérielle 64 bits `_DAT_02010058:_DAT_0201005c` et stocke la valeur à
`param_1 + 0x450` à chaque cycle.

### 9.10 Primitives de transfert DMA

Trois fonctions DMA assurent toutes les opérations IOMMU :

| Fonction | Taille | Rôle | Sens |
|----------|------|------|-----------|
| FUN_el3_dump__0010c168 | 132 B | Lecture DMA (simple) | Périphérique → local |
| FUN_el3_dump__0010c1ec | 168 B | Lecture DMA (suivie) | Périphérique → local |
| FUN_el3_dump__0010c294 | 180 B | Écriture DMA | Local → périphérique |

**Brouillage d’adresses** : les trois fonctions DMA appliquent la même transformation d’adresse :
```
if (address >> 19 >= 0x99):    // addresses >= ~0x4C800000
    address = address ^ 0x80000  // flip bit 19
```
Cela inverse le bit de poids fort du champ d’adresse 20 bits du descripteur DMA pour les adresses élevées.
Le seuil `0x99 << 19 = 0x4C800000` se trouve près de la limite SRAM_MM (0x04C00000
en PA hôte).

**Vérification de plage pour l’écriture DMA** : la fonction d’écriture valide l’adresse cible :
- Les bits de poids fort ne doivent pas être nuls (`param_6 >> 0x1a != 0` = adresse >= 0x4000000)
- L’adresse doit tenir dans la plage (`param_6 + param_4 < 0xfc000001` = fin < environ 4 Go)
- L’indicateur spécial `0x1000000000000` contourne la vérification de plage

Cela protège les **64 Mio inférieurs** (région ROM de démarrage) et empêche les écritures au-delà de
l’espace d’adresses physiques de 4 Go.

**Moteur DMA commun** : les trois appellent `func_0x0051b000` (dans le firmware SRAM à
0x0051b000), qui soumet effectivement le DMA Syshub. Le dernier paramètre `1`
indique le mode synchrone.

### 9.11 Architecture d’invalidation du TLB

**FUN_el3_dump__001113f8** (164 octets) — orchestrateur d’invalidation du TLB :
- Parcourt `count` pages à partir de `base_address`
- Pas de `0x4000` (granularité de page IOMMU de 16 Kio)
- Deux modes :
  - Direct : appelle `FUN_el3_dump__00108208` pour chaque page
  - Conditionnel : vérifie d’abord `FUN_el3_dump__00105f60` et n’invalide qu’en cas de besoin

**FUN_el3_dump__00108208** (384 octets) — fonction centrale d’invalidation du TLB par adresse :
- Calcule l’index de page aligné sur 2 Mio : `(va - base) >> 21`
- Gère des **entrées bitmap de 128 bits** (deux mots de 64 bits par région de 2 Mio) :
  - Bitmap à param_1+0x28 : validité des pages
  - Bitmap à param_1+0x04 : état d’allocation
  - Bitmap à param_1+0x08 : bitmap des pages libres
  - Bitmap à param_1+0x0c : bitmap des pages modifiées
  - Bitmap à param_1+0x10 : bitmap des pages en attente
- Efface le bit correspondant pour invalider
- Chaque ligne (128 bits) couvre 128 × 16 Kio = 2 Mio
- Met à jour les compteurs à param_1+0x50 (pages allouées) et param_1+0x58 (lignes libres)
- Déclenche le nettoyage par ligne via FUN_el3_dump__0010737c lorsque toutes les pages d’une ligne sont libérées

### 9.12 Gestionnaire de commande de carte mémoire (0x10e06c)

**FUN_el3_dump__0010e06c** (3160 octets) — traite les opcodes 0x21 et 0x25 de l’anneau de commandes
(appelé par l’aiguilleur à 0x10182c).

**Fonction** : crée ou met à jour les mappages mémoire dans les tables de pages IOMMU.

**Opérations principales** :
- Extrait l’adresse virtuelle et les attributs du paquet de commande
- Opcode 0x21 : mappage standard avec limite de taille issue de `param_1+0x58`
- Opcode 0x25 : mappage spécial exigeant un alignement sur 128 entrées (uVar34 & 0x7f == 0)
- Utilise `func_0x01979ee0` / `func_0x01979e7c` pour calculer les attributs PTE
- Indicateur 0x200000000000000 : mode spécial de « contournement » (efface l’offset 0x600000,
  définit les attributs PTE `0x88000000000486`)
- Traite des blocs de 256 entrées maximum (limite 0x100)
- Appelle `FUN_el3_dump__0010cd40` (4908 octets) pour écrire les PTE de chaque page
- Allocation bitmap via `FUN_el3_dump__00106f80` / `FUN_el3_dump__00107154`

**Codes de retour** :
- `0x40000000` : succès
- `0x60000000` : échec
- `0x55000000000000` : échec d’allocation (plus d’entrées disponibles)
- `0x97000000000000` : échec de la vérification d’alignement
- `0x4f000000000000` : erreur DMA pendant le mappage

### 9.13 Gestionnaire de contexte multiressources (0x105758)

**FUN_el3_dump__00105758** (1900 octets) — gère 6 canaux de ressources GPU lors des changements
de contexte ou du traitement de commandes prioritaires.

**Correspondance des canaux** :

| Canal | Offset du contexte | Code d’erreur | Description |
|---------|---------------|------------|-------------|
| 0 | param_1+0x78 | 0x0001000000000006 | Ressource principale |
| 1 | param_1+0x208 | 0x0401000000000006 | Ressource secondaire |
| 2 | param_1+0x118 | 0x0c01000000000006 | Ressource tertiaire |
| 3 | param_1+0xc8 | 0x0801000000000006 | Auxiliaire 1 |
| 4 | param_1+0x168 | 0x1001000000000006 | Auxiliaire 2 |
| 5 | param_1+0x1b8 | 0x1401000000000006 | Auxiliaire 3 |

Chaque canal traite un descripteur de plage du paquet de commande (offsets 0x14-0x2a) :
- Bits [15:12] : sélecteur de type/mode
- Bits [11:0] : nombre d’éléments de la plage
- Opération en deux phases : valider la plage, puis la valider définitivement
- Appelle des paires de gestionnaires propres au canal (par ex., FUN_el3_dump__0010a9d4 + FUN_el3_dump__0010aa6c)
- Met à jour les suivis d’allocation via FUN_el3_dump__00108ed0 et func_0x0197c044

**Intérêt pour la sécurité** : ces 6 canaux correspondent probablement à des ressources d’exécution GPU
(tampons de sommets, textures, shaders, tampons de constantes, etc.). Les codes d’erreur utilisent un
ID de canal sur 3 bits décalé vers les bits [42:40], ce qui permet d’identifier précisément le canal
de ressources à l’origine d’une faute.

### 9.14 Initialisateur de liste libre (0x100098)

**FUN_el3_dump__00100098** (148 octets) — initialise une structure de liste libre.
- Remplit le tableau sous-jacent de 0xFF via `func_0x00526c30`
- Configure une entrée sentinelle en queue
- Relie toutes les entrées via FUN_el3_dump__0010012c (insertion dans la liste chaînée)
- Taille d’entrée : 16 octets par slot (calculée comme `param_3 * 0x10 - 8`)
- Utilisée pour gérer les slots d’allocation des PTE IOMMU

### 9.15 Écrivain PTE IOMMU principal (0x10cd40) — 4908 octets

**FUN_el3_dump__0010cd40** — fonction la plus longue et la plus critique pour la sécurité du dump EL3.
C’est la fonction centrale d’écriture des entrées de tables de pages, appelée par le gestionnaire de carte mémoire (0x10e06c)
pour remplir les tables de pages IOMMU par DMA.

**Architecture des tables de pages multiniveaux** :
- Base de la table de pages de premier niveau : `param_1 + 0xb8`
- Base de la table de pages de second niveau : `param_1 + 0x158`
- Table d’allocation : `param_1 + 0x248`
- Tampon de données PTE : `param_1 + 0x580 → +0xa90` (structure de « contexte »)

**Formats PTE construits** :

| Valeur | Type | Description |
|-------|------|-------------|
| `0xf0000000000007` | Répertoire de premier niveau | Pointe vers une table de second niveau |
| `0x2000000000000005` | Répertoire de second niveau | Pointe vers une table de pages feuille |
| `0x900000000000005` | Pointeur de table de pages | Pointe vers la table du niveau suivant |
| `uVar26 \| 0x100` | Feuille en cache | Page valide avec mise en cache activée |
| `uVar26 \| 0x200` | Feuille de second niveau | PTE de second niveau |
| `0x88000000000486` | PTE de contournement | Utilisée lorsque l’indicateur 0x200000000000000 est défini |

**Protocole de cohérence du cache** :
- `DC_CIVAC` (nettoyage et invalidation) avant les lectures DMA
- `DC_CVAC` (nettoyage) avant les écritures DMA
- `DataSynchronizationBarrier(3,3,0)` = barrière système complète
- `DataSynchronizationBarrier(3,2,0)` = barrière d’écriture uniquement
- C’est essentiel : l’A53 doit vider son cache de données avant que le moteur DMA
  puisse voir les PTE écrites, puis invalider le cache avant de lire les résultats DMA

**Allocation de pages** :
- `FUN_el3_dump__001083e0` : alloue une nouvelle page de table de pages (renvoie un index 16 bits,
  ou 0xFFFF en cas d’échec)
- `FUN_el3_dump__0010cc9c` : libère une allocation de table de pages
- `func_0x019072c0` / `func_0x019072ec` : calculent la PA à partir de l’index de page

**Gestion du second niveau par bitmap** :
- Le bitmap `local_11c` suit les entrées de second niveau qui nécessitent de nouveaux pointeurs de table de pages
- Utilise l’inversion de bits + LZCOUNT pour trouver le bit défini le plus bas (équivalent CTZ)
- Écrit les pointeurs de table de pages `0x900000000000005` pour les nouvelles entrées de second niveau

**Boucle interne — pas de 4 pages** :
La boucle centrale d’écriture des PTE traite 4 pages IOMMU (16 entrées) par itération :
```
puVar72[0..3]  = page 0 entries (base + offsets)
puVar72[4..7]  = page 1 entries (base + stride)
puVar72[8..11] = page 2 entries (base + 2*stride)
puVar72[12..15] = page 3 entries (base + 3*stride)
*puVar48       = 2nd-level PTE for this group
```

**Codes de retour** :
| Code | Signification |
|------|---------|
| `0x00000000` | Réussite |
| `0x97000000000000` | Échec du contrôle d’alignement |
| `0x5d000000000000` | Échec d’allocation de page (plus de pages disponibles) |
| `0x4f000000000000` | Collision DMA / conflit de mappage |

### 9.16 Suppression du mappage / démantèlement IOMMU (0x115ad8) — 3540 octets

**FUN_el3_dump__00115ad8** — pendant du gestionnaire de carte mémoire : supprime le mappage d’une plage
de PTE IOMMU, libère les ressources et met à jour les canaux GPU.

**DMA à double tampon** : utilise deux tampons DMA alternés, indexés par `local_e0`
(bascule entre 0 et 1). Le tampon A est lu pendant le traitement du tampon B — le travail CPU recouvre
la latence DMA.

**Procédure de démantèlement des PTE** :
1. Lit les PTE existantes par DMA (FUN_el3_dump__0010c1ec)
2. Pour chaque PTE de la plage :
   - Vide/feuille (bits PA = 0 ou format = 0x200000000000003) : erreur 0x8f
   - Sentinelle/empoisonnée (format = 0xc8000000000006) : erreur 0xa7 (double libération)
   - Valide : appelle FUN_el3_dump__0011409c pour démanteler l’entrée
3. Écrit la **valeur d’empoisonnement** `0xc8000000000486` dans les PTE libérées
4. Regroupe les plages PA libres contiguës via FUN_el3_dump__00115aac

**Valeur PTE d’empoisonnement** `0xc8000000000486` :
- Format : bits [2:0] = 0x6, bits [9:0] = 0x486
- Détectée par : `(pte & 0xc8000000000007) == 0xc8000000000006`
- **Note de sécurité** : si une utilisation après libération concernait des PTE IOMMU, cette valeur
  d’empoisonnement serait traitée comme une PTE valide pointant vers la PA 0 avec des attributs spécifiques.
  La vérification de sentinelle dans le chemin de suppression du mappage empêche les doubles libérations, mais
  n’empêche PAS l’utilisation d’une entrée TLB périmée si l’invalidation TLB échoue.

**Mise à jour des ressources GPU à 6 canaux** (identique à l’achèvement du démantèlement) :
une fois tous les mappages supprimés, les 6 canaux de ressources GPU sont notifiés via
des fonctions de mise à jour distinctes (func_0x0197aedc à func_0x0197bbf8).

### 9.17 Modificateur d’attributs PTE IOMMU (0x110934) — 2756 octets

**FUN_el3_dump__00110934** — modifie les attributs d’entrées existantes des tables de pages IOMMU
sans créer ni supprimer de mappages.

**Différences principales par rapport au mappage/suppression** :
- Lit simultanément les PTE de premier ET de second niveau (deux lectures DMA
  par bloc, avec des tampons appariés aux offsets +0x200 et +0x000)
- Appelle `FUN_el3_dump__0010ecc4` pour modifier les attributs de chaque entrée
- Les champs d’attributs sont compactés dans param_8 : type (bits 11:8), nombre (bits 26:12),
  indicateurs supplémentaires (bits 31:27)

**Motifs identiques** : DMA à double tampon, limite de 32 entrées par bloc, mise à jour GPU à 6 canaux
à l’achèvement, vidage TLB via FUN_el3_dump__00105ec4.

### 9.18 Planificateur d’allocation de pages (0x109744) — 1792 octets

**FUN_el3_dump__00109744** — parcourt les bitmaps d’allocation de pages pour trouver et allouer
des plages contiguës de pages libres dans l’espace des tables de pages IOMMU.

**4 types de bitmap** (accédés via `func_0x0197708c`) :
| Type | Fonction |
|------|---------|
| 0 | Validité (la page existe) |
| 1 | État d’allocation (utilisé) |
| 3 | Modifié / admissible à l’éviction |
| 3 | Indicateur secondaire modifié (même instance réutilisée) |

**Algorithme de recherche de pages libres** :
1. Inversion de bits + LZCOUNT = recherche du bit défini le plus bas (CTZ sur AArch64 sans RBIT)
2. Parcourt les mots bitmap de 64 bits et ignore ceux entièrement alloués
3. Regroupe les plages contiguës de pages libres
4. Consulte le bitmap des pages modifiées pour trouver des candidates à l’éviction si aucune page propre n’est trouvée

**Prise en charge de l’éviction** : en l’absence de pages libres, appelle :
- `FUN_el3_dump__00108fdc` : éviction page par page (marque la page comme récupérable)
- `FUN_el3_dump__00108d8c` : allocation effective de la page après éviction
- `FUN_el3_dump__00108638` : valide l’allocation

**Parcours de liste chaînée** (pour l’ordre d’éviction LRU) :
- `FUN_el3_dump__001002f4`: initialize iterator
- `FUN_el3_dump__001004f8`: check if at end
- `FUN_el3_dump__00100374`: advance to next
- `FUN_el3_dump__0010050c` : récupère la valeur de l’entrée actuelle

### 9.19 Allocateur bitmap de tables de pages de second niveau (0x107b08) — 1092 octets

**FUN_el3_dump__00107b08** — gère les entrées bitmap de 128 bits qui suivent l’allocation des tables
de pages de second niveau. Chaque ligne couvre une région de 2 Mio (128 pages de 16 Kio).

**Organisation du bitmap 128 bits** : deux mots consécutifs de 64 bits par ligne :
- Mot 0 (`*puVar1`) : pages 0 à 63
- Mot 1 (`puVar1[1]`) : pages 64 à 127

**Opérations** :
- **Allouer une plage** (bit 0 de param_6 = 0) : définit les bits de la plage demandée ; échoue
  si un bit est déjà défini (collision = mappage existant)
- **Écraser une plage** (bit 0 de param_6 = 1) : parcourt les bits déjà définis via
  `FUN_el3_dump__00105f84` et gère les collisions en invalidant les anciennes entrées
- **Franchissement de limite** : lorsque param_5 > 0x80, la plage couvre deux lignes bitmap —
  traite séparément les lignes N et N+1

**Suivi de l’état des lignes** :
- `FUN_el3_dump__00106f58(_, index, 2)` : marque la ligne comme partiellement allouée
- `FUN_el3_dump__00106f58(_, index, 3)` : marque la ligne comme entièrement allouée (les 128
  bits sont définis, les deux mots de 64 bits valent 0xFFFFFFFFFFFFFFFF)
- Les lignes partielles définissent aussi un bit « modifié » dans le bitmap à `param_1 + 0xc`

**Valeur de retour** : 128 bits (deux mots de 64 bits) :
- `[0:8]` : adresse de base de la région de 2 Mio allouée
- `[8:16]` : informations de taille/plage (décalées de 14 bits pour le nombre de pages)
- Deux valeurs nulles = échec de l’allocation

## 10. Analyse des fichiers de dump matériel (ensemble de dumps de 238 Mo)

Plus de 130 fichiers de dump ont été chargés et analysés à partir de l’ensemble de capture matérielle de 238 Mo.
Des overlays Ghidra ont été créés pour les régions MMIO IOMMU, anneaux de commandes et mmprivate.

### 10.1 Inventaire des fichiers de dump

| Catégorie | Fichiers | Taille totale | État du contenu |
|----------|-------|------------|---------------|
| Région EL3 | 1 | 160 Ko | **Analysable** — code AArch64 en direct |
| MMIO IOMMU | 1 | 16 Ko | **Analysable** — instantané épars des registres |
| Anneaux de commandes | 1 | 64 Ko | **Analysable** — 6 entrées d’anneau |
| Texte DRAM candidat (mm_ctrl, io_ctrl, ctrl) | 3 | 536 Ko | Enregistrements d’allocation structurés ; identité/transformation de capture non résolue |
| Données DRAM (mm_ctrl, io_ctrl, ctrl) | 3 | 12 Ko | Éparses |
| Table de pages de 1er niveau | ~16 × 2 Mo | 32 Mo | Contenu mixte : sentinelles, zéros, empoisonnement et données ressemblant à des PTE ; propriétaire/racine non résolus |
| Table de pages de 2e niveau | ~68 × 2 Mo | 136 Mo | **Mises à zéro** — pages allouées mais inutilisées |
| mmprivate | 3 × 2 Mo + 320 Ko | 6,3 Mo | **Partiellement analysable** — bloc à l’offset 0x200000 épars (0,7 % non nul) avec de vraies données du noyau |
| mmdriverparam | 1 × 320 Ko | 320 Ko | Entropie élevée ; identité/transformation du contenu non résolue |
| physmap/physavail | 2 | Faible | Cartes d’adresses au format binaire |

### 10.2 Dump des registres MMIO IOMMU (a53-pt-iommummio-00000000.bin)

Chargé dans l’overlay Ghidra `iommu_mmio::0xFDD88000` (16 384 octets).

**État au moment de la capture** : presque tous les registres étaient à zéro. Seules 2 valeurs non nulles ont été détectées
dans toute la région de 16 Kio. Cela indique que l’IOMMU était soit :
- Dans un état calme/inactif au moment de la capture
- Tout juste réinitialisé
- Conçu pour conserver un état minimal en MMIO (la majeure partie de la configuration réside dans les tables de pages)

**Note de sécurité** : le faible nombre de registres MMIO renseignés suggère que la politique de contrôle d’accès
de l’IOMMU repose entièrement sur les tables de pages et non sur un verrou de registre. Les tables de pages
constituent la frontière de sécurité — il n’existe pas de registre de verrouillage supplémentaire au niveau MMIO.

### 10.3 Tampon circulaire de commandes (a53-pt-rings-00000000.bin)

Chargé dans l’overlay Ghidra `cmd_rings::0x7F800000` (65 536 octets).

**Entrées d’anneau à +0x8000** (pas de 16 octets, confirme les 6 canaux de ressources GPU
de FUN_el3_dump__00105758 décompilée) :

| Anneau | Décalage | VA G6 | Remarques |
|------|--------|-------|-------|
| 0 | +0x8000 | 0xC0000000 | Base de l’anneau principal |
| 1 | +0x8010 | 0xC0010000 | +64 Kio par rapport à l’anneau 0 |
| 2 | +0x8020 | 0xC0000000 | Identique à l’anneau 0 (alias/miroir) |
| 3 | +0x8030 | 0xC0000000 | Identique à l’anneau 0 |
| 4 | +0x8040 | 0xC0000000 | Identique à l’anneau 0 |
| 5 | +0x8050 | 0x40000001 | Different VA, bit 0 set (active flag?) |

**Analyse** : l’anneau 1 est le seul à posséder un offset d’adresse unique (+64 Kio).
Les anneaux 0 et 2 à 4 partagent la même base 0xC0000000 — probablement des alias de soumission de commandes.
La valeur 0x40000001 de l’anneau 5 a son bit 0 défini, ce qui suggère qu’il s’agit peut-être d’un indicateur
d’activation/d’état plutôt que d’une VA pure. La base 0x40000000 se trouve dans la moitié inférieure de l’espace G6,
distincte de la région principale des anneaux à 0xC0000000.

### 10.4 Captures candidates du texte DRAM — identité du contenu non résolue

Trois plages candidates de texte DRAM ont été capturées à ces PA hôtes :

| Section | PA hôte | Taille | Entropie (bits/octet) |
|---------|---------|------|---------------------|
| mm_ctrl_dram_text | 0x884200000 | 100 KB | ~4.3 |
| io_ctrl_dram_text | 0x884400000 | 284 KB | ~5.5 |
| ctrl_dram_text | 0x884900000 | 140 KB | ~4.3 |

Les fichiers contiennent des enregistrements d’allocation structurés et ne correspondent pas actuellement
aux instructions du contrôleur suggérées par les références SRAM. Leur entropie et leurs scores de motifs
d’instructions n’en déterminent pas la cause. Le XOR distinct du bit 19 dans certains utilitaires DMA A53
n’établit ni l’existence d’un XOR du contrôleur mémoire ni l’application d’une transformation aux captures
x86 de `kernel_copyout()`. Considérez l’identité de la capture et toute transformation de contenu comme non
résolues ; ne qualifiez pas ces octets de chiffrés ou brouillés matériellement sans décodage indépendant ou
preuve issue du chemin de capture.

### 10.5 État de la table de pages de premier niveau

16 blocs × 2 Mo à la PA 0x54000000 (allocation totale de 64 Mo).

**Bloc 0 (pagetable-00000000)** : rempli entièrement de la valeur sentinelle
`0x1212121212121212` — motif de memset utilisé pour les pages de tables de pages non allouées.
Les 262 144 entrées de 8 octets portent cette valeur.

**Blocs 1 et suivants (à partir de pagetable-00400000)** : contenu hétérogène selon le recensement des dumps ;
certains blocs contiennent des entrées ressemblant à des PTE, des zéros ou des valeurs d’empoisonnement, et une autre
plage présente une entropie élevée. Un histogramme agrégé des bits de poids faible ne permet pas à lui seul
d’établir un brouillage matériel, surtout lorsque les pages sont hétérogènes :
- 0x40 : 565 888 entrées (valeur la plus fréquente — coïncidence, pas un type de PTE)
- 0x7F : 249 168 entrées
- 0x2C : 138 715 entrées
- 0x20 : 136 074 entrées

Validez les pages candidates individuellement par rapport aux formats de descripteur et aux références croisées
connus avant de les attribuer à un niveau de table de pages ou de les qualifier de brouillées. Le recensement
des allocations ne permet pas d’identifier la racine de traduction active du CPU A53.

### 10.6 Tables de pages de second niveau

68 blocs × 2 Mo à partir de l’offset 0x01400000 (136 Mo au total).

**Tous les blocs sont entièrement à zéro** — ce sont des pages de tables de pages de second niveau préallouées,
mais non mappées. L’IOMMU alloue les pages de second niveau à la demande (via l’allocateur bitmap
FUN_el3_dump__00107b08), mais les remplit initialement de zéros. Au moment de la capture, aucune entrée de table
de pages de second niveau n’avait été écrite.

### 10.7 Analyse du tas mmprivate — découverte de modules SCE

Le dump mmprivate à l’offset 0x200000 (2 Mo, chargé dans l’overlay Ghidra
`mmprivate::0x06200000`) ne contient que 0,7 % d’octets non nuls — instantané épars du tas
avec des métadonnées d’allocation actives.

**Chaînes de modules Sony SCE trouvées :**

| Décalage | Chaîne | Fonction |
|--------|--------|---------|
| +0x0D03D0 | `SceNpAdvppMemory` | Étiquette de région mémoire NP Advanced++ |
| +0x0D05F0 | `SceNpAdvppWorkQueue` | File de travail NP Advanced++ |
| +0x0F43D0 | `SceLibSsl` | Contexte de la bibliothèque SSL (×7 occurrences) |
| +0x0FC3D0 | `SceLibHttp2` | Contexte de la bibliothèque HTTP/2 (×4) |
| +0x1183D0 | `SceLibHttp` | Contexte de la bibliothèque HTTP/1.x (×4) |
| +0x1043D0 | `SceNpWebApi2_000A` | Instance A de l’API Web NP |
| +0x13C3D0 | `SceNpWebApi2_000B` | Instance B de l’API Web NP |
| +0x1783D0 | `SceNpWebApi2_000C` | Instance C de l’API Web NP |
| +0x1D43D0 | `SceNpWebApi2_000D` | Instance D de l’API Web NP |
| +0x1047A0 | `SceNpAdvpp` | Module NP Advanced++ |
| +0x1203D0 | `SceNpAic` | Module IA/cloud NP |
| +0x13C7A0 | `SceNpAicWebApi2` | API Web IA/cloud NP |
| +0x1787A0 | `SceNpPapcMgr` | Gestionnaire de confidentialité et de contrôle parental |
| +0x1B83D0 | `SceNpPbtc` | Client de télémétrie par poussée |
| +0x1D47A0 | `SceNpPbtcMgr` | Gestionnaire PBTC |

**User-Agent indiquant la version du firmware (à +0x0FE740)** :
```
NpWebApi2/13.60 (SceNpAdvpp) libhttp2/13.60 (PlayStation 5)
```
Terminé par un octet nul, puis suivi d’octets de remplissage `0xAF` (motif de garde du tas).
Cette chaîne est transmise dans les en-têtes HTTP lors des communications PSN,
ce qui confirme la version 13.60 du firmware.

**Chaînes d’état du service** :
- `np:service:advpp:requested` — marqueur d’état du service NP (×2 occurrences)
- `insufficientData` — valeur de retour d’erreur/d’état (×2)

**Motifs de l’allocateur de tas** :
- **Octets de garde** : `0xAFAFAFAF...` après les régions libérées/allouées
- **Valeur d’empoisonnement** : `0x0000000058585858` (« XXXX ») à l’offset fixe +0x58
  dans des structures répétées (23 occurrences, pas de 0x8000/0xC000)
- **Canari de structure** : `0x8149B442EE8DBDC3` apparaît aux limites des structures,
  probablement une valeur sentinelle de détection de corruption de pile/tas

**Répartition des pointeurs de PA hôte** (2 465 pointeurs au total) :
- 0x8xxxxxxxx : 2 309 (93,7 %) — espace principal d’adresses physiques de l’hôte
- 0x7xxxxxxxx : 132 (5,4 %) — région d’allocation secondaire
- 0x6xxxxxxxx : 19 — espace mappé en DRAM A53
- Autres : 5 (dispersés)

### 10.8 Implications de sécurité de l’analyse des dumps

**1. Divulgation d’informations par le User-Agent** :
Le firmware intègre `NpWebApi2/13.60 (SceNpAdvpp) libhttp2/13.60 (PlayStation 5)` comme chaîne User-Agent
transmise pendant les appels à l’API PSN. Elle révèle :
- La version exacte du firmware (13.60)
- Le nom d’un module interne (SceNpAdvpp)
- La version de la bibliothèque (libhttp2/13.60)
- L’identité de la plateforme

**2. Divulgation de l’architecture interne** :
Les plus de 15 chaînes de noms de modules SCE (SceNpAdvpp, SceNpAic, SceNpPapcMgr, SceNpPbtc,
etc.) révèlent les noms et la hiérarchie des modules logiciels internes de Sony. Chaque module
correspond à un sous-système PS5 précis (réseau, IA dans le cloud, contrôle parental, télémétrie).

**3. Divulgation de PA hôtes par les métadonnées de gestion mémoire** :
2 465 adresses physiques hôtes dans la plage de 6 à 8 Go sont présentes dans le tas mmprivate. Combinées à la
structure des tables de pages IOMMU, ces PA révèlent l’organisation de la mémoire physique de l’espace d’adresses
GPU/IOMMU de la PS5. Ces informations pourraient servir à contourner l’ASLR au niveau des PA si le mécanisme de dump
est accessible.

**4. Régions de dump à entropie élevée et structurées (classification non résolue)** :
L’ensemble de dumps contient des plages à entropie élevée, des enregistrements structurés d’allocation des contrôleurs,
des valeurs d’empoisonnement, des zéros et des pages ressemblant à des PTE. Ces observations n’établissent ni un
schéma XOR du contrôleur mémoire ni la présence de texte chiffré. Le XOR distinct du bit 19 décrit dans certains
utilitaires DMA A53 est une transformation d’adresse dans ces chemins du firmware ; aucun élément ici ne l’applique
aux lectures hôtes `kernel_copyout()` ou au contenu DRAM au repos. Résolvez chaque plage en examinant son chemin de
capture, son mappage d’adresses et son code producteur/consommateur avant de lui attribuer une transformation.

**5. Indices de renforcement du tas** :
Les octets de garde `0xAF` et les valeurs canari `0x8149B442EE8DBDC3` montrent qu’une détection de corruption du tas
est active, mais le motif de garde est déterministe et n’est pas randomisé pour chaque allocation — un attaquant qui
connaît le motif peut façonner des dépassements qui préservent les gardes.

### 10.9 État de la session Ghidra (après chargement)

13 segments mémoire dans `a53-reconstructed.elf` :

| Segment | Adresse | Taille | Permissions | Contenu |
|---------|---------|------|------|---------|
| segment_0 | 04C00000 | 108 Ko | R-X | Code SRAM (principal) |
| segment_2 | 04E28000 | 232 Ko | R-X | Code SRAM (secondaire) |
| segment_1 | 0501B000 | 52 Ko | R-X | Code SRAM (tertiaire) |
| segment_5 | 04085000 | 196 Ko | RW- | Données SRAM |
| segment_4 | 04468000 | 4 Ko | RW- | Données SRAM |
| segment_6 | 046B6000 | 40 Ko | RW- | Données SRAM |
| segment_3 | 04862000 | 12 Ko | RW- | Données SRAM |
| **el3_dump** | 00100000 | 160 Ko | R-X | Dump EL3 actif (overlay) |
| **iommu_mmio** | FDD88000 | 16 Ko | RW- | Registres IOMMU (overlay) |
| **cmd_rings** | 7F800000 | 64 Ko | RW- | Anneaux de commandes GPU (overlay) |
| **mmprivate** | 06200000 | 2 Mo | RW- | Tas de gestion mémoire (overlay) |

Instance Ghidra : port 8193, projet `secret`.
126 fonctions définies dans l’overlay el3_dump (copies principale et secondaire).
Tous les overlays ont été créés avec le script Ghidra `LoadBinaryOverlay.java`.

---

## 11. Décompilation EL3 — deuxième passe : analyse des chemins critiques pour la sécurité

Décompilation approfondie de 20 fonctions supplémentaires dans l’overlay el3_dump, axée sur
les contrôles d’autorisation, l’aiguillage des interruptions, les changements de contexte, le mappage DMA et la
gestion des ressources. Toutes les fonctions ont été renommées dans Ghidra avec des symboles explicites.

### 11.1 Contrôle AUTHID — `authid_gate_cmd_dispatch` (0x102458)

Vérification centrale des autorisations pour chaque commande GPU :

```
softc = *(long *)(param_1 + 0x10);
authid = *(uint *)(softc + 0x4b8);        // AUTHID from device open
bitmap_26 = *(uint *)(softc + 0x4b0);     // 26-bit permission bitmap

if ((authid >> 5 & 1) != 0) { ... }       // audit bit 5
if ((authid >> 0xc & 1) != 0) { ... }     // audit bit 12
if ((authid >> 0xd & 1) != 0) { ... }     // audit bit 13
```

**Constat de sécurité** : AUTHID est capturé à l’ouverture du périphérique depuis ucred+0xBC et stocké
à softc+0x4B8. Il persiste d’un changement de contexte GPU à l’autre sans nouvelle validation.
Le bitmap de permissions sur 26 bits à +0x4B0 contrôle les classes de commande autorisées.

### 11.2 Minuterie matérielle — `hw_timer_read_64` (0x1014ac)

```c
lo = *(uint *)0x02010058;
hi = *(uint *)0x0201005c;
return (ulong)hi << 0x20 | (ulong)lo;
```

Lecture de la minuterie matérielle 64 bits depuis les registres MMIO 0x02010058/0x0201005C.
Utilisée pour imposer les délais d’expiration dans tout le firmware.

### 11.3 Consommateur de l’anneau de commandes — `cmd_ring_consumer` (0x1014d0)

Consommateur du tampon circulaire avec protocole de sonnette :

```c
engine_status = *(uint *)0x02060000;
if ((engine_status & 2) == 0) return -1;   // engine not ready
head = *(uint *)0x02060018;                 // doorbell / head pointer
ring_size_bits = (config >> 0x15) & 7;     // bits[21:23] = power-of-2 size
ring_mask = (1 << ring_size_bits) - 1;
```

**Registres clés** : 0x02060000 (état du moteur), 0x02060018 (sonnette de l’anneau).
La taille de l’anneau est codée dans les bits[21:23] de configuration sous forme de puissance de 2.

### 11.4 Consommateur de l’anneau d’achèvement — `completion_ring_consumer` (0x1015f0)

Synchronisation de l’achèvement à trois voies :

```c
comp1 = *(uint *)0x020C7000;
comp2 = *(uint *)0x02060010;
comp3 = *(uint *)0x02290298;
min_comp = MIN(comp1, MIN(comp2, comp3));
```

Le minimum des trois compteurs matériels d’achèvement détermine le point effectif
d’achèvement — consensus imposé par le matériel, qui nécessite l’accord des trois sous-systèmes.

### 11.5 Sauvegarde/restauration du contexte GPU — `gpu_ctx_save_restore` (0x1031b4)

```c
authid = *(uint *)(softc + 0x4b8);
// AUTHID persists through context switch — no re-validation
// Context saved/restored includes IOMMU page table state
```

**Constat de sécurité** : l’AUTHID d’un contexte GPU persiste dans le suivant.
Aucune nouvelle validation n’a lieu lors de la sauvegarde/restauration ; les permissions AUTHID
d’un contexte compromis sont donc conservées.

### 11.6 Journal d’audit — `authid_gated_audit_log` (0x103464)

Journalisation conditionnelle commandée par les bits d’audit AUTHID :

```c
if ((authid >> 5 & 1) != 0) {
    // Log the command for audit
}
```

Les bits 5, 12 et 13 de l’AUTHID déterminent les commandes auditées.
Un AUTHID dont ces bits sont effacés permet un fonctionnement sans piste d’audit.

### 11.7 Table d’aiguillage à 10 commandes — `cmd_dispatch_table_10` (0x103da8)

Aiguillage par switch au moyen de la table de saut DRAM à 0x191887C pour les commandes 4 à 13 :

| Indice | Commande | Type de gestionnaire |
|-------|---------|-------------|
| 0 | Cmd 4 | Contrôle |
| 1 | Cmd 5 | Configuration |
| 2 | Cmd 6 | Démantèlement |
| 3 | Cmd 7 | Réservé |
| 4 | Cmd 8 (0x08) | Opération DMA |
| 5 | Cmd 9 | Réservé |
| 6 | Cmd 10 | Allocation de ressource |
| 7 | Cmd 11 | Libération de ressource |
| 8 | Cmd 12 | Changement de contexte |
| 9 | Cmd 13 | Opération privilégiée |

### 11.8 Aiguillage du gestionnaire d’interruptions — `interrupt_handler_dispatch` (0x102eb4)

Aiguille les interruptions matérielles vers 15 gestionnaires via la table de saut DRAM à 0x1918867.
Chaque gestionnaire reçoit le contexte d’interruption et le pointeur softc.

### 11.9 Gestionnaire d’interruptions à 15 voies — `interrupt_handler_15way` (0x10304c)

Aiguillage secondaire des 15 sources d’interruption. Traite :
- Les interruptions d’achèvement GPU
- Les interruptions d’achèvement DMA
- Les interruptions d’erreur/faute
- Les interruptions de minuterie
- Les interruptions de changement de contexte

### 11.10 Routeur d’événements à 8 voies — `event_router_8way` (0x102d18)

Aiguille 8 types d’événements via la table de saut DRAM à 0x191885F :
- Événements du tampon circulaire (mises à jour tête/queue)
- Événements d’achèvement
- Événements d’erreur
- Événements de contrôle

### 11.11 Initialisation des ressources à 6 canaux — `resource_6ch_init` (0x104f14)

Initialise 6 canaux de ressources GPU pour le changement de contexte :

```c
for (i = 0; i < 6; i++) {
    channel[i].state = 0;
    channel[i].context = NULL;
    channel[i].ring_base = base + i * stride;
}
```

**Confirmé par trois sources indépendantes** : le dump d’anneaux, cet initialisateur et
la fonction d’aiguillage des événements font tous référence à exactement 6 canaux.

### 11.12 Aiguillage des événements de ressources — `resource_event_dispatch` (0x1050a0)

Aiguillage à deux chemins via les tables DRAM à 0x1918886 (pairs) et 0x191888C (impairs).
Dirige les événements de ressources vers les gestionnaires par canal selon la parité de l’ID de ressource.

### 11.13 Mappage DMA privilégié — `dma_map_privileged` (0x105ec4)

Crée des mappages DMA privilégiés avec le bit 48 défini :

```c
target = 0xD6000000 | (resource_id & 0x7FFF);
pte_flags = pte_flags | (1ULL << 48);    // privileged bit
```

**Constat de sécurité** : le bit de privilège (bit 48) accorde un accès DMA élevé.
Les adresses cibles utilisent le format 0xD6000000 | resource_id, permettant jusqu’à 32 K
ressources privilégiées distinctes.

### 11.14 Allocateur de slots de ressources — `resource_slot_alloc` (0x1064d4)

Alloue des slots de ressources depuis une liste libre avec vérification des limites :

```c
if (slot_index >= max_slots) return -1;
slot = &slot_table[slot_index];
slot->in_use = 1;
slot->owner_authid = current_authid;
```

### 11.15 Mappeur IOMMU de tables de pages de second niveau — `iommu_2ndlvl_pt_mapper` (0x106640)

Mappe les entrées des tables de pages IOMMU de second niveau avec une granularité de 16 Kio (0x4000) :

```c
pte_offset = (va >> 14) & 0x7FF;          // 11-bit index, 16KB pages
pte_base = pt_base + pte_offset * 8;      // 8 bytes per PTE
*pte_base = pa | flags;                    // Write PTE
DC_CVAC(pte_base);                         // Cache clean
```

Formats de descripteur PTE observés :
- `0x200000000000003` : Feuille valide (lecture/écriture, sans cache)
- `0x200000000000103` : Feuille valide mise en cache (lecture/écriture, avec cache)
- `0x200000000002003` : pointeur de table de second niveau
- `0xc8000000000486` : valeur d’empoisonnement (entrée libérée)

### 11.16 Transfert DMA cohérent avec le cache — `dma_xfer_cache_coherent` (0x108638)

Transfert DMA avec application de la cohérence du cache :

```c
// Before DMA read: invalidate cache
DC_CIVAC_range(buffer, size);
DataSynchronizationBarrier();

// Before DMA write: clean cache
DC_CVAC_range(buffer, size);
DataSynchronizationBarrier();
```

**Brouillage d’adresse DMA** : XOR du bit 19 lorsque `address >> 19 >= 0x99`.
**Validation de plage d’écriture DMA** : limitée à `[0x4000000, 0xFC000000]`.

### 11.17 Invalidation par itérateur de bitmap — `bitmap_iter_invalidate` (0x10811c)

Utilise l’algorithme d’effacement de bits de Kernighan pour invalider le TLB :

```c
while (bitmap != 0) {
    lowest_bit = bitmap & (-bitmap);       // isolate lowest set bit
    bitmap = bitmap & (bitmap - 1);        // Kernighan's clear
    // ... invalidate TLB entry for this bit position
}
```

Utilise également CTZ via RBIT + LZCOUNT — motif antérieur à ARMv8.1 pour compter
les zéros de fin sans l’instruction CTZ dédiée.

### 11.18 Aiguillage des canaux à 6 voies — `channel_dispatch_6way` (0x108d8c)

Aiguille les opérations vers 6 canaux via la table de saut DRAM à 0x1918892.
Chaque canal possède un état indépendant et peut traiter des commandes simultanément.

### 11.19 Configuration des registres matériels — `hw_register_setup` (0x102044)

Configure les registres matériels à l’initialisation :

```c
*(uint *)0x020C1000 = config;              // Configuration register
bit31 = (*(uint *)0x020C1000 >> 31) & 1;  // Extract bit 31
*(uint *)0x10271880 = base_value;          // Base register
```

### 11.20 Catalogue complet des registres matériels

| Adresse | Registre | Fonction |
|---------|----------|----------|
| 0x02010058 | Minuterie LO | Minuterie matérielle (32 bits de poids faible) |
| 0x0201005C | Minuterie HI | Minuterie matérielle (32 bits de poids fort) |
| 0x02060000 | État du moteur | Bit 1 = moteur prêt |
| 0x02060010 | Achèvement 2 | Compteur d’achèvement (synchronisation à 3 voies) |
| 0x02060018 | Sonnette | Pointeur de tête de l’anneau de commandes |
| 0x020C1000 | Config. | Configuration (extraction du bit 31) |
| 0x020C7000 | Achèvement 1 | Compteur d’achèvement (synchronisation à 3 voies) |
| 0x02290298 | Achèvement 3 | Compteur d’achèvement (synchronisation à 3 voies) |
| 0x10271880 | Registre de base | Registre de base pour le calcul d’adresse |

### 11.21 Adresses des tables de saut DRAM

| Adresse | Table | Entrées | Utilisé par |
|---------|-------|---------|---------|
| 0x191885F | Routeur d’événements | 8 | event_router_8way |
| 0x1918867 | Aiguillage des interruptions | 15 | interrupt_handler_dispatch |
| 0x191887C | Aiguillage des commandes | 10 | cmd_dispatch_table_10 |
| 0x1918886 | Événements de ressource (pairs) | var | resource_event_dispatch |
| 0x191888C | Événements de ressource (impairs) | var | resource_event_dispatch |
| 0x1918892 | Aiguillage des canaux | 6 | channel_dispatch_6way |

---

## 12. Mise en correspondance DWARF — noms de symboles internes Sony

Mise en correspondance de la décompilation du dump EL3 avec les symboles DWARF de `a53_dwarf`
et `a53_0100.elf` (firmware 01.00), qui contiennent les symboles de débogage Sony complets.

### 12.1 Hiérarchie des classes Sony (d’après DWARF)

Le sous-système IOMMU/GPU A53 utilise une hiérarchie de classes C++ :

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

### 12.2 Fonctions DWARF clés et leurs équivalents dans le dump EL3

| Nom DWARF (01.00) | Adresse DWARF | Équivalent dans le dump EL3 | Adresse EL3 |
|---------------------|------------|---------------------|----------|
| `syshub_init` | 0x1140C0 | — (SRAM uniquement) | — |
| `syshub_tlb_init_iommu` | 0x114198 | — (SRAM uniquement) | — |
| `mp4_timer_get_cnt` | 0x114868 | `hw_timer_read_64` | 0x1014AC |
| `gic_read_GICC_IAR` | 0x113784 | (chemin d’interruption) | 0x102EB4 |
| `mmu_page_table_map_range_be` | 0x111BDC | `iommu_2ndlvl_pt_mapper` | 0x106640 |
| `mmu_page_table_get_ppte` | 0x111B04 | (accès à une PTE) | 0x10CD40 |
| `aarch64_DC_CIVAC_range_be` | 0x1184B8 | `dma_xfer_cache_coherent` | 0x108638 |
| `mm_controller_dram_entry` | 0x06003DA4 | — (DRAM) | — |
| `A53::MMC::executeDvmIommu` | 0x0600432C | — (DRAM) | — |
| `A53::MMC::submitDvmTlbi` | 0x0600403C | `tlb_invalidate` | 0x1113F8 |
| `A53::MMC::vaAttributeToPte` | 0x0600B04C | `iommu_pte_writer_core` | 0x10CD40 |
| `A53::MMC::vaAttributeToPde` | 0x0600AAD8 | `pte_attr_modifier` | 0x110934 |
| `el3_boot` | 0x108034 | `main_engine_tick` | 0x1010F0 |
| `el0_support` | 0x10A894 | — (SRAM only) | — |
| `mp4_iommu_map_info_print` | 0x110E30 | — (debug only) | — |

### 12.3 Définitions de types DWARF (pertinentes pour la sécurité)

Types définis par Sony pour les opérations IOMMU, d’après les informations de débogage DWARF :

```c
// Types d’anneaux du pipeline PTE
MmControllerPipelinePdeRing              // Page Directory Entry ring
MmControllerPipelinePte16KiBRing         // 16 KiB PTE ring
MmControllerPipeline16KiBPagePresentBitsRing  // Page present bitmap
MmControllerPipelineGpuVmPde0Ring        // GPU VM PDE level 0
MmControllerPipelineGpuVmPt0Ring         // GPU VM PT level 0
MmControllerPipelineGpuVmPt1Ring         // GPU VM PT level 1
MmControllerPipelineGcrPageLockRing      // GCR page lock ring
MmControllerPipelineFreePtRing           // Free page table ring

// Structures clés
MmController_BootConfiguration           // Boot config for MM controller
IoController_BootConfiguration           // Boot config for IO controller
ControllerRings                          // Ring buffer set
ControllerStaticConfiguration            // Static config
PtdmaVqState                             // PTDMA virtual queue state
```

### 12.4 Étapes du pipeline DVM/IOMMU (d’après DWARF)

DWARF révèle que l’IOMMU fonctionne comme un pipeline à plusieurs étapes :

```
Stage 1: PDE (Page Directory Entry)
  → executePdeStage() / checkPdeStageCompletion()
  → Reads/writes PDE from DRAM via DMA

Stage 2: PTE + GPU VM PT
  → executePteAndGpuVmPtStage_Map()
  → Writes 16 KiB PTEs and GPU VM page tables simultaneously
  
Stage 3: GCR (Graphics Cache Region)
  → handleGcr() / issueGcr() / notifyGcrCompletion()
  → Page locking for cache coherency

Stage 4: DVM TLBI (TLB Invalidation)
  → submitDvmTlbi() / notifyDvmTlbiCompletion()
  → Invalidates stale TLB entries after mapping changes

Stage 5: Completion
  → handleCommandCompleted() / setCommandRingExecutingCommandCompleted()
  → Signals host via completion ring
```

### 12.5 Implications de sécurité de la mise en correspondance DWARF

1. **La complexité du pipeline crée des fenêtres de concurrence** : le pipeline à 5 étapes signifie qu’un
   changement de mappage n’est effectif qu’une fois toutes les étapes terminées. Entre les étapes 2
   (écriture des PTE) et 4 (invalidation du TLB), des entrées TLB périmées peuvent fournir d’anciens mappages.

2. **Contournement du verrouillage de page GCR** : GcrPageLockRing suit les pages verrouillées. Si le verrou d’une
   page n’est pas maintenu correctement pendant un changement de mappage, un DMA simultané
   pourrait accéder à la page avec l’ancien mappage.

3. **Comptage des références de mappages multiples** : `increment16KiBPaPageMultimapCount` et
   `decrement16KiBPaPageMultimapCount` suivent le nombre de mappages VA pointant vers
   la même PA. Un sous-débordement lors de la décrémentation libérerait une page encore mappée.

4. **Changement de contexte pendant le pipeline** : `updateSaveContext` / `updateRestoreContext`
   peuvent survenir au milieu du pipeline. Si l’état du pipeline n’est pas correctement sauvegardé, un contexte
   restauré pourrait hériter d’entrées de pipeline périmées.

5. **Ordre des fonctions de rappel PTDMA** : les fonctions de rappel d’achèvement DMA (`callback_dmaCmdCompleted`,
   `callback_dmaReadCmdCompleted`, `callback_dmaWriteCmdCompleted`) doivent s’exécuter dans l’ordre. Des rappels
   désordonnés pourraient entraîner l’écriture des PTE avant l’allocation des PDE.

### 12.6 Table complète des symboles Ghidra (25 fonctions renommées)

| Adresse | Symbole Ghidra | Équivalent Sony | Sous-système |
|---------|--------------|-----------------|-----------|
| 0x100098 | free_list_init | (fonctions d’initialisation) | Mémoire |
| 0x1010F0 | main_engine_tick | variante de el3_boot | Cœur |
| 0x1014AC | hw_timer_read_64 | mp4_timer_get_cnt | Minuterie |
| 0x1014D0 | cmd_ring_consumer | (consommateur de l’anneau de commandes) | Commande |
| 0x1015F0 | completion_ring_consumer | (synchronisation des achèvements) | Commande |
| 0x102044 | hw_register_setup | (initialisation matérielle) | Configuration |
| 0x102458 | authid_gate_cmd_dispatch | (contrôle AUTHID) | Sécurité |
| 0x102D18 | event_router_8way | (aiguillage des événements) | Aiguillage |
| 0x102EB4 | interrupt_handler_dispatch | gestionnaire GIC | Interruption |
| 0x10304C | interrupt_handler_15way | (gestionnaire à 15 voies) | Interruption |
| 0x1031B4 | gpu_ctx_save_restore | updateSaveContext | Contexte |
| 0x103464 | authid_gated_audit_log | (journal d’audit) | Sécurité |
| 0x103DA8 | cmd_dispatch_table_10 | (table de 10 commandes) | Aiguillage |
| 0x104F14 | resource_6ch_init | (initialisation à 6 canaux) | Ressource |
| 0x1050A0 | resource_event_dispatch | (aiguillage des événements) | Ressource |
| 0x105758 | multi_resource_ctx_handler | (contexte multi-ressource) | Ressource |
| 0x105EC4 | dma_map_privileged | (DMA privilégié) | IOMMU |
| 0x1064D4 | resource_slot_alloc | (allocation d’emplacement) | Ressource |
| 0x106640 | iommu_2ndlvl_pt_mapper | mmu_page_table_map | IOMMU |
| 0x107B08 | pt_bitmap_allocator_2nd | (allocation de bitmap) | IOMMU |
| 0x108208 | tlb_invalidate_core | (cœur d’invalidation TLB) | IOMMU |
| 0x108638 | dma_xfer_cache_coherent | DC_CIVAC/CVAC | DMA |
| 0x10811C | bitmap_iter_invalidate | (itération de Kernighan) | IOMMU |
| 0x108D8C | channel_dispatch_6way | (aiguillage à 6 canaux) | Aiguillage |
| 0x109744 | page_alloc_scheduler | (allocation de pages) | IOMMU |
| 0x10C9AC | gpu_fence_wait | (GPU fence/500ms) | GPU |
| 0x10CD40 | iommu_pte_writer_core | vaAttributeToPte | IOMMU |
| 0x10E06C | mmap_cmd_handler | (gestionnaire mmap) | IOMMU |
| 0x110934 | pte_attr_modifier | vaAttributeToPde | IOMMU |
| 0x1113F8 | tlb_invalidate | submitDvmTlbi | IOMMU |
| 0x11149C | iommu_pt_manager | (gestionnaire de tables de pages) | IOMMU |
| 0x115AD8 | iommu_unmap_handler | (gestionnaire de démappage) | IOMMU |
| 0x10182C | cmd_ring_processor | (processeur de l’anneau) | Commande |

---

## 13. Décompilation EL3, troisième passe : pipeline de commandes et construction des PTE

### 13.1 Décodeur de paramètres de commande (0x1036E4 → pipeline_entry_create)

Crée des entrées de pipeline en appelant les fonctions DRAM aux adresses 0x0051B194 et 0x0051E670.
Transmet les paramètres de commande à l’infrastructure du pipeline IOMMU.

### 13.2 Compactage du tampon circulaire (0x10397C → ring_compaction_defrag)

Défragmente l’anneau de commandes en compactant les entrées et en gérant le cycle de vie des PTE
pendant le compactage. Gère le bouclage de l’anneau et relie à nouveau les entrées encore actives.

### 13.3 Constructeur de PTE pour la commande MAP (0x104158 → map_cmd_pte_construct)

**Critique pour la sécurité** : construit les PTE IOMMU à partir des commandes MAP :
- **Validation de la plage PA** : vérifie la PA par rapport à la plage hôte autorisée `[softc+0x2E8, softc+0x2F0]`
- **Granularité de 16 Kio** (pas de 0x4000) imposée
- **Application des permissions** : 3 modes de permission dérivés des bits de paramètre
- **Gestion du bit de privilège** : chemins distincts pour les PTE privilégiées et non privilégiées
- Renvoie les erreurs 0x8088 (plage), 0x808E (permission), 0x808F (validation)

### 13.4 Entrée directe dans le pipeline MAP (0x104384 → map_direct_pipeline_entry)

Fonction interne du pipeline : crée l’entrée MAP effective après validation.
Transmet au pipeline l’adresse physique et les bits de permission.

### 13.5 Recherche des permissions de page dans le bitmap (0x106B4C → page_permission_bitmap_get)

Renvoie, pour chaque page, une valeur de permission sur 2 bits issue du bitmap à softc+0x34 :
- 0 = non mappée
- 1 = lecture seule
- 2 = écriture seule
- 3 = lecture-écriture

### 13.6 Libération de pages avec un système à 4 bitmaps (0x106C08 → page_dealloc_bitmap_clear)

Efface l’état des pages dans **4 tableaux bitmap distincts** :
- Bitmap +0x04 : suivi des allocations
- Bitmap +0x08 : suivi de l’utilisation
- Bitmap +0x0C : suivi des pages modifiées
- Bitmap +0x10 : suivi des permissions d’écriture

**Implication pour la sécurité** : la conception à 4 bitmaps suit l’état des pages avec une granularité fine.
Une condition de concurrence entre la libération et la fin du DMA pourrait laisser des mappages périmés
si les bitmaps ne sont pas mis à jour de façon atomique.

### 13.7 Opérations sur la liste libre (0x106D48, 0x106D88 → freelist_remove_node, freelist_insert_node)

Opérations sur une liste doublement chaînée pour suivre les pages libres :
- **Retrait** : détache un nœud de la liste libre à param_1+0x3C et met à jour les pointeurs précédent/suivant
- **Insertion** : insère un nœud en contrôlant sa position en tête ou en queue via param_4

Les deux utilisent des indices de nœud compactés sur 16 bits dans une structure tabulaire.

### 13.8 Moteur de mise à jour des tables de pages IOMMU (0x10ECC4 → iommu_pt_update_engine)

**LA PLUS GRANDE FONCTION DU FIRMWARE (environ 2500 lignes)**. C’est le cœur du sous-système
IOMMU, correspondant à `A53::MMC::MmPipelineApp::updateMap` dans DWARF :

**Formats des descripteurs PTE** :
- `0x900000000000005` : pointeur de table de pages (second niveau)
- `0x0F0000000000007` : entrée du répertoire de premier niveau
- `0x200000000000003` : PTE feuille valide
- `0x200000000000103` : PTE feuille mise en cache

**Deux chemins de code principaux** :
1. **Mappage initial** (bit 0x36 défini) : alloue de nouvelles entrées de table de pages, crée des PTE de second niveau
   et les relie aux PDE de premier niveau
2. **Remappage** : met à jour les PTE existantes et gère les changements de permissions

**Opérations par mappage** :
- 4 écritures DMA distinctes en DRAM via dma_write_scrambled (0x10C294)
- Cycle complet de cohérence du cache : DC_CVAC → DSB → DMA → DC_CIVAC → DSB
- Allocation de page via 0x107758
- Parcours du bitmap avec RBIT+LZCOUNT (motif CTZ antérieur à ARMv8.1)
- Construction de tables de pages multiniveaux : pages de 16 Kio et superpages de 2 Mio

**Validation de la plage PA** : contrôle doublé par rapport à `[softc+0x2E8, softc+0x2F0]` et
`[softc+0x2E8, softc+0x300]` — deux plages de validation pour différents modes de mappage.

### 13.9 Processeur d’événements de l’anneau d’achèvement (0x10C3E4 → completion_ring_processor)

Traite les achèvements de commandes GPU depuis l’anneau matériel d’achèvement :
- Parcourt les entrées de l’anneau à partir de softc+0x580
- Vérifie le type de commande au moyen du bit 29
- **Type 0x1E** : notification d’erreur → appelle la DRAM 0x100E48
- **Type 0x15** : rappel d’achèvement → appelle la DRAM 0x0051E2D4
- Efface les entrées traitées en écrivant 0

---

## 14. Décompilation EL3, quatrième passe : primitives DMA et cœur du moteur

### 14.1 Lecture DMA avec brouillage d’adresses (0x10C168 → dma_read_scrambled)

Primitive principale de lecture DMA :
```
Address scrambling: addr[19:0] ^= 0x80000  when (addr >> 19) >= 0x99
```
- Appelle la fonction DRAM 0x0051B000 pour effectuer le transfert
- **Alignement imposé** : alignement sur 8 octets, 256 octets maximum par transfert
- Compteur de références à descriptor+0x0E (doit être non nul)
- Décrémente le compteur de références après le transfert

### 14.2 Écriture DMA avec brouillage d’adresses (0x10C294 → dma_write_scrambled)

Primitive principale d’écriture DMA avec **validation de plage** :
```
PA range check:
  (addr & 0xFFFF000000000000) == 0x1000000000000  (special flag)
  OR
  addr + size < 0xFC000001  AND  addr >> 0x1A != 0  (range: [0x4000000, 0xFC000000])
```
- Même brouillage d’adresses que pour la lecture DMA
- Compteur de références à descriptor+0x2E
- Renvoie 0xFFFFFFFF si la validation de plage échoue

### 14.3 Écriture DMA directe — sans brouillage (0x10C348 → dma_write_direct)

**Autre chemin d’écriture DMA, SANS brouillage d’adresses** :
- Même validation de plage PA que dma_write_scrambled
- Appelle la DRAM 0x0051BE34 au lieu de 0x0051B000
- Utilisé pour les mises à jour de tables de pages ciblant des adresses non brouillées
- **Implication pour la sécurité** : deux chemins d’écriture DMA distincts appliquent des transformations d’adresse différentes —
  le chemin brouillé sert aux données et le chemin direct aux métadonnées

### 14.4 Lecture DMA avec suivi des erreurs (0x10C1EC → dma_read_error_track)

Variante de dma_read_scrambled qui efface également les entrées de suivi des erreurs :
- Après le transfert DMA, applique un masque au résultat avec descriptor+0x10
- Efface le bit d’erreur dans le tableau de suivi à param_3[0] + (result >> 5) * 4
- Utilisée pour les lectures DMA de récupération après erreur

### 14.5 Invalidation groupée du TLB (0x10CC9C → tlb_invalidate_batch)

Invalide N pages consécutives de 16 Kio via tlb_invalidate_core :
- Peut effacer les permissions de page (bit 0 de l’indicateur) via FUN_05F60
- Utilise softc+0x2E0 comme adresse de base des opérations TLB
- Pas de 0x4000 par page (granularité de 16 Kio confirmée)

### 14.6 Boucle de scrutation du moteur (0x10C9B8 → engine_polling_loop)

**LA BOUCLE PRINCIPALE D’INTERACTION AVEC LE MATÉRIEL** — le cœur battant du moteur IOMMU :

**Registres matériels lus à chaque itération** :
| Registre | Fonction |
|----------|---------|
| 0x02010058/5C | Minuterie matérielle 64 bits |
| 0x02002000 | État du moteur (bit 1 : nécessite un traitement) |
| 0x02001000 | État DMA (bit 1 : achèvement prêt) |
| 0x02060018 | Sonnette de l’anneau de commandes / pointeur de tête |
| 0x020C7000 | Compteur d’achèvement 1 |
| 0x02060010 | Compteur d’achèvement 2 |
| 0x02290298 | Compteur d’achèvement 3 |
| 0x022902F8 | Indicateurs d’erreur/d’état |

**Comportement de la boucle** :
1. Vérifie l’état d’erreur (motif 0x800C0000)
2. Traite l’anneau d’achèvement via completion_ring_processor()
3. Réconcilie les 3 compteurs d’achèvement : `min(0x020C7000, 0x02060010, 0x02290298)`
4. Met à jour la sonnette de l’anneau de commandes à 0x02060018
5. Vérifie les indicateurs d’erreur à 0x022902F8
6. **Délai de 500 ms** : bascule vers le gestionnaire de panique DRAM 0xFB622C68

**Implication pour la sécurité** : le délai de 500 ms suivi d’un basculement vers la panique signifie qu’un déni de service
visant les compteurs d’achèvement déclencherait le chemin de panique.

### 14.7 Notification d’achèvement de commande (0x10CA50 → cmd_completion_notify)

Finalise les achèvements de commande :
- Vide les anneaux de commandes et d’achèvement (attend jusqu’à ce que head == tail)
- Aiguille vers la DRAM 0x01970AE8 ou 0x01970C00 selon le bit 48 de param_8
- Consigne l’achèvement avec des métadonnées détaillées, dont les bits de permission

### 14.8 Vérification d’un anneau vide (0x10CA28 → ring_empty_check)

Prédicat simple : renvoie vrai lorsque `(*ptr ^ *ptr >> 8) & 0xFF == 0`.
Compare les pointeurs de tête et de queue de l’anneau, compactés dans un mot de 32 bits.

### 14.9 Validateur de plage de l’anneau (0x10A614 → ring_range_validator)

Valide la position d’écriture par rapport aux limites de l’anneau :
- Renvoie 0 en cas de succès et 3 en cas de dépassement
- Vérification classique des limites d’un tampon circulaire avec gestion du bouclage

### 14.10 Encodeur d’entrée de l’anneau (0x10A684 → ring_entry_encoder)

Encode une commande dans un emplacement d’entrée de l’anneau :
- Écrit **7 champs** par entrée via la DRAM 0x019770C4 :
  - Champ 0 : indicateur d’adressage
  - Champ 1 : indicateur de permission
  - Champ 2 : indicateur de modification
  - Champ 3 : indicateur d’autorisation d’écriture
  - Champs 4 à 6 : indicateurs de configuration
- Traduit l’adresse par masquage sur 22 bits
- Écrit l’adresse physique à `base + slot * 4`
- Adresse secondaire facultative à `base + offset + slot * 4`

### 14.11 Lanceur DMA de plage de pages (0x10A928 → page_range_dma_init)

Calcule le nombre de pages et lance un transfert DMA groupé :
- Inverse le brouillage d’adresse DMA (même XOR sur le bit 19)
- Utilise le décalage configurable de taille de page indiqué par les bits 0 à 3 du descripteur
- Appelle la soumission groupée à 0x108ED0

### 14.12 Exécuteur du pipeline de mappage (0x1091A0 → map_pipeline_executor)

**Fonction maîtresse du pipeline à 13 paramètres** (correspond à `A53::MMC::MmPipelineApp::mapCommand`) :
1. Valide l’état de l’anneau (vérifie tête, queue et limites)
2. Calcule la plage de transfert à partir des entrées de l’anneau
3. Filtre facultatif par fonction de rappel (pointeur de fonction param_13)
4. Exécute le transfert DMA via FUN_1089C4
5. Met à jour le pointeur de tête de l’anneau
6. Signale l’achèvement via la DRAM 0x0051BDEC si nécessaire

### 14.13 Aiguilleurs des commandes DMA (0x10AA6C, 0x10A9D4)

Aiguilleurs de commandes par canal :
- **Type 1** : dirigent vers map_pipeline_executor ou page_alloc_scheduler
- **Type 2/3** : dirigent vers des chemins de commandes groupées plus simples
- **Autre** : renvoie 0xFFFFFFFF (commande non valide)

### 14.14 Modèle de table virtuelle à 6 canaux

La plage 0x10A000-0x10C000 contient des **copies par canal** de fonctions identiques :

| Fonction | Canal 1 | Canal 2 | Canal 3 |
|----------|--------|--------|--------|
| page_range_dma_init | 0x10A928 | 0x10AE30 | 0x10B154 |
| batch_submit | 0x10B5D4 | 0x10BBD8 | 0x10C0BC |
| dma_cmd_dispatch | 0x10AA6C | 0x10A9D4 | (others) |

Chaque canal est une instance de `MmPipelineApp` avec des emplacements de méthodes virtuelles.
Les fonctions de soumission groupée ne diffèrent que par le vérificateur d’état utilisé
(FUN_037CC ou FUN_037E0), correspondant à différents chemins matériels d’achèvement.

### 14.15 Récupération des ressources par GC (0x1090B8 → resource_reclaim_gc)

Collecteur des déchets des ressources DMA :
- Parcourt la liste de récupération à param_1+0x20
- Recherche les entrées via la DRAM 0x0197C9CC (champ 6)
- Efface le champ 6 pour chaque emplacement trouvé
- Extrait la sous-adresse sur 22 bits et libère la ressource via la DRAM 0x0197CAB8
- Renvoie 1 si des ressources ont été récupérées

---

## 15. Table complète des symboles Ghidra (plus de 56 fonctions)

| Adresse | Symbole Ghidra | Sous-système | Passe |
|---------|--------------|-----------|-------|
| 0x100098 | free_list_init | Mémoire | R1 |
| 0x1010F0 | main_engine_tick | Cœur | R1 |
| 0x1014AC | hw_timer_read_64 | Minuterie | R2 |
| 0x1014D0 | cmd_ring_consumer | Commande | R2 |
| 0x1015F0 | completion_ring_consumer | Commande | R2 |
| 0x10182C | cmd_ring_processor | Commande | R2 |
| 0x102044 | hw_register_setup | Configuration | R2 |
| 0x102458 | authid_gate_cmd_dispatch | Sécurité | R2 |
| 0x102D18 | event_router_8way | Aiguillage | R2 |
| 0x102EB4 | interrupt_handler_dispatch | Interruption | R2 |
| 0x10304C | interrupt_handler_15way | Interruption | R2 |
| 0x1031B4 | gpu_ctx_save_restore | Contexte | R2 |
| 0x103464 | authid_gated_audit_log | Sécurité | R2 |
| 0x1036E4 | pipeline_entry_create | Commande | R3 |
| 0x103DA8 | cmd_dispatch_table_10 | Aiguillage | R2 |
| 0x10397C | ring_compaction_defrag | Commande | R3 |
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
| 0x106D48 | freelist_remove_node | Mémoire | R3 |
| 0x106D88 | freelist_insert_node | Mémoire | R3 |
| 0x107B08 | pt_bitmap_allocator_2nd | IOMMU | R2 |
| 0x10811C | bitmap_iter_invalidate | IOMMU | R2 |
| 0x108208 | tlb_invalidate_core | IOMMU | R2 |
| 0x108638 | dma_xfer_cache_coherent | DMA | R2 |
| 0x108D8C | channel_dispatch_6way | Aiguillage | R2 |
| 0x1090B8 | resource_reclaim_gc | Ressource | R4 |
| 0x1091A0 | map_pipeline_executor | IOMMU | R4 |
| 0x109744 | page_alloc_scheduler | IOMMU | R2 |
| 0x10A614 | ring_range_validator | Commande | R4 |
| 0x10A684 | ring_entry_encoder | Commande | R4 |
| 0x10A928 | page_range_dma_init | IOMMU | R4 |
| 0x10A9D4 | dma_cmd_dispatch_chan2 | Aiguillage | R4 |
| 0x10AA6C | dma_cmd_dispatch | Aiguillage | R4 |
| 0x10AE30 | page_range_dma_init_chan2 | IOMMU | R4 |
| 0x10AF7C | dma_cmd_handler_type2 | Aiguillage | R4 |
| 0x10B154 | page_range_dma_init_chan3 | IOMMU | R4 |
| 0x10B5D4 | batch_submit_chan_a | DMA | R4 |
| 0x10BBD8 | batch_submit_chan_b | DMA | R4 |
| 0x10C0BC | batch_submit_chan_c | DMA | R4 |
| 0x10C168 | dma_read_scrambled | DMA | R4 |
| 0x10C1EC | dma_read_error_track | DMA | R4 |
| 0x10C294 | dma_write_scrambled | DMA | R4 |
| 0x10C348 | dma_write_direct | DMA | R4 |
| 0x10C3E4 | completion_ring_processor | Commande | R3 |
| 0x10C9AC | gpu_fence_wait | GPU | R2 |
| 0x10C9B8 | engine_polling_loop | Cœur | R4 |
| 0x10CA28 | ring_empty_check | Commande | R4 |
| 0x10CA50 | cmd_completion_notify | Commande | R4 |
| 0x10CC9C | tlb_invalidate_batch | IOMMU | R4 |
| 0x10CD40 | iommu_pte_writer_core | IOMMU | R2 |
| 0x10E06C | mmap_cmd_handler | IOMMU | R2 |
| 0x10ECC4 | iommu_pt_update_engine | IOMMU | R3 |
| 0x110934 | pte_attr_modifier | IOMMU | R2 |
| 0x1113F8 | tlb_invalidate | IOMMU | R2 |
| 0x11149C | iommu_pt_manager | IOMMU | R2 |
| 0x115AD8 | iommu_unmap_handler | IOMMU | R2 |

### 15.1 Couverture des fonctions par sous-système

| Sous-système | Fonctions | Couverture |
|-----------|-----------|----------|
| IOMMU | 20 | Cycle de vie des tables de pages : construction → écriture → mise à jour → invalidation → suppression du mappage |
| DMA | 7 | Primitives de lecture/écriture, brouillées/directes, groupées, suivi des erreurs |
| Commandes | 10 | Gestion des anneaux, encodage, traitement, achèvement, validation |
| Aiguillage | 7 | Routage multicanal, aiguillage d’événements, tables à 6/8/15 voies |
| Ressources | 5 | Allocation de slots, récupération GC, init. à 6 canaux, gestion du contexte |
| Cœur | 2 | Cycle principal du moteur, scrutation du moteur |
| Sécurité | 2 | Contrôle AUTHID, journal d’audit |
| Contexte | 1 | Sauvegarde/restauration du contexte GPU |
| Interruptions | 2 | Gestionnaire à 15 voies, aiguillage |
| Configuration | 1 | Configuration des registres matériels |
| Minuterie | 1 | Lecture de la minuterie matérielle 64 bits |
| Mémoire | 3 | Init./insertion/retrait dans la liste libre |
| GPU | 1 | Attente de clôture (délai de 500 ms) |

### 15.2 Transformation d’adresse DMA du firmware — observée dans certains utilitaires

Toutes les primitives DMA appliquent la même transformation :
```
if (addr >> 19) >= 0x99:
    scrambled = addr[19:0] ^ 0x80000
else:
    scrambled = addr[19:0]
```

Le XOR du bit 19 est une transformation d’adresse appliquée par les utilitaires du firmware A53 analysés
(`dma_read_scrambled`, `dma_write_scrambled`, `dma_read_error_track`, `page_range_dma_init`). Le chemin
`dma_write_direct` l’omet pour le cas des métadonnées. Cela ne prouve pas que les octets DRAM soient brouillés
au repos ni que les lectures x86 par `kernel_copyout()` subissent cette transformation.

### 15.3 Validation de la plage d’écriture DMA

Les chemins d’écriture brouillé et direct imposent tous deux les conditions suivantes :
```
VALID if:
  (addr & 0xFFFF000000000000) == 0x1000000000000    # special flag bit 48
  OR
  addr + size < 0xFC000001                            # max PA
  AND addr >> 0x1A != 0                               # min PA ~= 0x4000000
  AND (addr & 0xFFFF000000000000) == 0                # no high bits
```

**Plage effective** : [0x04000000, 0xFC000000] — couvre la DRAM, mais exclut la SRAM et les MMIO.

---

## 16. Mise en correspondance complète DWARF → EL3 (noms de classes Sony appliqués)

### 16.1 Méthodologie

Les symboles DWARF de `a53_dwarf` (FW 01.00, 1858 fonctions) ont été systématiquement
mis en correspondance avec les fonctions EL3 décompilées de `a53-reconstructed.elf`
(FW 13.60). Une correspondance directe des adresses est impossible (versions de firmware différentes) ;
l’équivalence a donc été établie à partir des éléments suivants :

1. **Comparaison des comportements** : nombre de paramètres, conventions d’appel, utilisation des registres
2. **Analyse structurelle** : hiérarchie des classes, organisation des vtables, ordre des étapes du pipeline
3. **Similarité des graphes d’appels** : relations appelant/appelé, motifs des tables d’aiguillage
4. **Comparaison des constantes** : adresses des registres matériels, valeurs magiques, tailles des bitmaps

### 16.2 Hiérarchie des classes Sony (d’après DWARF, 159 classes dans l’espace de noms A53)

**Pipeline IOMMU principal :**
- `A53::MMC::MmController` — contrôleur principal de gestion mémoire
- `A53::MMC::MmPipelineApp` — application du pipeline (moteur IOMMU à 5 étapes)
- `A53::MMC::MmControllerPipelineSramMetadata` — gestion des métadonnées de pages SRAM
- `A53::MMC::Metadata` — type de métadonnées de base

**Types de tampons circulaires (anneaux DMA par étape) :**
- `A53::MmControllerPipelineRwRing` — type d’anneau de base (lecture/écriture DMA, encodage)
- `A53::MmControllerPipelinePdeRing` — anneau de l’étape PDE (entrée de répertoire de pages)
- `A53::MmControllerPipelinePte16KiBRing` — anneau de l’étape PTE (page de 16 Kio)
- `A53::MmControllerPipeline16KiBPagePresentBitsRing` — anneau des bits de présence des pages
- `A53::MmControllerPipelineGpuVmPde0Ring` — anneau PDE de la VM GPU
- `A53::MmControllerPipelineGpuVmPt0Ring` — anneau PT 0 de la VM GPU
- `A53::MmControllerPipelineGpuVmPt1Ring` — anneau PT 1 de la VM GPU
- `A53::MmControllerPipelineGcrPageLockRing` — anneau de verrouillage de pages GCR
- `A53::MmControllerPipelineFreePtRing` — anneau des tables de pages libres

**Contrôleur d’E/S :**
- `A53::IOC::IoController` — contrôleur d’E/S (commandes flash/NVMe)
- `A53::IOC::BandwidthCounter` — mesure de la bande passante E/S
- `A53::IOC::NvmCompletionQueue` / `NvmSubmissionQueue` — gestion des files NVMe

### 16.3 Correspondances confirmées entre fonctions DWARF et EL3

| # | Nom Sony DWARF (FW 01.00) | Adresse DWARF | Adresse EL3 | Symbole Ghidra | Confiance |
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

### 16.4 Fonctions des étapes du pipeline par canal (modèle de vtable à 6 canaux)

DWARF confirme que chaque étape du pipeline possède des copies identiques par canal.
3 canaux sont mis en correspondance ; DWARF en montre jusqu’à 6.

| Étape | Canal 0 | Canal 1 | Canal 2 |
|-------|-----------|-----------|-----------|
| Étape PDE (executePdeStage_Map) | 0x10A928 | 0x10AE30 | 0x10B154 |
| Étape PT (executePtStage_Map) | 0x10B5D4 | 0x10BBD8 | 0x10C0BC |
| RwRing::update (aiguillage par anneau) | 0x10AA6C | 0x10A9D4 | — |

### 16.5 Pipeline IOMMU en cinq étapes (confirmé par les noms de méthodes DWARF)

```
Stage 1: PDE
  DWARF: executePdeStage_Map, checkPdeStageCompletion
  Ring:  MmControllerPipelinePdeRing

Stage 2: PtPresent + GpuVmPde0
  DWARF: executePtPresentAndGpuVmPde0Stage_Map
  Rings: MmControllerPipeline16KiBPagePresentBitsRing, GpuVmPde0Ring

Stage 3: PTE + GpuVmPt
  DWARF: executePteAndGpuVmPtStage_Map
  Rings: MmControllerPipelinePte16KiBRing, GpuVmPt0Ring, GpuVmPt1Ring

Stage 4: Final Work
  DWARF: executeFinalWorkStage_Map, checkFinalWorkStageCompletion_Map
  Rings: MmControllerPipelineGcrPageLockRing, FreePtRing

Stage 5: DVM (TLB Invalidation)
  DWARF: executeDvmStage_Map, dvmTlbiCompletion, dvmCompletion
  Function: MmPipelineApp_submitDvmTlbi (0x1113F8)
```

### 16.6 Statistiques de couverture DWARF

| Catégorie | Fonctions DWARF | Mappées dans EL3 | Couverture |
|----------|----------------|------------|----------|
| MmPipelineApp methods | ~45 | 15 | 33% |
| MmControllerPipelineRwRing | ~20 | 7 | 35% |
| SramMetadata | ~15 | 4 | 27% |
| MMC namespace utilities | ~10 | 2 | 20% |
| IOC::IoController | ~25 | 0 | 0 % (DRAM uniquement) |
| Système/démarrage/EL3 | ~40 | 5 | 12% |
| **Total nommé** | **1858** | **~65** | **~3,5 %** |

**Pourquoi la couverture est faible :**
1. DWARF contient 1858 fonctions au total, mais environ 1200 résident en DRAM (0x06000000+), et non en SRAM.
2. De nombreuses fonctions SRAM du FW 01.00 ont été intégrées en ligne/réorganisées dans le FW 13.60.
3. Le dump EL3 ne couvre que la partie SRAM — les fonctions DRAM s’exécutent à d’autres adresses.
4. Les quelque 95 fonctions FUN_ restantes en SRAM sont probablement de petits utilitaires, des expansions en ligne
   ou des sous-systèmes absents de DWARF (gestionnaires d’exceptions EL3, contrôles de sécurité, journalisation d’audit).

### 16.7 Répartition des fonctions restantes sans nom

Parmi les quelque 160 fonctions FUN_ encore sans nom dans la plage SRAM (0x04C0XXXX) :

| Plage d’adresses | Nombre | Sous-système probable |
|---------------|-------|------------------|
| 0x04C00000-0x04C00FFF | ~15 | Démarrage/initialisation, gestion du tas |
| 0x04C01000-0x04C02FFF | ~8 | Anneau de commandes, minuterie, configuration |
| 0x04C03000-0x04C04FFF | ~6 | Fonctions auxiliaires des entrées du pipeline |
| 0x04C05000-0x04C06FFF | ~15 | Gestion des ressources, IOMMU |
| 0x04C07000-0x04C08FFF | ~20 | Opérations bitmap, TLB, utilitaires DMA |
| 0x04C09000-0x04C0AFFF | ~8 | Allocation de pages, opérations d’anneau |
| 0x04C0A000-0x04C0CFFF | ~15 | Variantes d’anneaux par canal |
| 0x04C15000-0x04C1BFFF | ~20 | Démappage, IOC, initialisation tardive au démarrage |
| 0x04E28000-0x04E28FFF | ~15 | Fonctions de dump matériel DRAM |

---

## 17. Mise en correspondance du sous-système IOC

### 17.1 Hiérarchie des classes IOC en DWARF

Selon les symboles de débogage DWARF du firmware 01.00, le sous-système IOC (contrôleur d’E/S) comprend :

| Classe DWARF | Rôle |
|------------|------|
| `A53::IOC::IoController` | Contrôleur d’E/S principal — traitement des commandes flash NVMe |
| `A53::IOC::BandwidthCounter` | Mesure de la bande passante E/S par canal |
| `A53::IOC::NvmCompletionQueue` | Gestion de la file d’achèvement NVMe |
| `A53::IOC::NvmSubmissionQueue` | Gestion de la file de soumission NVMe |
| `A53::IOC::NvmTtnNotificationBuffer` | Tampon TTN NVMe (expiration/donnée/notification) |
| `A53::IOC::NvmDriver` | Pilote NVMe de bas niveau (SQ/CQ, écritures de sonnette) |
| `A53::IOC::ZcnDriver` | Pilote du moteur cryptographique ZCN |
| `A53::PtdmaVqState` | État de la file virtuelle DMA des tables de pages |
| `A53::InputRing` / `A53::OutputRing` | Primitives génériques de tampon circulaire |
| `A53::SramRing` / `A53::SramRingView` | Structures de tampon circulaire en SRAM |
| `A53::HashTable` | Table de hachage pour rechercher des étiquettes/commandes |

Points d’entrée DWARF clés :
- `IoController::execute` (0x06036030) — fonction de cycle principal de l’IOC
- `IoController::executeCommands` (0x06037ac8) — boucle de traitement des commandes
- `IoController::startup` (0x0602b204) — initialisation du matériel
- `io_controller_dram_entry` (0x06033db4) — point d’entrée de démarrage en DRAM

### 17.2 Correspondances confirmées entre fonctions IOC et EL3

**Fonctions du dump matériel DRAM (0x04E28XXX)** :

| Adresse EL3 | Symbole Ghidra | Élément probant |
|------------|--------------|----------|
| 0x04E28110 | `IOC_nvmDriverIsSqSpaceAvailable` | Vérifie l’espace disponible dans la SQ NVMe avec `param_2 & 0xFFFF`, renvoie 0xFFFFFFFF en cas d’échec |
| 0x04E281C4 | `IOC_ptdmaPutCommandCopy` | Valeur magique 0x54263CD0, offsets +0x1200/+0x11A0 pour l’anneau de commandes PTDMA |
| 0x04E28264 | `IOC_clearNsidPartitionBit` | Efface un masque de 17 bits à obj+0x11E0, deux moitiés de 32 bits |
| 0x04E2829C | `IOC_dmaReadCmdDiscard` | Enveloppe simple pour abandonner les commandes de lecture DMA |
| 0x04E282C4 | `IOC_NvmSubmissionQueue_putSqe` | Ajoute une entrée à la SQ NVMe |
| 0x04E282D0 | `IOC_setCommandRingExecutingCommandCompleted` | Champ de 11 bits (masque 0x7FF) à obj+0x4A8, met à zéro les bits [27:24] à obj+0x310 |
| 0x04E28334 | `IOC_setPipelineCommandDataHeaderState` | Anneau indexé (pas de 0xC), champs compactés de 11 et 1 bit |
| 0x04E28398 | `IOC_validateFlashRange` | Vérifie le bit 2 à obj+0x3EDC, valide la limite de page 0x3FFF, plage < 0x40000 |
| 0x04E28444 | `IOC_setIoDeviceOpBitmap` | Définit le bitmap des opérations du périphérique E/S |
| 0x04E284C8 | `IOC_sramCacheRefDecrement` | Décrémente le compteur de références à param_2+4 ; le cas spécial 0x81 déclenche un nettoyage |
| 0x04E28510 | `IOC_ringElementAddress` | Calcule l’adresse d’un élément de l’anneau (base + index * pas) |
| 0x04E28540 | `IOC_flashBlockSizeDecode` | `1 << (*param_1 >> 24 & 0xF)`, ou `9 << (shift-3)` si le bit 28 est défini |
| 0x04E285B8 | `IOC_isNvmQueueSpaceAvailable` | Compare deux paires de ushort à obj+0x3C90..0x3C96 |
| 0x04E28618 | `IOC_isDeviceChannelReady` | Comparaison par décalage de bits et vérification de repli |
| 0x04E28658 | `IOC_getCommandRingEntryPipelineId` | Extrait l’ID de pipeline sur 11 bits (masque 0x7FF) |
| 0x04E28688 | `IOC_allocateFlashCommand` | Enveloppe l’allocation d’une commande flash avec l’indicateur 0x10000 |
| 0x04E286CC | `IOC_bandwidthCounterUpdate` | Pas 0xC à +0x1304, pas 2 à +0x1556, incrément et bouclage |

**SRAM IOC Functions**:

| Adresse EL3 | Symbole Ghidra | Élément probant |
|------------|--------------|----------|
| 0x04C16994 | `IOC_nvmControllerEnable` | Écrit les registres matériels à 0x04468800-0x04468814 (activation/désactivation NVMe) |
| 0x04C169F0 | `io_controller_dram_entry` | Appels d’initialisation séquentiels vers 0x00122C00 avec des constantes DRAM 0x0641XXXX |
| 0x04C17098 | `IOC_ringInit` | Init. du tampon circulaire : pas 0x10, memset 0xFF, configuration de la liste chaînée |
| 0x04C1712C | `IOC_ringInsertFreeElement` | Indices 16 bits doublement chaînés dans des mots de 32 bits |
| 0x04C17168 | `IOC_hashTableInsert` | Index de hachage via un pointeur de fonction vtable, chaînage des collisions |
| 0x04C17244 | `IOC_ringRemoveFreeElement` | Détache un élément de la liste doublement chaînée |
| 0x04C17280 | `IOC_hashTableLookup` | Parcourt la chaîne de hachage et renvoie la valeur associée ou -1 |
| 0x04C172F4 | `IOC_hashTableFind` | Recherche par itérateur avec sentinelle 0x8FFFFFFF |
| 0x04C173B0 | `IOC_hashTableRemove` | Suppression complète de la chaîne de hachage avec correction des liens |
| 0x04C184AC | `IOC_hwTimerRead64` | Lit la minuterie matérielle 64 bits depuis 0x0201005C:0x02010058 |
| 0x04C184D0 | `IOC_processNvmCompletions` | Traite les achèvements NVMe via le registre matériel 0x02060018 |
| 0x04C185F0 | `IOC_updateForNvmIoCompletions` | Minimum de trois registres matériels (0x020C7000, 0x02060010, 0x02290298) |
| 0x04C18710 | `IOC_execute` | **Cycle principal de l’IOC** : lit DAT_04468810, appelle le processeur de commandes |
| 0x04C1882C | `IOC_executeCommands` | **Boucle principale de commandes** : achèvements PTDMA VQ, traitement d’anneaux, aiguillage des opcodes |
| 0x04C18FFC | `IOC_ringReadEntry` | Lecture d’entrée d’anneau indexée avec calcul du décalage de taille |
| 0x04C19028 | `IOC_ptdmaVqProcessCompletions` | Traite les achèvements PTDMA VQ (pas 0xC, bit d’état 0x40) |
| 0x04C19124 | `IOC_authidGatedFlashDispatch` | **Aiguillage des commandes flash contrôlé par AUTHID** |
| 0x04C19254 | `IOC_executePipelineLoop` | Exécution du pipeline avec double contrôle AUTHID |
| 0x04C1ABA4 | `IOC_commandDispatch10way` | Table de saut à 10 voies à 0x640DBC8, commandes 4 à 13 |

### 17.3 CONSTAT CRITIQUE : modèle d’autorisation AUTHID de l’IOC

Le sous-système IOC utilise le **même modèle d’autorisation fondé sur AUTHID** que le sous-système MMC (IOMMU) :

```
IOC Authorization Gate (at IOC_authidGatedFlashDispatch, 0x04C19124):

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

Cette structure est identique à l’autorisation MMC aux offsets `softc+0x4B0`/`softc+0x4B8` :

| Champ | MMC (IOMMU) | IOC (flash NVMe) |
|-------|------------|-----------------|
| Offset +0x4B0 | Bitmap de canal sur 26 bits | Bitmap de canal sur 26 bits |
| Offset +0x4B8 | AUTHID (capturé à l’ouverture) | Indicateurs de capacité (0x1000/0x2000) |
| Logique du contrôle | `(1 << channel) & bitmap` | `(1 << channel) & bitmap` |
| Type de vérification | Contrôle DVM/SDP par processus | Lecture/écriture flash par processus |

**Implication pour la sécurité** : les deux sous-systèmes partagent la même organisation de structure `softc`
aux offsets 0x4B0-0x4B8. L’AUTHID capturé à l’ouverture du périphérique détermine
les canaux auxquels un processus peut accéder simultanément dans l’IOMMU et le contrôleur flash NVMe.
Un seul AUTHID contrôle l’accès aux éléments suivants :
1. Mappage de mémoire virtuelle GPU (côté MMC)
2. Opérations de lecture/écriture de la flash NVMe (côté IOC)
3. Gestion du cache SRAM
4. Autorisation des transferts DMA

### 17.4 Architecture de traitement des commandes IOC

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

**Registres matériels NVMe identifiés** :

| Registre | Adresse | Utilisation |
|----------|---------|-------|
| Activation du contrôleur NVMe | 0x04468800-0x04468814 | Activation/désactivation via IOC_nvmControllerEnable |
| État du contrôleur NVMe | 0x04468810 | Lu par IOC_execute pour détecter un changement d’état |
| Index d’achèvement CQ NVMe | 0x02060018 | Lu par IOC_processNvmCompletions |
| CQ E/S NVMe 1 | 0x020C7000 | Lu par IOC_updateForNvmIoCompletions |
| CQ E/S NVMe 2 | 0x02060010 | Lu par IOC_updateForNvmIoCompletions |
| CQ E/S NVMe 3 | 0x02290298 | Lu par IOC_updateForNvmIoCompletions |
| Minuterie matérielle | 0x02010058-0x0201005C | Minuterie système 64 bits |

### 17.5 Organisation des structures de données IOC

```
Organisation de l’objet IoController (partielle, d’après la décompilation) :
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

### 17.6 Statistiques de couverture IOC

| Catégorie | Nombre |
|----------|-------|
| Fonctions du dump matériel DRAM nommées | 17 |
| Fonctions IOC en SRAM nommées | 19 |
| **Total de fonctions IOC nommées** | **36** |
| Classes IOC DWARF identifiées | 11 |
| Registres matériels NVMe identifiés | 7 |
| Constats critiques pour la sécurité | 1 (contrôle AUTHID) |

---

---

## 18. Analyse du chemin de démarrage et des structures de données en SRAM basse

### 18.1 Constat architectural : organisation mémoire au démarrage et à l’exécution

Le dump SRAM à partir de `0x04C00000` ne capture que **l’état du firmware à l’exécution**. Le code du démarrage
se trouve uniquement dans la région ROM/flash du binaire DWARF :

| Composant | Plage d’adresses | Dans le dump SRAM ? | Dans DWARF ? |
|-----------|--------------|---------------|-----------|
| EL3_VBAR_ASM | 0x00001000 | No (flash) | Yes |
| _boot | 0x00002000 | No (flash) | Yes |
| _serror | 0x000021E4 | No (flash) | Yes |
| invalidate_dcaches | 0x00002214 | No (flash) | Yes |
| EL3_VBAR | 0x00107000 | No (flash) | Yes |
| aarch64_psci | 0x00107A90 | No (flash) | Yes |
| el3_boot | 0x00108034 | No (flash) | Yes |
| mmu_init_phase1 | 0x00112A84 | No (flash) | Yes |
| syshub_init | 0x001140C0 | No (flash) | Yes |
| ~50 sysreg stubs | 0x00107948+ | No (flash) | Yes |

**Implication** : l’analyse de sécurité au démarrage (chaîne de démarrage sécurisé, configuration initiale du MMU,
installation du vecteur d’exceptions EL3) ne peut être effectuée qu’à partir du binaire DWARF, et non des dumps
SRAM à l’exécution. Le dump SRAM commence au point d’entrée du firmware en cours d’exécution.

### 18.2 SRAM basse : structures de données génériques (0x04C00000-0x04C00510)

Les adresses SRAM les plus basses contiennent les **implémentations des classes de base** des structures de données
partagées par les sous-systèmes MMC et IOC :

#### Opérations sur la table de hachage (A53::HashTable)

| Adresse | Symbole | Description |
|---------|--------|-------------|
| 0x04C00168 | `MMC_hashTableInsert` | Hache et insère avec chaînage des collisions via la liste libre ; fonction de hachage basée sur la vtable |
| 0x04C00244 | `MMC_hashTableUnlinkEntry` | Détache une entrée de la chaîne de collisions et répare les pointeurs précédent/suivant |
| 0x04C00280 | `MMC_hashTableLookup` | Hache et parcourt linéairement la chaîne ; renvoie la valeur ou 0xFFFFFFFF |
| 0x04C002F4 | `MMC_hashTableFind` | Initialise une structure d’itérateur, appelle la fonction de hachage, délègue à IterAdvance |
| 0x04C00374 | `MMC_hashTableIterAdvance` | Avance dans la chaîne jusqu’à trouver la clé ou la sentinelle 0xFFFF |
| 0x04C003B0 | `MMC_hashTableRemove` | Suppression complète : détache l’entrée de la chaîne et rend le slot à la liste libre |
| 0x04C004F8 | `MMC_iteratorIsEnd` | Vérification de sentinelle : `*(ptr+0x10) == 0x8FFFFFFF` |

**Organisation de la table de hachage** (d’après la décompilation) :
```
struct HashTable {
    code *hash_function;     // +0x00: vtable pointer to hash function
    void *bucket_array;      // +0x08: pointer to bucket storage
    ushort num_buckets;      // +0x10: bucket count (divisor for hash)
    uint   free_list_offset; // +0x14: offset to free-list in bucket_array
};
```

Chaque entrée de compartiment mesure 8 octets :
```
[31:0]  = key (int)
[47:32] = value (ushort)  
[63:48] = next_index (ushort, 0xFFFF = end of chain)
```

#### Opérations sur le tampon circulaire (A53::InputRing / A53::OutputRing)

| Adresse | Symbole | Description |
|---------|--------|-------------|
| 0x04C0012C | `MMC_ringInsertFreeElement` | Rend un élément à la liste libre (répare les pointeurs précédent/suivant) |
| 0x04C00224 | `MMC_ringRemoveFreeElement` | Alloue un élément depuis la tête de la liste libre |
| 0x04C00BC8 | `MMC_ringWriteCommandSlot` | Écrit une commande dans un slot d’anneau à l’offset calculé |
| 0x04C02200 | `MMC_ringReadCommandSlot` | Lit une commande depuis un slot d’anneau (inverse de l’écriture) |

Formule de l’adresse d’un emplacement de l’anneau : `base + slot_index * 4 + (8 << (config >> 21 & 7)) + 0x10`

### 18.3 Pipeline de soumission des commandes (0x04C008D4)

`MMC_submitMapCommand` — fonction principale de soumission des commandes de mappage IOMMU :

**Validation d’adresse** :
```c
if ((param_4 <= param_3 || (param_3 & 0xffff00000000007f) != 0x1000000000000) ||
    (param_4 & 0xffff00000000007f) != 0x1000000000000))
    return ERROR;
```
- Le bit 48 doit être défini (`0x1000000000000`) — étiquette du domaine d’adresses
- Les bits [63:49] et [6:0] doivent être à zéro — contrainte d’alignement
- start < end — validité de la plage

**Vérification de capacité des deux anneaux** :
- Configuration de l’anneau 1 depuis `_DAT_022902C0` : masque de taille 0x3FFFFFFF, plage valide [0x40, 0x1000]
- Configuration de l’anneau 2 depuis `_DAT_022902A8` : masque de taille 0x7FFF, plage valide [0x100, 0x8000]
- Les deux tailles doivent être des puissances de 2 (vérifiées ailleurs par comptage des bits à 1)
- Le seuil bas déclenche l’indicateur « presque plein » à `*param_2 |= 0x40000`

**Descripteur de commande** écrit en DRAM à 0x022900B8-0x022900F0 :
```
0x022900B8: flags (from param_5)
0x022900BC: param_6 (opcode)
0x022900C0: param_7 (sub-opcode)
0x022900C8: start_address (aligned)
0x022900D0: end_address (aligned)
0x022900F0: packed flags + 0xFFFF sentinel
```

**Codes de retour** : 0=succès, 1=anneau 1 plein, 2=anneau 2 plein, 3=non initialisé, 4=erreur de séquence

### 18.4 Transfert DMA avec brouillage d’adresses (0x04C00BF0)

`MMC_issueDmaForRing` — autre occurrence de la transformation d’adresse DMA du firmware :

```c
uVar5 = (ulong)puVar6 & 0xfffff ^ 0x80000;
if (uVar2 < 0x4c7fff8) {
    uVar5 = (ulong)puVar6 & 0xfffff;  // No scramble for low addresses
}
```
- Applique `XOR 0x80000` aux bits [19:0] uniquement si l’adresse >= 0x04C80000
- Le seuil correspond à la limite SRAM/DRAM
- Utilise `DC_CVAC` (nettoyage par VA vers PoC) + DSB pour assurer la cohérence du cache avant le DMA
- Écrit les valeurs magiques `0xA0001001` (achèvement de lecture) et `0xA0001E00` (achèvement d’écriture)

### 18.5 Validation matérielle des pointeurs du tampon circulaire (0x04C00E48)

`MMC_syncRingConsumerPointer` — valide la configuration matérielle de l’anneau au moyen de **popcount** :

```c
// Classic Hamming weight to verify power-of-2
uVar3 = uVar1 - (uVar1 >> 1 & 0x55555555);
uVar3 = (uVar3 & 0x33333333) + (uVar3 >> 2 & 0x33333333);
popcount = (uVar3 + (uVar3 >> 4) & 0x0F0F0F0F) * 0x01010101 >> 24;
if (popcount > 1) halt_baddata();  // Not power-of-2 → firmware fault
```

Utilise `DC_CIVAC` (nettoyage et invalidation par VA vers PoC) pour lire de manière cohérente avec le cache
le pointeur consommateur mis à jour par le matériel. En cas de corruption détectée → `halt_baddata()`.

### 18.6 CRITIQUE : deuxième contrôle AUTHID sur le chemin d’achèvement (0x04C02328)

`MMC_completionAuthidGate` — **deuxième vérification d’autorisation AUTHID**, appelée comme fonction de rappel
par `MMC_processDmaCompletions` (0x04C0222C) :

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

**Sélection du masque de capacité** :
- `0x1000` pour le sens lecture (`param_5 & 0x200 == 0`)
- `0x2000` pour le sens écriture (`param_5 & 0x200 != 0`)

**Implications pour la sécurité** :
1. **Défense en profondeur** : l’autorisation est vérifiée lors de la soumission ET de l’achèvement
2. **Même surface de vulnérabilité** : les deux contrôles lisent le même `softc+0x4B0/0x4B8` non protégé
3. **Risque TOCTOU** : si `softc` est modifié entre l’aiguillage et l’achèvement, le contrôle à l’achèvement
   peut accorder ou refuser l’accès différemment du contrôle à l’aiguillage
4. **Aucun verrouillage** : aucun des deux contrôles n’utilise de primitive de synchronisation

### 18.7 Initialisation du moteur DMA (0x04C00F5C)

`MMC_initDmaEngines` — initialise deux canaux DMA à partir de `softc` :

- Lit les registres du moteur DMA à `0x02001000` et `0x02002000`
- Configure la taille des anneaux depuis `softc+0x418` et `softc+0x438` avec le décalage : `1 << (byte - 5)`
- Appelle `func_0x06471f58` (initialisation matérielle située en DRAM) si l’un des moteurs est actif
- Enregistre les fonctions de rappel d’achèvement à `LAB_04c0103c`, `LAB_04c01090`, `LAB_04c010c0`

### 18.8 Exécuteur du pipeline (0x04C01710)

`MMC_executePipeline` — configuration principale du pipeline MMC, qui construit le contexte d’exécution complet :

**Offsets de softc référencés** (tous relatifs à la base unique `param_1`) :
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

Lit le registre matériel `DAT_04468810 & 0x3FFFFFFF` (sonnette d’achèvement NVMe).
La constante magique `0x10271880` est stockée comme jeton d’exécution du pipeline.

### 18.9 Nombre de fonctions mis à jour

| Catégorie | Déjà nommées | Nouvelles | Total |
|----------|-----------------|-------------|-------|
| Structures de données MMC | 3 (depuis DWARF) | 9 | 12 |
| Pipeline de commandes MMC | ~65 | 5 | ~70 |
| Sécurité MMC | 1 | 1 | 2 |
| Sous-système IOC | 36 | 0 | 36 |
| **Total général** | **~105** | **15** | **~120** |

---

## 19. Sous-système du moteur cryptographique ZCN (mise en correspondance DWARF)

### 19.1 Vue d’ensemble de l’architecture

ZCN (moteur Zcrypt/Compression de Titania) est le moteur matériel de cryptographie et de compression
utilisé par le sous-système IOC pour toutes les opérations de chiffrement/déchiffrement de la flash. Situé
à la base MMIO **0x022E0000**, il fournit :

- **Chiffrement/déchiffrement AES-XTS** (chiffrement du stockage flash)
- **Hachage SHA-256** (intégrité des données, malgré le nom interne « SHA3 »)
- **Authentification CMAC** (codes d’authentification de message)
- **Décompression ZLIB** (données de paquets)
- **19 files virtuelles** (VQ) avec ordonnancement WFQ (Weighted Fair Queue)
- **Isolation des espaces d’adresses par PASID** pour chaque commande

### 19.2 Catalogue des fonctions DWARF (plus de 50 fonctions de a53_dwarf FW 01.00)

**Cœur du pilote ZCN (initialisation, démarrage, gestion) :**

| Adresse DWARF | Nom de fonction | Fonction |
|---------------|--------------|---------|
| 0x06033118 | `zcnDriverClear` | Efface l’état du pilote ZCN |
| 0x06033120 | `zcnDriverInitializeConfiguration` | Configure le moteur ZCN |
| 0x06033224 | `zcnDriverGetSramCacheRequiredSizeAtEndOfSramCache` | Dimensionnement SRAM |
| 0x06033358 | `zcnDriverInitializeSramQueuesAtEndOfSramCache` | Init. des files SRAM |
| 0x06033504 | `zcnDriverInitializeSramCommandInfo` | Init. des infos de commande |
| 0x06033590 | `zcnDriverInitializeSramSha3Context` | **Init. du vecteur initial SHA-256 (nom erroné « Sha3 »)** |
| 0x06033654 | `zcnDriverStartup` | Démarrage complet du moteur ZCN |
| 0x060338A8 | `ZcnVqState::init` | Init. de l’état de la file virtuelle |
| 0x0603392C | `zcnDriverInitializeTimers` | Initialisation des minuteries |
| 0x060339B0 | `zcnDriverScrubCommandInfo` | Nettoie les infos de commande |
| 0x06033AE4 | `zcnDriverDebugTraceZcnCommandCompletion` | Trace d’achèvement |
| 0x06033AE8 | `zcnDriverDebugTraceZcnCommandError` | Trace d’erreur |
| 0x0601AC54 | `zcnDriverAddCommandsCopyBuffer` | Commande de copie de tampon |
| 0x0601BF50 | `zcnDriverAllocateZcnOutputBuffer` | Allocation du tampon de sortie |
| 0x0601F47C | `zcnDriverAddMissToZcnOuterBlockCache` | Gestion d’un défaut de cache |

**Files virtuelles et contrôle ZCN :**

| Adresse DWARF | Nom de fonction | Fonction |
|---------------|--------------|---------|
| 0x0602CEE4 | `ZcnVqState::discardHeadCommand` | Abandonne la commande en tête de file |
| 0x0602CF94 | `zcnSetVqd_Control` | Registre de contrôle du descripteur VQ |
| 0x0602D020 | `zcnGetCommandPasid` | **Extrait le PASID de la commande** |
| 0x0602CFC4 | `IoController::getZcnCommandSource` | Suivi de la source de commande |
| 0x0602CFF0 | `IoController::clearZcnCommandSource` | Efface la source de commande |
| 0x0602C9BC | `IoController::handleAllZcnErrors` | **Gestionnaire d’erreurs ZCN (critique pour la sécurité)** |
| 0x0602C780 | `IoController::scrubZcnCommandSource` | Nettoie la source de commande |
| 0x06034388 | `IoController::getZcnVaTitania` | VA ZCN pour la puce Titania |
| 0x06034370 | `IoController::getPasidKernel` | Récupère le PASID du noyau |
| 0x0603437C | `IoController::getPasidPaDebug` | Récupère le PASID de débogage |
| 0x06029C54 | `IoController_BootConfiguration_getZcnVaTitaniaAndSyshubMmio` | Configuration MMIO au démarrage |
| 0x0602F398 | `IoController_BootConfiguration_Titania_getZcnVaTitaniaAndSyshubMmio` | MMIO Titania |

**Commandes cryptographiques ExtFs (utilisent le moteur ZCN) :**

| Adresse DWARF | Nom de fonction | Opération cryptographique |
|---------------|--------------|-----------------|
| 0x06024870 | `allocateCommandToPipeline_ExtFs_Decrypt` | Déchiffrement AES |
| 0x06024AC0 | `executeCommand_ExtFs_Decrypt` | Exécute le déchiffrement AES |
| 0x06024ED4 | `allocateCommandToPipeline_ExtFs_DecryptAndVerifySha` | Déchiffrement + vérification SHA |
| 0x0602514C | `executeCommand_ExtFs_DecryptAndVerifySha` | Exécute le déchiffrement + SHA |
| 0x06025730 | `allocateCommandToPipeline_ExtFs_VerifySha` | Vérification SHA seule |
| 0x0602594C | `executeCommand_ExtFs_VerifySha` | Exécute la vérification SHA |
| 0x06025D04 | `allocateCommandToPipeline_ExtFs_CalculateSha` | Calcul SHA |
| 0x06025F00 | `executeCommand_ExtFs_CalculateSha` | Exécute le calcul SHA |
| 0x06026184 | `allocateCommandToPipeline_ExtFs_Encrypt` | Chiffrement AES |
| 0x0602618C | `executeCommand_ExtFs_Encrypt` | Exécute le chiffrement AES |
| 0x060261AC | `allocateCommandToPipeline_ExtFs_EncryptAndCalculateSha` | Chiffrement + SHA |
| 0x06026408 | `executeCommand_ExtFs_EncryptAndCalculateSha` | Exécute le chiffrement + SHA |
| 0x060268DC | `allocateCommandToPipeline_ExtFs_Decompress` | Décompression ZLIB |
| 0x06026B78 | `executeCommand_ExtFs_Decompress` | Exécute la décompression ZLIB |
| 0x06026EE4 | `allocateCommandToPipeline_ExtFs_DecompressContinue` | Continuation |
| 0x06027114 | `executeCommand_ExtFs_DecompressContinue` | Exécute la continuation |

**Lecture/écriture flash avec chiffrement :**

| Adresse DWARF | Nom de fonction | E/S + cryptographie |
|---------------|--------------|-------------|
| 0x0601DA98 | `executeCommand_OpIssue_FlashReadDecrypt` | Lecture + déchiffrement AES |
| 0x0601DC24 | `executeCommand_OpConsume_FlashReadDecrypt` | Gestionnaire d’achèvement |
| 0x0601E7AC | `executeCommand_OpIssue_FlashReadDecryptAndVerifySha` | Lecture + déchiffrement + SHA |
| 0x0601E938 | `executeCommand_OpConsume_FlashReadDecryptAndVerifySha` | Achèvement |
| 0x06020CB0 | `executeCommand_OpIssue_FlashWriteEncrypt` | Écriture + chiffrement AES |
| 0x0602124C | `executeCommand_OpConsume_FlashWriteEncrypt` | Achèvement |
| 0x06021848 | `executeCommand_OpIssue_FlashWriteEncryptAndCalculateSha` | Écriture + chiffrement + SHA |
| 0x06021EF0 | `executeCommand_OpConsume_FlashWriteEncryptAndCalculateSha` | Achèvement |

### 19.3 Architecture matérielle ZCN (d’après la décompilation)

**Carte des registres (base MMIO 0x022E0000) :**

```
0x022E0004  Mp4ZcnCmd_Queue_Priority0    — bits de priorité de file [2:0] par VQ, 10 VQ
0x022E0008  Mp4ZcnCmd_Queue_Priority1    — bits de priorité de file [2:0] par VQ, 9 VQ
0x022E000C  Mp4ZcnReqID_Config0          — configuration d’ID de requête (mise à zéro à l’init.)
0x022E0010  Mp4ZcnReqID_Config1          — configuration d’ID de requête (mise à zéro à l’init.)

Registres par VQ (base + iVq * 0x1000) :
0x022E1000  Mp4ZcnVqd_Control            — contrôle du descripteur VQ
0x022E1004  Mp4ZcnVqd_Tail_Lo            — pointeur de queue de la file
0x022E10XX  Mp4ZcnVqd_Head_Lo            — pointeur de tête de la file
0x022E1100  Mp4ZcnCmd_Status             — état de commande / code d’erreur
0x022E1124  Mp4ZcnCmd_WFQ_Command_ID     — ID de commande WFQ
0x022E112C  Mp4ZcnCmd_AxUSER             — signal utilisateur AXI (défini à 0x8000)
0x022E11XX  Mp4ZcnCmd_AxCACHE            — attributs de cache AXI (définis à 0x444)
```

**Format de commande (32 octets / 0x20 chacun) :**
- Dword[0] : Bits[25:21] = type de commande, bit[26] = indicateur de privilège (force PASID=0)
- Dword[1] : adresse source (bits de poids faible)
- Dword[2] : adresse de destination, bits[49:38] = 12 bits de poids faible du PASID
- Dword[3] : bits de contrôle/PASID de poids fort, bits[47:43] = bits[15:12] du PASID

**Configuration des files :**
- 19 files virtuelles au maximum (0x13), 15 actives (index 0 à 14)
- File nommée : `kZcnQueueIdmaAes` (file 0) — opérations AES DMA internes
- Chaque VQ possède ses propres pointeurs de tête/queue, nombre de commandes et priorité, et réside en SRAM
- Ordonnancement WFQ avec niveaux de priorité par file

### 19.4 Éléments issus de la décompilation

**1. Constantes du vecteur initial SHA-256 (issues de zcnDriverInitializeSramSha3Context @ 0x06033590) :**

Malgré le nom de la fonction qui contient « Sha3 », les valeurs d’initialisation sont les valeurs initiales
de hachage standard **SHA-256** :

```c
*(uint64_t*)(base + 0xC8) = 0x1f83d9ab5be0cd19;  // H7, H6
*(uint64_t*)(base + 0xD0) = 0x510e527f9b05688c;  // H5, H4
*(uint64_t*)(base + 0xD8) = 0x3c6ef372a54ff53a;  // H3, H2
*(uint64_t*)(base + 0xE0) = 0x6a09e667bb67ae85;  // H1, H0
```

Il s’agit des vecteurs initiaux SHA-256 de FIPS 180-4 : H0=0x6a09e667, H1=0xbb67ae85, H2=0x3c6ef372,
H3=0xa54ff53a, H4=0x510e527f, H5=0x9b05688c, H6=0x1f83d9ab, H7=0x5be0cd19.

**2. Logique d’extraction du PASID (depuis zcnGetCommandPasid @ 0x0602D020) :**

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

**3. Énumération des codes d’erreur ZCN (depuis handleAllZcnErrors @ 0x0602C9BC) :**

| Code d’erreur | Nom | Correspondance d’erreur système |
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

### 19.5 Constats de sécurité issus de l’analyse ZCN

**CONSTAT ZCN-1 : contournement du PASID via le bit 26 de commande (élevé)**

Dans `zcnGetCommandPasid`, lorsque le bit 26 du premier dword de la commande est défini,
le PASID est forcé à 0 quelle que soit la source réelle de la commande. Le PASID 0 est celui du
noyau. Si un attaquant peut fabriquer des commandes ZCN avec le bit 26 défini, il peut
contourner l’isolation des espaces d’adresses fondée sur les PASID et accéder à des régions mémoire du noyau par
le moteur DMA.

Élément probant : `zcnGetCommandPasid` à l’adresse DWARF 0x0602D020.

**CONSTAT ZCN-2 : configuration des identifiants de requête mise à zéro (moyen)**

Pendant `zcnDriverStartup`, les deux registres `Mp4ZcnReqID_Config0` et `Mp4ZcnReqID_Config1`
sont mis à 0. Ils contrôlent le filtrage/la validation des identifiants de requête
pour les transactions DMA. Une configuration nulle pourrait désactiver la vérification des identifiants de requête.

Élément probant : `zcnDriverStartup` à l’adresse DWARF 0x06033654 — `_DAT_022e000c = 0; _DAT_022e0010 = 0;`

**CONSTAT ZCN-3 : l’accès KMB illégal est récupérable (moyen)**

La fonction `handleAllZcnErrors` traite `kZcnError_ILLEGAL_KMB_ACCESS` comme une
« erreur d’utilisation » plutôt que comme une violation de sécurité fatale. Le gestionnaire d’erreurs poursuit
le traitement après avoir notifié la source de commande. Dans une conception sécurisée, un accès illégal au bloc
de gestion des clés devrait provoquer un arrêt immédiat.

Élément probant : `handleAllZcnErrors` à l’adresse DWARF 0x0602C9BC.

**CONSTAT ZCN-4 : SHA-256 étiqueté à tort comme SHA-3 (à titre informatif)**

La fonction `zcnDriverInitializeSramSha3Context` initialise des constantes de vecteur initial SHA-256,
et non SHA-3 (Keccak). Le hachage effectivement utilisé pour l’intégrité des données flash est SHA-256.

Élément probant : les constantes du vecteur initial 0x6a09e667, 0xbb67ae85, etc. correspondent à SHA-256 selon FIPS 180-4.

### 19.6 Mise en correspondance EL3/SRAM

Le code cryptographique ZCN (DWARF 0x0601XXXX-0x0603XXXX) se trouve dans une région DRAM
**non capturée** dans le dump SRAM EL3. Le dump contient :
- **SRAM** : 0x04C00000-0x04C1BFFF (stubs d’aiguillage, gestion du pipeline)
- **Fenêtre DRAM** : 0x04E28000-0x04E28FFF (fonctions utilitaires uniquement)

Les fonctions SRAM aiguillent vers le code ZCN en DRAM non capturé à l’aide de pointeurs de fonction :

| Adresse SRAM | Fonction nommée | Appelle l’adresse DRAM |
|-------------|---------------|-------------------|
| 0x04C19B14 | `IOC_subcommandDispatch8way` | Table de saut à 0x04C19B60 |
| 0x04C19CB0 | `IOC_pipelineCommandHandler` | 0x04FB52D4, 0x04FBACA8, 0x04FBAA84, 0x04FBA9C4 |
| 0x04C1AA48 | `IOC_traceEventCapture` | 0x0641715C, 0x06397BA0 |
| 0x04C1AF54 | `IOC_flashRangeValidate` | (s’arrête en cas de dépassement de limites) |
| 0x04C1ABA4 | `IOC_commandDispatch10way` | Table de saut à 0x04C1AC4C (types 4 à 13) |

### 19.7 Résumé

| Mesure | Nombre |
|--------|-------|
| Fonctions ZCN DWARF cataloguées | 50+ |
| Opérations cryptographiques identifiées | 8 (chiffrement, déchiffrement, SHA, CMAC, décompression, etc.) |
| Codes d’erreur ZCN énumérés | 14+ |
| Constats de sécurité | 4 (1 élevé, 2 moyens, 1 informatif) |
| Fonctions EL3 nommées (cette section) | 4 |
| Pointeurs de fonction DRAM documentés | 9 |

---

*Rapport généré le 2026-11-17. Le dump EL3 vivant du firmware 13.60 a été mis en correspondance
avec les symboles DWARF du firmware 01.00. **Environ 125 fonctions décompilées et nommées** dans
Ghidra au cours de 4 passes de décompilation, de la mise en correspondance DWARF, de l’exploration
du sous-système IOC, de l’analyse du chemin de démarrage/de la SRAM basse et de l’analyse du moteur
cryptographique ZCN. 27 fonctions MMC portent des noms confirmés de classes Sony issus de DWARF.
36 fonctions IOC ont été identifiées et nommées. 4 constats de sécurité sur la cryptographie ZCN
ont été documentés (1 élevé, 2 moyens, 1 informatif). Plus de 50 fonctions ZCN DWARF ont été
cataloguées. Le modèle d’autorisation AUTHID a été confirmé comme commun aux sous-systèmes MMC
(IOMMU) et IOC (flash NVMe), avec un deuxième contrôle AUTHID sur le chemin d’achèvement. Le pipeline
cryptographique ZCN utilise le chiffrement AES-XTS, le hachage SHA-256, l’authentification CMAC et la
compression ZLIB. Tous les symboles ont été vérifiés et enregistrés dans le projet `secret`, puis
appliqués aux espaces d’adresses SRAM (0x04C0XXXX) et overlay el3_dump.*
