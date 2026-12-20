# A53-KAMPAGNE — VERIFIZIERTE TOOLKIT-BASIS
**Datum:** 2026-11-17 · **FW:** 13.60 Retail · **Zweck:** DIE saubere Referenz aller nach Angriffspfad nachweislich funktionierenden Werkzeuge/Pfade. Vor jedem Neubau zuerst hier nachsehen. Nicht bewiesene Punkte sind mit `[U]` markiert, nicht mehr funktionierende stehen in §6 (NICHT erneut testen).

---

## 1. NACHGEWIESENE PFADE

### Pfad A — x86 → Host-DRAM (dmap-Lesepfad) ✅ NACHGEWIESEN
Unsere stärkste Primitive. Kernel-Ring-0-Lesezugriff auf jeden RAM, den der Kernel abbildet.

| Primitive | Ort | Status |
|---|---|---|
| `resolve_kernel_base()` | patch_engine.h | ✅ KASLR-sicher, pro Boot gemessen |
| `apply_nolock_patches()` | patch_engine.h | ✅ 4 Stellen, idempotent, Prüfung der automatischen Rücknahme |
| `kread(addr, buf, n)` / `kwrite` | patch_engine.h | ✅ Kernel-RW überall |
| `measure_dmap_base(mypid, &pml4_pa)` | runners | ✅ `pm_pml4 - pm_cr3`, pro Boot randomisiert |
| `walk_present(base, pml4_pa, va)` | runners | ✅ MCE-Sicherheitsschranke (vor jedem dmap-Lesezugriff zwingend) |
| `kernel_copyout(base \| pa, buf, len)` | lib | ✅ **238 MB nachgewiesen** (pt1-Lauf) |

**Nachweislich lesbare Host-PAs (13.60, ein Boot):**
| PA | Inhalt | Status |
|---|---|---|
| `0x1c000000` (4 MB) | privdram = Staging-Bereich für x86-Kernelmodule | ✅ nicht-nullwertige Daten |
| `0x06800000` (8,3 MB) | MMPrivate — Ring mit Live-Controllerzählern | ✅ (0x200000-0x8080000 gedumpt) |
| `0x0a200000` / `0x0ba00000` | admincmdbuf / MMTrcTail | ✅ kleine Live-Werte |
| `0x54000000` (64 MB) | „pagetable“-Pool — 356 echte PT-Seiten + Poison `0x12` | ✅ vollständig gedumpt |
| `0x58000000` (192 MB) | „pagetable2nd“ — PT-Seiten + **60 MB Bereich mit hoher Entropie** | ✅ vollständig gedumpt |
| `0x7f800000` (64 KB) | rings | ✅ Deskriptoren im Ruhezustand |
| `0x47f200000` (320 KB) | MMDriverParam — Blob mit durchgehend hoher Entropie | ✅ |
| `0xfdd88000` (16 KB) | iommummio — IOMMU-Registerabbild | ✅ |
| **`0x800000000`** | ×16-Ansicht der A53-LMA `0x80000000` | ✅ **LIVE** (4 KB Nullen + 60 KB hohe Entropie, 0 Prologues) — Inhalt ist KEIN Klartextcode |

### Pfad B — x86 → A53-SRAM (SDBGP-Debugtransport) ✅ NACHGEWIESEN
| Primitive | Ort | Status |
|---|---|---|
| `a53_context_init()` / `a53_read_raw(ctx, off, dst, len)` | a53_kernel_lib.c | ✅ Fenster `[0, 0xC0000)`, Standard-mem_type `PA_TO_EL3` |
| Schleife mit 4-KB-Chunks → vollständige Aufzeichnung | runners | ✅ 768 KB ×3 erfasst (zwei Geräte, gegenseitig validiert) |
| spec-/Befehlstabelle | SRAM `[0, 0x28000)` | ✅ Struktur dekodiert {sram_offset, cmd, handler} |
| `a53_write` (16-B-Verify-Schleife) | lib | `[U]` rc=-1 im letzten Lauf ohne Fehler — Codierung oder A53-seitige Sperre |

### Pfad C — mem_type-Matrix (Debugtransportfenster) ⚠️ TEILWEISE
| mem_type | Erreichter Bereich | Status |
|---|---|---|
| `0x020100` (PA_TO_EL3) | nur SRAM `[0,0xC0000)` | ✅ nachgewiesen |
| `0x020000` | bei niedrigen Adressen lesbar; **bei Syshub-MMIO `0x03230000` und G6-DRAM verweigert** | ⚠️ teilweise |
| `0x020200` | gleiches Profil | ⚠️ teilweise |
| unbekannte Typen | **der Hebel** — vollständiges Enum in den symbolisierten Handlern `deci5s_sdbgp_context_*` von 1.00 | `[U]` nächste Dekodierung |

### Pfad D — Aufrufe von Kernel-Funktionen in Ring 0 ✅ DEKODIERT, einsatzbereit
| Ziel | VA (13.60) | Sperre |
|---|---|---|
| Kette `a53io_decrypt_run` (XTS-Typ `0x21`) | `a53io_decrypt_block_submit` `0xffffffff8089ac30` | **KEINE Owner-Prüfung** — durch Prüfung von 81 Referenzen nachgewiesen |
| Kraken-Dekomprimierung (Typ `0x28`) | `a53io_decompress_kblocks` `0xffffffff8089b2e0` | keine Owner-Prüfung |
| `a53mm_give_direct_mem_to_mapper(pid,va,len,align,mode,out)` | `0xffffffff80a196b0` | PTE-Ring + Secure-Mail „AmmGiveDmem“ 0x51 |
| ioctl `0xC030AC02` auf /dev/a53mm | Host-VA-Bereich → A53-Mapper | „Host behält seine VA und kann direkt auf dieselben Bytes zugreifen“ |
| a53mmsys-ioctls | `0xC004B50C` owner, `0xC010B504` unmap, `0xC018B507` list (0x28-Datensatz aus MMPrivate), `0xC018B508` A53↔Host-PA-Übersetzung | Owner-Sperre, wo vermerkt |
| DevPFS-Stufe | build `0x2048bd01` → push `0x2080b068` (`run_devpfs_stage()`) | in src/main.c implementiert |

### Pfad E — nachgewiesene Payload-Runner (Erkenntnisse je Lauf)
| Payload | Was nachgewiesen wurde | Dateien |
|---|---|---|
| `dram2` / `dramdump` | dmap-Matrix; phys_avail-Sperre; 19 x86-Modul-ELFs in privdram | a53-*dmap.bin |
| `pt1` | Dump von 238 MB an Zuordnungen (A53-Adressraum) | a53-pt-*.bin |
| `open1` | Live-Lesen von a53mm_context → Zuordnungskarte {name, PA, size, KVA} | a53mm-ctx-*.bin |
| `mmu0` | 6-PA-Testmatrix; Syshub-Verweigerungs-Baseline; SRAM-Baseline; el3loader_x16 LIVE | a53-mmu0-*.bin |
| `firmware_6` | ctrl-DRAM-Umfänge (Zuordnungsdatensätze, Stride 0x178) | a53-ctrl-*.bin |
| `tlb`/`tlb2` | GET_SYSHUB_TLB = strukturell leere Antwort | a53-tlb-*.bin |
| `coredump` ×3 | /dev/mp4/dump = nur ioctl-Transport (START/ALTER_STATE/FINISH) | a53-dump-*.bin |

## 2. WICHTIGE OFFSETS (13.60, zur Laufzeit verifiziert — Masterliste: `src/kernel_offsets_1360.h`)

```
image base: kdata_base - 0xCC0000 (runtime; resolve_kernel_base() handles KASLR)
a53mm_context        image+0x3A88318  (0x9a0 B: +0x118 state, +0x320 owner, +0x790 lock, +0x850 opened-flag)
A53MM_GIVE_DMEM      image+0xA196B0   (Ghidra VA 0xffffffff80a196b0)
A53MM_DISPATCH       image+0xA34340   A53MM_CALL_IND 0xA19AA0
mp4_device_open      VA 0xffffffff80e428a0  patch pt 0xC428CF (74 3B -> EB 3B)
4 patch sites        0xC42613 / 0xC42624 / 0xC4262B / 0xC428D1 (see patch_engine.h)
HW selector          image+0x18F446C  (devkit = 3)
Syshub TLB regs      A53 PA 0x03230000 (62 entries x0x10; status +0x3e0; attr +0x4d8)
TMR: sceSblTmrMap    VA 0xffffffff80808080; live table image+0x36E10E0 (32 slots x0x28)
PTE ring (mapper)    a53mm_context+0x440
allproc              image+0x3599E80 (walk: +0xBC pid, +0x200 vmspace, +0x308 pml4, +0x310 cr3)
```

## 3. ERSTELLEN UND BEREITSTELLEN (der funktionierende Ablauf)

```powershell
# build (public toolchain — the rule for shipped payloads)
cd a53_kernel_lib
powershell -ExecutionPolicy Bypass -File build.ps1 -Main main_X.c -OutElf a53_X.elf

# package (dl/ convention: elf RAW + zip SOURCES-ONLY)
Copy-Item a53_X.elf ..\workbench\dl\a53_X.elf
Compress-Archive main_X.c, a53_kernel_lib.h, a53_kernel_lib.c, ..\src\patch_engine.h, ..\src\kernel_offsets_1360.h -> ..\workbench\dl\a53_X.zip

# run (tester)
ncat 192.168.1.73 9021 < a53_X.elf
# output: full console + /data/*.bin captures
```
Regeln: ein Payload pro Zyklus, nummeriert (Familie_N, Tester nimmt höchste Nummer); ZIP enthält nur Quellen; ELF roh in `dl/`; nach jedem Payload mit Ressourcenfehler vollständig neu starten.

## 4. AKTIVE HEBEL (geordnet, mit jeweiliger Schranke)

1. **mem_type-Enum dekodieren** (offline, Handler `deci5s_sdbgp_context_*` in 1.00) → Debugfenster, das A53-MMIO `0x03230000` + G6-DRAM erreicht. *Schranke: Typ benennen, dann testen.* — DER Hebel für das Ziel, Dumps über Debug zu erhalten.
2. **mmu1-Canary** = sichern → EINEN Routing-Eintrag über den vorgesehenen Pfad ändern (Secure-Mail SetTlbs sel 0x16 / Mapper-PTE-Ring) → Teile 2/5 von mmu0 erneut ausführen → Delta messen → wiederherstellen. *Schranke: erst, wenn Hebel 1 den beschreibbaren Pfad identifiziert.*
3. **S-15 ZCN-PASID-Bypass-Test** (Sicherheitsbefunde) — Befehlsbit 26 überschreibt PASID; + S-17 KMB-Aufzählung (Fehler bei unzulässigem Zugriff sind behebbar) = Kanal für gewählte Klartexte zu den Key-Slots. *Schranke: zuerst statisch dekodieren.*
4. **Injektion über Plan C** — `a53mm_give_direct_mem_to_mapper` im Kernel aufrufen; vollständig dekodiert, bei Bedarf baubar. Ausweichpfad ohne Abhängigkeit.

## 5. VOR DEM BAU ZU WISSEN (Stand der Speicherkarte)

- Für x86 sichtbare G6-DRAM-Bytes sind **KEIN Klartext** (`el3loader_x16` = hohe Entropie, kein ARM64) — Kandidat für Verschlüsselung im Ruhezustand oder Verwechslung der Regionsidentität. Weitere G6-Lesezugriffe über dmap liefern Ciphertext, nicht Firmware.
- Kopf von `.text.el3.loader` in der 1.00-Referenz = das Stage-1-MMU-Tabellenabbild des Loaders selbst (Deskriptoren → `0x88001000..0x88005000`, Blöcke → `0x80000000`/`0xc0000000`).
- Pool `pagetable` (0x54000000) = Mapper-/Bridge-Tabellen (Host↔A53), NICHT die Ausführungs-MMU des A53; vorherrschendes Ziel `0x80100000000`.
- a53mm-Öffnungssperre: fdopen des Treibers gibt bedingungslos 0 zurück; EBUSY = vorgelagerte Richtlinienschicht.
- SRAM: Codebereiche stabil; ungefähr 9 Seitenbereiche (0x016000..0x0c0000) = Live-Laufzeitdaten (änderten sich zwischen Aufzeichnungen). **Testsitzungen nacheinander ausführen** — parallele Sitzungen können den Konsolenzustand verändern.

## 6. NACHWEISLICH NICHT FUNKTIONIEREND — NICHT ERNEUT TESTEN ❌

| Pfad | Ergebnis | Zeitpunkt |
|---|---|---|
| Direkte G6-Ansichten (`0x88100000`, `0x88400000`, `0x884200000`+ direkt) | ausschließlich ALL-FF | vielfach gemessen |
| Root `0x88000000` (direkt UND ×16) über dmap | ausschließlich ALL-FF | mmu0 |
| Syshub-MMIO über mem_types 0x020000/0x020200/0x020100 | verweigert (0xffffffff) | mmu0 |
| GET_SYSHUB_TLB-Befehl | strukturell leer `{0x10, 0}` | tlb/tlb2 |
| AES-Schlüsselpläne überall (SRAM + 238 MB DRAM, beide Byte-Reihenfolgen) | kein Treffer | keyfind ×2 |
| a53mm-Öffnungs-EBUSY als Treiberproblem | Sperre ist vorgelagert (fdopen gibt 0 zurück) | statisch + open1 |
| sdbgp-DRAM-Lesezugriffe in Produktionsläufen | Transport schweigt | Lauf 2 |
| Timingabhängige Payloads (Polling/Suspend) | 3 Konsolen abgestürzt | Sitzung 5 |

## 7. ARBEITSREFERENZEN (zuerst lesen)

- `A53_MMU_UNLOCK_PLAN_EN.md` — Unlock-Plan + STRIKE-4-Status
- `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` — Ledger der Adressräume
- `A53_KERNEL_INTERFACE_MAP_EN.md` — alle Kernel↔A53-Schnittstellen
- `A53_SECURITY_FINDINGS_EN.md` — 18 Befunde (S-15/S-17 = Kryptografie-Hebel)
- `TEST_LOG_13.60_EN.md` — alle getesteten, fehlgeschlagenen und dekodierten Schritte (S1–S6)
- `docs/*_FR.md`, `docs/*_FA.md` — französische/persische Fassungen der Kerndokumente
| Durchlauf mem_type-Enum (256 Typen 0x02XX00) | Feld wird IGNORIERT - die Sperre prueft die Adresse im A53-Lesehandler | STRIKE 5 (mmu0-Nachpruefung) |
