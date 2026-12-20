# Testprotokoll — PS5 13.60 (Hardware + statische Analyse)

**Zuletzt aktualisiert:** 2026-11-16 (Nachmittagssitzung 3)
**Ziel:** DRAM des A53 von der x86-Seite aus lesen (Firmware, Schlüssel), anschließend natives PS5-FPKG.
**Umfang:** alle bisherigen Tests, alle FEHLGESCHLAGENEN Tests (wichtig), alle dekodierten Erkenntnisse und die noch offene Testwarteschlange.

---

## 1. Umgebung

- Konsolen: Retail-Geräte mit FW 13.60 (Tester 🌚; ein weiteres Gerät auf Partnerseite). Insgesamt wurden Kernel-Läufe auf 3 Geräten durchgeführt.
- Payloads: Ring-0-ELF über die Scene-Kette (Loader → Payload). Build: `prospero-clang --target=x86_64-sie-ps5` (SCE SDK 10.000 + ps5-payload-sdk v0.45 sysroot).
- Ausgabe: Konsole `/data/*` + Benachrichtigungen. Captures in `workbench/hw-capture/`.
- Statisch: Ghidra, Projekt `secret` — `kernel_13.60.elf` (Kernel) und SRAM-Capture; **`a53_0100.elf` = Firmware 1.00, geschlossen und als Referenz für 13.60 ungeeignet eingestuft (Entscheidung von Senior)**.

## 2. Hardwareläufe (chronologisch)

### Lauf 1 — 4-Stellen-Patches (wiederholt, mehr als 5 Läufe, 3 Geräte)
- Test: Patch-Satz mit 4 Stellen anwenden (`0xC428CF`, `0xC42613`, `0xC42624`, `0xC4262B`, relativ zur Image-Basis; idempotent, mit Readback-Prüfung).
- **Ergebnis: GRÜN.** Benachrichtigung „patches active“ bei jedem Lauf; Readback stimmt; keine Nebenwirkungen beobachtet (Konsole stabil).
- Folge: `/dev/mp4` entsperrt (alle 4 `mp4_device_open`-Sperren fallen).

### Lauf 2 — vollständiger SRAM-Dump + MDSR (Payload `A53-1360?by_witchking.elf`, Log `a53-dump-1360.txt`)
- Test: SDBGP-Transport über `mp40` (MDSR-Staging), Dump des Fensters `[0, 0xC0000)`, anschließend G6-DRAM-Segmente.
- **Ergebnis: GRÜN für SRAM.** 768 KB erfasst (8 Chunks, 0 Verweigerungen). Dateien: `a53-sram-full.bin`, `io_mdsr.txt`, `mm_mdsr.txt`.
- **Ergebnis: ROT für DRAM.** Alle G6-Segmente (`0x88100000` a53.elf, `0x88400000+` Controller) → **FEHLGESCHLAGEN st=0x20** (Transport schweigt; nicht einmal ein strukturierter Fehlerstatus).
- Quervalidierung: Dump auf einem zweiten Gerät wiederholt → **121/192 4-KB-Blöcke byteidentisch**; die Unterschiede trennen Firmwarecode (deterministisch) sauber vom Bootzustand (variabel).

### Lauf 3 — EL3-Boot-Log (GET_MSGBUF, 2 Geräte)
- Test: `MP4_GET_MSGBUF` vor jedem GET_CONF-Verkehr (jedes GET_CONF entfernt eine Logzeile).
- **Ergebnis: GRÜN.** 36 KB (frischer Boot, Größe = Referenz) / 87 KB (bereits verwendetes Gerät). Datei: `a53-el3-log.txt`.
- Das Log enthält die **eigene Speicherkarte des A53** (siehe §4).

### Lauf 4 — Spezifikation aufzählen + Speicherproben
- Test: Spezifikationstabelle (Opcodes) im SRAM-Fenster suchen + mem_type-Matrix + DRAM-Proben.
- **Ergebnis: ROT.** Keine Opcode-Schreibmuster in den 768 KB (Spezifikationstabelle liegt außerhalb des lesbaren Fensters — Loaderdaten zeigten auf G6 `0x8801f000`). 3 mem_types lesbar: `0x020100`, `0x020000`, `0x020200`; 5 verweigert.
- **GET_SYSHUB_TLB (`0x01200111`): leere Antwort** (8-Byte-Datei).
- **ADDRESS_TRANSLATION (`0x01200011`): keine Antwort** auf Produktions-13.60.

### Lauf 5 — AUTHID-Sweep (TMR-/DVM-SDP-Hebel)
- Test: Gerät mit verschiedenen AUTHIDs öffnen (`0x4800000000000007`, `0x03`, `0x04`, `0x05`), anschließend DRAM erneut prüfen (Hypothese: TMR-Richtlinie folgt der AUTHID des Öffners, `softc+0x4b8`).
- **Ergebnis: ROT.** 0/6 für alle — die AUTHID-Hypothese entsperrt über SDBGP nichts. (Die Theorie könnte für den Installationspfad noch relevant sein, nicht jedoch für den Debugtransport.)

### Lauf 6 — SDBGP-Schreibprobe (Closed Loop)
- Test: 16-Byte-Muster in SRAM schreiben + zurücklesen.
- **Ergebnis: GELB.** Eine Antwort `status=0` kam an, aber der Parser verlangte `transferred == requested` und lehnte sie ab. Parser korrigiert (akzeptiert `status=0` unabhängig von `transferred`).
- **Status: erneut auszuführen** — der Readback entscheidet. Bisher bestes Signal für ein A53-Schreibprimitiv.

### Lauf 7 — DevKit-Modus (Selektor → 3)
- Test: Hardware-Selektor im kombinierten Payload auf 3 setzen (`0xffffffff81af446c`, 1 Dword, reversibel).
- **Status: implementiert; Wirkung auf Installationspfad NICHT getestet** (nächster Lauf: echte Paketinstallation im DevKit-Modus versuchen).

### Lauf 8 — kombinierter Payload `a53_full_psd.elf` (Release `full-run`) — **WARTET AUF TESTER**
- Inhalt: Patches + DevKit-Modus + EL3-Log + vollständiges SRAM + DRAM-Proben + Direct-Map-Suche (`[dm]`) + abschließende Patch-Prüfung.
- **Der Direct-Map-Test lief auf Hardware NIE** — dies ist der fehlende entscheidende Test (siehe §5).

## 3. NACHGEWIESENE negative Ergebnisse (nicht unverändert wiederholen)

1. SDBGP kann über `[0, 0xC0000)` hinaus keine Daten lesen — bei allen mem_types, Modus ohne Antwort (kein strukturierter Status 0x20 für DRAM).
2. Die SDBGP-Spezifikationstabelle befindet sich nicht im lesbaren SRAM-Fenster.
3. GET_SYSHUB_TLB: in Produktion leer.
4. ADDRESS_TRANSLATION: antwortet in Produktion nicht.
5. **Durch S6 aktualisiert:** Die x86-dmap wurde gemessen und sechs direkte/hohe Kandidaten-PAs wurden getestet. Niedrige Kandidaten `0x88100000`/`0x88400000` lieferten ausschließlich `0xFF`; Kandidaten-Host-PA `0x800000000` lieferte gemischte Bytes. Dies bestätigt eine lesbare Host-PA, keinen A53-Alias.
6. AUTHID-Sweep: keine Wirkung auf den Debugtransport.
7. Die x86-dmap enthält beim gemessenen Boot vorhandene Identity-Einträge für niedrige Kandidaten `0x88100000`/`0x88400000`, aber Lesezugriffe lieferten ausschließlich `0xFF`. Die Backing-Beziehung zu A53 G6 bleibt ungeklärt.

## 4. Dekodierung des EL3-Boot-Logs (unsere Speicherkarte des A53)

Quelle: `workbench/hw-capture/a53-el3-log.txt` (2 Geräte).

### mm4p-Parameter (Zeilen 91-107)
| Parameter | Wert |
|---|---|
| `mm4p_flags` | 1 (0 in 11.60 — fail0verflow bezeichnet es als „QAF“) |
| `mm4p_msi_address` | `0xfee00000` |
| MSI-Vektoren | loader0 `0x58`, io `0x59`, mm `0x5a`, loader1 `0x5b` |
| `mm4p_pasid_kernel` | 1 |
| `mm4p_mm_rings_ioma` | `0x50c00000` |
| `mm4p_mapper_page_table_ioma` | `0x54000000` |
| `mm4p_iommu_command_buffer_pa` | `0x15e40000` (Host!) + Größe `0x2000` |
| `[WAC] mm4p_amm_wac_ctrl` | 0 |

### EL3-Layout (Format: `host PA/VA + Größe -> G6`)
- a53.elf: G6 `0x88100000`, 0x171140 Byte, vom PSP geladen (Backing unbekannt, `[0x0 + 0x0]`).
- Controller (G6 `0x88400000..0x884F0000`): dev text/data, mm/io/controller-DRAM-Text/-Daten.
- `MAP:` (A53-MMU, Stage 1): VA `0x6400000` → G6 `0x88420000` R-X, VA `0x6483000+` → RW usw. **Controllercode läuft bei VA 0x6400000 und liegt physisch in G6.**
- `m_offSyshubIfDramPriv4K = 0x18000 (PA:0x1c000000)` — privater Syshub-DRAM, Host-Seite.
- `MP4_EL0_MM_VADDR_SHARED_HEAP_BASE = 0x04426000`.
- TMR-Schutzbereich: `0x0 + 0x5f0000`.

## 5. Statische Dekodierungen des Kernels 13.60 (Ghidra, 2026-11-16)

### A53MM-ABI (alle in `kernel_13.60.elf` verifiziert)
- Dispatcher: `a53mm_ioctl_dispatch` `0xffffffff80a34340`.
- `0xC030AC03` (indirect-buffer call, `0xffffffff80a19aa0`) — 48 Byte, 6 u64-Slots:
  `[0x00]` u32 Controller (<3) · `[0x08]` u64 Bufferadresse · `[0x10]` u32 Länge (1..0x1000000) · `[0x18]` u64 Completion-Zeiger (future+8; 8 Ergebnisbytes werden dorthin kopiert) · `[0x20]` u64 handle-out-Zeiger (optional) · `[0x28]` u32 Tag. **Überhaupt keine Adressvalidierung.**
- Completion-Abfrage: **`0xC004AC0D`** (Argument u32 Handle) → Ziel + 8 Ergebnisbytes.
- `0xC030AC02` (give_dmem, `0xffffffff80a196b0`): übermittelte PTE = dword0 fest `0x1d1`, dword1 `(mode<<28) | ((len>>7)&0xfffc000) | ((phys>>21)&0x3fff)` — **phys = 14-Bit-Index eines 2-MB-Granulats (< 32 GB)**; mode 1 markiert die Bitmap bei `proc+0x3130`.
- Input-Ring-ISA (`FUN_ffffffff80d95890`, Append `FUN_ffffffff80d95a20`): Headerbits 8-11 = **Anzahl der Payload-Dwords**. Drei bekannte Befehle: `0x1d1` PTE-Map (1 Payload), `0x20c` Indirect-Call (2 Payloads: addr_lo, len24), `0xc084` Fence (0 Payloads). Sequenz bei `ir+0x50` VOR dem Append gelesen.
- Buffer: indirekte irs `0xffffffff83c884d8 + i*0x68`; PTE-Ring `0xffffffff83c88440`.
- `0xC018AC0B`: Mapper-Offset = pa − gameBudgetPA.

### Kernel-Anker (Offsets relativ zur Image-Basis `kdata_base − 0xED0000`)
| Objekt | Statische Adresse | Offset |
|---|---|---|
| DMAP-Basis | Konstante `MOV RAX,-0x80000000000` bei `0xffffffff80c4450a` (+2 Stellen) | — |
| `phys_avail[]` | `0xffffffff83dd8b80` | `0x3dd8b80` |
| `s4_preserved_physmap[]` | `0xffffffff83dc5310` | `0x3c5310` |
| zugehöriger Zähler | `0xffffffff83dc5300` | `0x3c5300` |
| `mp4_ioctl_8014410d_gate` | beim Boot (getmemsize) UND im a53mm-Dispatch aufgerufen (gated Mailbox-Kick) | TBD |

### Aussage der Dokumente über die Sperre (Zusammenfassung von `A53_KERNEL_API_13.60_AUDIT.md` + Vergleich)
- Kernel-Lesehandler existieren in **allen** Firmwareversionen 5.00→13.60; die coredump-(Adresse,Größe)-Paare sind fest auf ≤ 0xC0000 gesetzt (`mp4_coredump_entry`).
- Die Spezifikationstabelle der Referenz 1.00 enthält **keinen** Eintrag `0x01040021 READ_MEMORY`; öffentliche Messungen für 13.60 bestätigen, dass Lesezugriffe im Fenster funktionieren → die Sperre ist das **Fenster**, nicht der Opcode.
- **WAC kommt mit 13.60 hinzu**: `mp4_map_system_page_table_wac`, `mp4_wac_index`, `mp4_wac_info`, `a53mm_mem_mapped_init`, der Bereich `MM_CODE_WAC CROSS MAPPING` bei VA `0x04C80000` (0x12F58 Byte), `MmcBootConfig → mm_fixed_code_wac`-Kopien. In Logs von 11.60 nicht vorhanden. **Dies ist der führende Kandidat für das „Hardwareding“ von Senior.**
- Identifizierte Kernel-Hebel: `dumpTlbs` (Secure-Mail-Selektor **0x17**, `0xffffffff80e42f70`); DVM-/SDP-Steuerung (Selektor **0x19**, `0xffffffff80e43340`, control = `v|v<<20|v<<40`, `v = softc+0x4b8*8+4` = Funktion der AUTHID des Öffners); `hv_iommu_restore_pt_tmr/unmap` (VMMCALL 0x1e/0x1f); Mapper-PT-IOMA `0x54000000`; IOMMU-Befehlsbuffer im Host-RAM `0x15e40000`.
- A53-seitige ISA (Referenz 1.00, DWARF — **Ansatz, keine Produktionsbelege**): `updateCommand_App` `0x060050f4` dispatcht App-Opcodes `0x21..0x25` = Map/Unmap/Remap/MultiMap/MapDirect.

## 6. Arbeitstheorie (Senior, durch obige Belege gestützt)

> Innerhalb des A53 initialisiert beim Boot eine Schicht (MMU/Syshub/WAC), die Lesezugriffe auf seinen DRAM blockiert — keine Codeprüfung, sondern eine Hardwaresperre. Der Kernel weiß, wie diese Schicht programmiert wird. Wenn wir WAC-/Syshub-TLBs über den Kernel lesen und den Mechanismus verstehen, können wir ihn entsperren → direkte DRAM-Lesezugriffe → Firmware + Schlüssel.

Konkrete Unlock-Kette (nach Aufwand sortiert):
1. **physmap/dmap** (kein Patch, null Risiko): Ist der A53-Carve-out-RAM für den Kernel sichtbar? Falls ja → ALLES direkt lesen, Frage geklärt.
2. **WAC-Zustand**: `mp4_wac_index`/`mp4_wac_info` in Kernel-Daten lesen (unser RW).
3. **`dumpTlbs` (0x17)**: Syshub-TLBs auslesen, wie es der Kernel tut.
4. **IOMMU-Befehlsbuffer**: PA `0x15e40000` = Host-RAM; PTE-Format dekodiert; falls TLBs über diesen Buffer programmiert werden, eigene Einträge schreiben (DRAM-Fenster) → SDBGP-Proben im Closed Loop erneut ausführen.
5. Parallel: SDBGP-Schreibprobe erneut ausführen (Parser korrigiert).

## 7. Ausstehende Testwarteschlange

| # | Test | Payload | Erwartete Entscheidung |
|---|---|---|---|
| T1 | physmap- und phys_avail-Dump, A53-PAs klassifizieren | **a53_dram2.elf (GEBAUT, wartet auf Lauf)** | Carve-out für Kernel sichtbar/nicht sichtbar |
| T2 | dmap-Lesezugriff `0xfffff80000000000 \| PA`, falls T1 sichtbar (ELF-Beacon bei `0x88100000`) | **a53_dram2.elf** | direkter DRAM-Lesezugriff = JA → vollständiger Dump, oder NEIN → §6.2 |
| T3 | WAC-Rekonstruktion (softc+0x18 → regbase, FW_DEBUG_*-Register) | **a53_dram2.elf** | Produktions-WAC-Zustand |
| T5 | SDBGP-DRAM-Reprobe-Baseline (3 Proben) | **a53_dram2.elf** | Referenz für Unlock-Schleife |
| T4 | Syshub-TLB lesen (Secure-Mail-Selektor 0x17) | durch den Stub `sceSblServiceMailbox`-Offset blockiert (find_sbl_*-Werkzeuge, workbench/sbl13/) | Inhalte des Syshub-TLB |
| T6 | echte Paketinstallation im DevKit-Modus | a53_full_psd | Knoten 1 des FPKG-Pfads |
| T7 | Mapper-Indirect (0xC030AC03 + Poll 0xC004AC0D) | v3, falls T2 negativ | Führt der A53-Parser indirekte Buffer aus? |

### Build-Hinweise zu dram v2 (2026-11-16)
- Runner: `a53_kernel_lib/main_dram2.c` → `a53_dram2.elf` (147 KB), Build über
  `build.ps1 -Main main_dram2.c -OutElf a53_dram2.elf` (Linker-Flags korrigiert: SCE `libc.a`
  stellt crt + kernel_copyout/copyin/payload_get_args bereit; kein explizites crt1.o).
- Nur nachgewiesene Primitiven: kernel_copyout, die 4-Stellen-Patches, mp4-ioctls. Der
  Secure-Mail-Pfad (T4) wartet auf den Userland-Stub `sceSblServiceMailbox`.
- Erwartete Ausgaben: `/data/a53-physmap.txt`, `/data/a53-physavail.txt`,
  `/data/a53-*dmap.bin`, `/data/a53-wac-regs.txt`.

## 8. Methodenkorrekturen (merken)

- **`a53_0100.elf` NICHT erneut** als Referenz öffnen: Firmware 1.00, außerhalb des Umfangs (Entscheidung von Senior). Falls statische A53-seitige Arbeit nötig ist: Unser SRAM-Capture (768 KB, Produktion) ist die versionsgerechte Quelle.
- SRAM ist nicht das Ziel — DRAM ist es. SRAM dient nur als validierter Transport für Closed-Loop-Tests.
- Niemals eine Codierung erraten: Jeder Payload-Wert stammt aus statischer Dekodierung oder einer gemessenen Antwort.
- Jeder Kernel-Schreibzugriff: idempotent, Readback prüfen, reversibel.

---

# SITZUNG 3 — 2026-11-16 nachmittags (Durchbruch bei dmap + TLB-Suche)

## S3.1 — Läufe 9..17 (chronologisch)

### Lauf 9 — a53_dram2.elf v2 (physmap, vom Tester korrigierte Offsets)
- Die ursprünglichen Offsets von Senior enthielten einen Übertragungsfehler (0x3c5310 statt image-relativ 0x3BC5310).
  Der Tester korrigierte T1 selbst; Ergebnisse:
  - **Anzahl roher physmap-Einträge=18** — 10 Bereiche, rohe Gesamtsumme ~3,8 GB; Bereiche enthalten hohe PA-
    Bereiche (0x474600000 „hi-17G“, 0x880000000 „hi-34G“).
  - **a53elf PA 0x88100000 / Controller 0x88400000: in keiner physmap-Region enthalten**.
  - privdram 0x1c000000 und iommu-cmdbuf 0x15e40000: ABGEDECKT (innerhalb des Hauptbereichs).
- Ergebnis: GRÜN für den physmap-Lesezugriff; Klassifizierung validiert.

### Lauf 10 — a53_dram2 T2/T3 (dmap + WAC)
- T2-dmap-Lesezugriffe an statischer Basis 0xfffff80000000000: **ALLES FEHLGESCHLAGEN** (rc=-1).
- T3-WAC-Rekonstruktion: **GRÜN** — softc+0x18 -> regbase == bar2 auf Hardware bestätigt;
  FW_DEBUG_SIGNAL0 = 0x000160f6 (wac_index=0), SIGNAL1 = 0x0002cabe, CNT0..3 = 0x80,
  PUB_ECO0..3 erfasst. io_flag=1 (MMIO-Modus).

### Lauf 11 — a53_mapper.elf (Doorbell-Probe)
- **EBUSY-DIAGNOSE:** a53mm_context.state = 0x0 (IDLE), modify_priv_td = 0x0 und die
  Kontextliste pro PID ist LEER -> `/dev/a53mm`-EBUSY ist KEIN festgehaltener Zustand.
- DevKit-Modus EIN (Selektor 0->3->Ursprung 0) funktioniert sauber, aber **Öffnen bleibt EBUSY**
  -> die Öffnungssperre ist nicht der Selektor.
- SDBGP-Schreibprobe (T7): **NICHT bestätigt** (rc=-1, sauber).
- Folge: Dekodierung des a53mm-Open-Handlers = Aufgabe; DevKit-Sperrentheorie
  (Kick-Sperre) bleibt nur statisch belegt.

### Lauf 12 — a53_dmaptry.elf v1 (statische Basis) — ENTSCHEIDENDES NEGATIVERGEBNIS
- ALLE 10 Lesezugriffe fehlgeschlagen, EINSCHLIESSLICH der Witness-Proben (PA 0x0/0x1000/64M = normaler Host-RAM).
- Fazit: **Die statische Konstante 0xfffff80000000000 ist NICHT die dmap-Basis des Kernels.**

### Lauf 13 — a53_dmaptry.elf v2 (Messung der Laufzeitbasis) — **DER DURCHBRUCH**
- dmap-Basis gemessen: pm_pml4(0xffffc8e522fad000) - pm_cr3(0x22fad000) =
  **0xffffc8e500000000** — stimmt NICHT mit der statischen Konstante überein.
- Witness-Lesezugriffe: statisch FEHLGESCHLAGEN / **abgeleitet LESEN OK**.
- **PML4-Dump (nur 4 Einträge)**: [0] niedriger User-Bereich, [309] PT-Self-Map, [401] = DIE DMAP,
  [511] Kernel-Image — gespeichert unter `/data/a53-pml4.txt`.
- Seitentabellen-Walks: privdram 0x1c000000 -> PDE 0x1c0001e3 (2-MB-Identity), iommu
  0x15e40000 -> 0x15e001e3, **a53elf 0x88100000 -> 0x880001e3 (ABGEBILDET)**,
  Controller -> 0x884001e3 (ABGEBILDET); 0x60000000/0x64000000 NICHT VORHANDEN.
- Lesezugriffe ohne Gate: Witnesses OK, **privdram = ECHTE DATEN**, iommu-cmdbuf = Live-Ring-
  Zustand, **G6-Fenster (0x88100000/0x88400000/0x88420000) = überall 0xFF**.
- Fazit: **Der Kernel schließt die A53-PA-Bereiche NICHT aus seinen Seitentabellen aus**;
  x86-Portique 1 ist OFFEN; G6->PA-Übersetzung liegt im Syshub des A53.
- Hinweis: `phys=0x0` im Walk-Print = 1-GB-Maske für 2-MB-Seiten (kosmetisch).

### Lauf 14 — a53_dramdump.elf — der 8-MB-Dump
- PA 0x1c000000..0x1c800000 gedumpt (8 MB, ~30 s): **19 ELF-Header gefunden** —
  ALLE sind x86-64-Kernelmodule (machine=0x003E, SCE type 0xFE18) ->
  **der Bereich = Staging-Bereich für x86-KernelMODULE**, NICHT A53-Firmware.
- G6-Fenster-Probe: **0/192 64K-Slots ungleich 0xFF** (für x86 vollständig tot).
- Proben jenseits des Carve-outs (0x1c800000..0x20000000): Live-Daten bei jedem 1-MB-Schritt
  (einschließlich ASCII-Zeichenfolge „STATUS“ bei 0x1f900000) — gewöhnlicher Host-RAM-Inhalt.
- Zwei Dumps aus zwei Boots: **2048/2048 4-KB-Blöcke byteidentisch** (deterministisches Modul-Staging).

### Lauf 15 — a53_fwscan.elf — ABSTURZ (MCE-Lektion)
- Gesamte rohe physmap (~3,8 GB) nach AArch64-ELF-Signatur durchsucht.
- **Konsole ABGESTÜRZT** (automatischer Neustart) — Ursache: die hohen PA-Bereiche der physmap
  (hi-17G/hi-34G usw.) sind KEIN lesbarer RAM; erfolgreicher Seitentabellen-Walk + physischer
  Zugriff auf ein unbelegtes Ziel = **Machine Check**, nicht durch kernel_copyout abfangbar.
- Fazit: Vollständiges x86-RAM-Scanning ist dauerhaft ABGEBROCHEN. Die physmap-Liste ist eine
  Boot-SpeicherLISTE, keine Lesbarkeitsgarantie.

### Lauf 16 — a53_coredump.elf (3 Versuche) — die /dev/mp4/dump-Saga
- Trigger (`a53_read`) funktioniert (rc=0, status=0x0); der Dump-Knoten:
  - v1: Öffnen EPERM -> Ursache gefunden: **der Knoten prüft die AUTHID des Öffners** —
    `dump_1360.c` tauscht vor dem Öffnen auf SYSCORE_AUTH_ID 0x4800000000000007.
  - v2 (Tausch hinzugefügt): Öffnen OK, aber **read() = ENODEV (errno 19), 4 identische Wiederholungen**.
  - v3 (Revoke + Wiederholungen + fd-Leck behoben): gleiches ENODEV, zusätzlich EMFILE in Zyklus 2
    (fd-Lecks aus früheren Läufen desselben Boots bleiben über Payloads hinweg bestehen).
- **URSACHE (statisch dekodiert):** `/dev/mp4/dump` ist ein IOCTL-TRANSPORT für Mailbox-Init
  (IOCTL_START 0x800c410b / ALTER_STATE 0x40184115 / FINISH
  0x80084115->0x8008410f + kqueue), KEINE Datenquelle. `read()` darauf ist
  strukturell ENODEV. Der Ansatz ist konstruktionsbedingt tot, nicht fehlerhaft.
- Zusätzlicher Beleg: Loader-Agentprozess bleibt über Payloads innerhalb eines Boots bestehen
  (gleiches Image-Delta + EMFILE bleibt erhalten).

### Lauf 17 — a53_respdump.elf — roher Mailbox-Antwortbuffer
- buffer_slot = 0xffff88150193d6b8; zwei 8-KB-Snapshots gespeichert (c1/c2).
- Inhalt: die zwei bekannten Befehlsheader (Kernel-Zeiger) + Tabelle mit 256 Zeigern
  auf 0xffffd8043930 — **KEINE TLB-Datensätze, keine mDBG-/PD5s-Tags**.
- Fazit: Der Mailbox-Antwortbuffer ≠ coredump-Buffer. TLBs liegen im
  COREDUMP-Buffer (2 MB, von mp4_coredump_entry alloziert), der nur von der
  coredump-ZUSTANDSMASCHINE gefüllt wird (mehrphasig: jeder Eintrag erhöht Flags Bit0..3 und
  löst eine andere Doorbell aus — erst 0xf6000, dann 0xfb000; unser einzelnes a53_read
  nimmt daran nie teil).

## S3.2 — Statische Dekodierungen des Nachmittags (alle in kernel_13.60.elf)

1. **DMAP-Basis**: Konstante 0xfffff80000000000 existiert im Image (3 Stellen), ist aber
   NICHT die Laufzeit-dmap. Echte Basis = pm_pml4 - pm_cr3, pro Boot randomisiert.
2. **Der coredump-Builder** (`mp4_coredump_entry`, 2982 Zeilen): mehrphasige Zustands-
   maschine (Flags bei +0x4ec Bits 0..3). Phasenpakete als Datensätze
   `{self=0x20, total=0x20, type, cmd_no, u64 arg0, u64 arg1}` aufgebaut.
   **GET_SYSHUB_TLB (0x1200111) ×2 mit Argumenten (0,0) und (1,3)** — unsere Bibliothek
   sendete self=0x10 ohne Argumente: Die leere Antwort ist damit erklärt.
3. Phasen-2-Paket enthält eine **Syshub-Registeradressliste** (Familien
   0x3d29xxxx, 0x3d01xxxx, 0x3c00xxxx, 0x3a00xxxx, 0x3b00xxxx, 0x3f03xxxx) und
   Varianten 0x1200113/0x2200113, die sonst nirgends gesehen wurden — Spur zur Registerkarte.
4. **Kernel-Bibliothek korrigiert (2026-11-16 ~16:00)**: `a53_single_cmd_exchange` erhielt
   Parameter `cmd_self_size`; `a53_get_syshub_tlb_range(start, count)` bildet den Kernel
   nun EXAKT nach (`{self=0x20, total=0x20, Argumente inline als u64}`).
5. p_pid=0xBC und p_vmspace=0x200, vm_cr3=0x310 zur Laufzeit bestätigt (dram10 +
   dmaptry-Walks). allproc image-relativ = 0x3599E80 (der datenrelative Wert
   0x28C9E80 verursachte den Fehler „pid not found“ — in kernel_offsets_1360.h korrigiert).

## S3.3 — Methodenkorrekturen (neue)

- **EINE Payload-Datei pro Testzyklus** (Teamregel nach der Namensverwechslung).
- **Nach jedem Payload mit Ressourcenfehler vollständig neu starten** (fd-Lecks im
  persistenten Agentprozess des Loaders vergiften spätere Läufe).
- **NIEMALS unverifizierte physische Bereiche scannen** (MCE-Absturz). kernel_copyout
  übersteht fehlende PTEs, NICHT fehlenden physischen Speicher.
- Auch ein „toter“ Payload liefert einen nachgewiesenen negativen Befund — protokollieren,
  Datei archivieren, nicht unverändert erneut ausführen.

---

# SITZUNG 4 — 2026-11-16 abends (HV-VMMCALL-Schnittstelle — Ziel neu gefasst)

**Rahmen (Senior):** Der sdbgp-/Debugpfad ist seit ungefähr 12.40 TOT — endgültig geschlossen, nie
erneut testen. Die NEUE Variable: Wir können nun den HYPERVISOR erreichen (Byepervisor). Vor 5.00
funktionierte direkter x86-Zugriff, weil der HV ihn nicht erzwang; 5.00 = TMR-Verschärfung.
Ziel: verstehen, WAS der HV auf dem x86→A53-DRAM-Pfad erzwingt, und es über den
vorgesehenen Kanal aufheben.

## S4.1 — Mechanismus `hv_restore_pt_tmr` (kernel_13.60, dekodiert)

**Wrapper FUN_ffffffff80647220** (Zeichenfolgen „hv_restore_pt_tmr failed“):
`
for selector in {0x1e, 0x1f}:
    FUN_ffffffff80ec5a50(sel, &ptr_out, &len_out)   // QUERY the saved TMR state
    if ok: FUN_ffffffff80e26f10(sel, ptr)           // DISPATCH the VMMCALL to the HV
    on failure: log 'hv_restore_pt_tmr[%d] failed: %d'
`
Selektoren: **0x1e = restore** (bei Fortsetzung aufgerufen), **0x1f = unmap** (beim Schließen).

**VMMCALL-ABI** (`FUN_ffffffff80e26f10`, 9 Instruktionen, durch Disassemblierung verifiziert):
`
    mov rcx, rsi        ; RCX = pointer to the TMR structure
    mov eax, 0x14       ; EAX = 0x14 = the VMMCALL service number (HV TMR management)
    mov ebx, edi        ; EBX = the selector (0x1e / 0x1f)
    vmmcall             ; -> THE HYPERVISOR
`
**Der HV ist aus Ring 0 über eine Schnittstelle mit 3 Registern aufrufbar** — unsere
Payloads laufen im Guest-Kontext des Kernels: derselbe VMMCALL kann aus Payload-Code
ausgegeben werden.

**TMR-Zustandsabfrage** (`FUN_ffffffff80ec5a50`): zwei GLOBALE SLOTS im Kernelspeicher:
`
slot[0x1e] @ 0xffffffff82e193c0   (image+0x2C193C0)
slot[0x1f] @ 0xffffffff82e193d8   (image+0x2C193D8)
each slot: { u64 ptr @ +0x10, u64 len @ +0x18 }   // the SAVED TMR structure
`
Die Abfrage gibt (ptr, len) für den angeforderten Selektor zurück. **Die vom HV
erzwungenen TMR-Strukturen liegen im Kernel-Speicher und sind zur Laufzeit lesbar**
(`kernel_copyout` beim ptr des Slots) — die vom HV erzwungene Speicherpolitik kann
gedumpt werden, BEVOR der HV berührt wird.

## S4.2 — Bedeutung für das Ziel

1. Die TMR-Richtlinie = im Kernelspeicher gehaltene Strukturen, die über Zeiger mittels
   VMMCALL (EAX=0x14) an den HV übergeben werden. Ihr Dump = Lesen der vom HV erzwungenen Speicherpolitik.
2. Der Kernel selbst STELLT die TMR-Abbildungen bei Fortsetzung WIEDER HER — der vorgesehene
   Pfad existiert und ist aufrufbar; zuerst lassen sich die Parameter dumpen.
3. Es war eine Hypothese, dass eine TMR-Abbildung einen A53-bezogenen Bereich abdecken könnte.
   Der spätere TMR-Dump S5.3 fand in den drei aktiven Einträgen keine getesteten G6-Bereiche;
   die aktuellen Belege identifizieren TMR nicht als Ursache der Leseergebnisse `0xFF`.

## S4.3 — Nächste Schritte (zuerst statisch, dann EIN Lauf)

1. Laufzeit-Dump: die beiden TMR-Slots (ptr+len) -> die referenzierten Strukturen -> offline dekodieren.
2. Querverweis: Welche Struktureinträge decken A53-PA-Bereiche ab (0x88440000 usw.).
3. Kernel-Diff 11.40<->11.60 fortsetzen (geänderter Bereich könnte diesen Mechanismus betreffen).

---

# SITZUNG 5 — 2026-11-16 abends 2 (TMR-Mechanismus vollständig dekodiert)

## S5.1 — Master-API: `sceSblTmrMap(id, paddr, size)` bei 0xffffffff80808080

- Prüft: size >= 0x10000, paddr/size 64K-ausgerichtet, id muss in der
  Gültigkeitsbitmap 0xf1e0000656 gesetzt sein.
- Registriert den Bereich in der **TMR-Bereichstabelle bei image+0x36E10E0**
  (0xffffffff838e10e0): 32 Slots mit Stride 0x28 = {u32 id, u64 paddr @+8,
  u64 size @+0x10, u32 state @+0x18, u32 err @+0x1c}; state 2 = abgebildet.
- Anschließend: Gate FUN_80ec5a90 -> tmrMap FUN_80ec5b20 ->
  **DOPPELTE BENACHRICHTIGUNG**: VMMCALL an den HV (EAX=0x14, EBX=Selektor, RCX=ptr)
  + Secure-Mail-Dienst 2 an den PSP („SecReg(map TMR)“) + Aktualisierung des Slot-Caches.
  Rollback-Dispatcher FUN_80e26f30(selector) = integriertes unmap.

## S5.2 — Erweitertes VMMCALL-ABI (über `sceSblSvpMapPrdyTeeArea`, FUN_80ec61a0)

`
VMMCALL: EAX=0x14, EBX=selector, RCX=arg1, RDX=arg2 (callers set RDX)
selectors seen: 0x12 (PRDY TEE area, args paddr+len), 0x1e (restore pt_tmr),
                0x1f (unmap), 0x24-0x27 (a gated range)
validation: (paddr | len) & 0xffff == 0  (64K-aligned both)
secure-mail codes: 1 (map TMR), 3 (map PRDY TEE area)
`

## S5.3 — TMR-Tabellendump (a53_tmr_3, Hardware 17:18)

`
slot[00] id=1   paddr=0x1e120000 size=0x20a0000 (32 MiB) state=2
slot[01] id=6   paddr=0x20400000 size=0x2010000 (32 MiB) state=2
slot[02] id=10  paddr=0x1d830000 size=0x10000   (64 KB)  state=2
3/32 slots used; NO A53 G6 ranges in the table
`
- Fazit: **TMR verbirgt nicht die A53-Firmware** (Theorie sauber widerlegt).
  Die 3 Bereiche liegen bei Host-PA 467-544 MB — nahe dem privdram-Cluster — und
  dramdump-Proben zeigten an ihren Rändern bereits LIVE-Daten (0x1e200000 =
  wiederholtes Muster 04 90 07 90..., 0x1e300000 = Daten). Die Bereiche sind
  dmap-lesbar (innerhalb des Hauptbereichs von physmap).
- Hypothese von KATIO: A53-Firmware/Keystore könnte innerhalb dieser TMR-Bereiche liegen —
  über dmap-Lesen mit Signaturscans testbar.

## S5.4 — ×16-Hypothese (Senior)

Der HOHE Bereich von physmap 0x880000000..0x894380000 (32-36 GB) enthält numerische
×16-Kandidaten für einige protokollierte G6-Werte:
- G6 0x88440000 (cragsons ELF-Beacon) ×16 = 0x884400000 <- innerhalb
- G6 0x88100000 (Ladeadresse von a53.elf) ×16 = 0x881000000 <- innerhalb
- L2 PT 0x88001000 ×16 = 0x880001000 <- innerhalb
Dies ist eine Adressausrichtungshypothese, keine dekodierte Syshub-Übersetzung. Dass
das hohe Intervall in `physmap` liegt, erfolgreiche Lesezugriffe auf eine Kandidaten-PA
und nur `0xFF`-Werte auf anderen Kandidaten beweisen weder einen einheitlichen Versatz
noch einen Alias.

## S5.5 — a53_firmware_3 (zusammengeführter Test, gebaut, wartet auf Lauf)

Ein Lauf, beide Hypothesen:
1. ×16-Anker: Walks + 16-B-Proben + Firmwarebereich-Dump, falls ELF-Magic erscheint
   (0x881000000..0x884E00000, ~3 MB).
2. TMR-Bereiche: aus Live-Tabelle erneut lesen, erste 1 MiB jedes Bereichs mit
   ELF-/AArch64-Dichtescans dumpen -> `/data/a53-tmr-region-<id>.bin`.

## S5.6 — Methodenhinweise (Sitzung 5)

- Der Polling-während-Suspend-Ansatz ließ 3 Konsolen ABSTÜRZEN (Tester 1 ×2, Axelv) —
  Payload ist während Suspend eingefroren und Aufwachen mit HV-Hook bereits fragil
  (Hinweis von Huevo: „system error“). Kalte Lesezugriffe > Live-Catches auf diesem Setup.
- Eine Konsole KP ohne MahsaVisor, stabil mit diesem (Korrelation unbestätigt — für
  Musterbildung protokolliert).
- Namenskonvention (Regel von Senior): ein Basisname pro Test + fortlaufende Nummer
  (a53_tmr_1 -> _2 -> _3...); Tester nimmt immer die HÖCHSTE Nummer; ein Payload pro
  Testzyklus; ZIP folgt demselben Namen.

## S6 — STRIKE 4: a53_mmu0 (Hardware, Tester Axelv, 2026-11-17)

Nur lesende G6-Unlock-Aufklärung, 5 Teile. Payload + Quellen in `workbench/dl/` (mmu0).
Build: öffentliche Toolchain; Konsole stabil, Patches automatisch verifiziert, keine Schreibzugriffe.

**Ergebnisse (GRÜNER Lauf, alle Teile nur lesend):**

| Teil | Test | Ergebnis |
|---|---|---|
| 1 | dmap-Probe Root-/Firmware-PAs (direkt+×16, 64 KiB) | Root direkt+×16 ALL-FF; el3.loader direkt ALL-FF; **el3.loader ×16 `0x800000000` LIVE** (4 KiB Nullen + 60 KiB hohe Entropie, 0 Prologues); ctrl.dev direkt ALL-FF, ×16 ALL-00 |
| 2 | Syshub-TLB-Register `0x03230000` × mem_types 0x020000/0x020200/0x020100 | **bei allen drei verweigert** (Status 0xffffffff) — getestete Debugfenster erreichen A53-MMIO nicht |
| 3 | SRAM `0x2180..0x21e0` vs. Reset-MMU-Codierung 1.00 | Laufzeitcode — `mov x1,#0x88000000` FEHLT → SRAM-Offsets 1.00 gelten nicht für 13.60 |
| 4 | vollständiger SRAM-Dump über Debug-API `[0,0xC0000)` | GRÜNE Baseline erneut erfasst (`a53-mmu0-sram-full.bin`, 768 KB) |
| 5 | DRAM über Debug-API (Root/el3.loader/ctrl.dev × 3 mem_types) | alles verweigert/ALL-FF — **Sperr-Baseline** (nichts gespeichert) |

**Wichtige Erkenntnisse:**
1. **Erster Lesezugriff mit Bytes ungleich FF bei numerischem ×16-Kandidaten-PA** — Host-PA
   `0x800000000` lieferte 64 KiB (4 KiB Nullen + 60 KiB hohe Entropie). Dies bestätigt,
   dass die Kandidaten-Host-PA lesbar ist; es beweist nicht, dass sie auf G6/LMA `0x80000000`
   aliasiert, die Bytes Firmware sind oder eine Verschlüsselung vorliegt. Das Ergebnis
   „0 Prologues“ ist nur eine Mustersuche, kein vollständiger Codeklassifikator.
2. **Abschnittskopf `.text.el3.loader` der 1.00-Referenz = eigenes Stage-1-MMU-Tabellenabbild
   des Loaders** (Deskriptoren → `0x88001000..0x88005000`, Blöcke →
   `0x80000000`/`0xc0000000`) — Root, Untertabellen und Firmwareblock sind in einer
   ausgelieferten Struktur verknüpft. Der Abschnitt ist NICHT der Loadercode (0 Prologues im Kopf).
3. **Der Hebel erfordert das mem_type-Enum:** Die drei getesteten Typen erreichen MMIO nicht.
   Liste gültiger Typen steht in den symbolisierten Handlern `deci5s_sdbgp_context` von 1.00 —
   nächste Offline-Dekodierung, dann mmu1 (sichern → einen Routing-Eintrag über den
   vorgesehenen Pfad ändern → Teile 2/5 erneut ausführen → Delta messen → wiederherstellen).
4. **SRAM-Baseline hat sich verändert:** Alt vs. neu = 3386×64-B-Blöcke unterschiedlich
   (~217 KB, 9 Seitenbereiche `0x016000..0x0c0000` — Live-Datenbereiche; Codebereiche
   stabil). HINWEIS: Eine parallele Sitzung (Claude) könnte den Konsolenzustand zwischen
   den Captures geändert haben — für saubere Baselines Tests nacheinander ausführen.

**Dateien:** `E:\Download\Nouveau dossier\Nueva carpeta\` — a53-mmu0-el3loader_x16.bin,
a53-mmu0-reset.bin, a53-mmu0-sram-full.bin (+ a53-span-884.bin aus früherer Sitzung).

**Dokumente aktualisiert:** Golden Reference (x16-Alias-Zeile + STRIKE-4-Hardwareupdate),
MMU-Unlock-Plan (Statusupdate Abschnitt 5), Kampagnenstatus, dieses Protokoll.

## S6.1 — STRIKE 5: a53_memtype (Hardware, Tester Axelv, 2026-11-17)

Der mem_type-SWEEP — das entscheidende Experiment für den „mem_type-Enum“-Hebel.

**Ergebnis: Das mem_type-Feld wird vom Lesehandler 13.60 IGNORIERT.**
- Teil 1 (Witness @ SRAM 0x0): **256/256** mem_types `0x02XX00` (Byte 1 = 0x00..0xFF)
  lieferten LIVE-Inhalt — für jeden Wert byteidentisch (`00 1a 05 00`).
- Teil 2 (Syshub-MMIO `0x03230000` + G6 `0x80000000`, alle 256 Typen): **512/512 verweigert**
  (Status 0xffffffff). Kein Hebelkandidat.

**Interpretation (Modell aktualisiert):** Die Debug-Sperre ist KEINE mem_type-/Fensterindex-
Prüfung — sie ist eine **Adressbereichsprüfung innerhalb des A53-Lesehandlers** (verweigert
alles außerhalb `[0, 0xC0000)`, unabhängig vom Typfeld). Der Code des Handlers liegt im
nichtresidenten G6-Image (die hochentropischen Bytes, die an Host-PA `0x800000000` gelesen
wurden, sind wahrscheinlich der Ciphertext genau dieses Images).

**Folge:** Der mem_type-Enum-Hebel ist tot (zur Liste nachgewiesen nicht funktionierender
Ansätze hinzugefügt). Die Sperre kann nur von der A53-Seite geöffnet werden: das
**Schreibprimitiv** (Lauf 6 war GELB, Parser korrigiert, nie erneut ausgeführt) →
`a53_write2.elf` erneut ausführen = nächster Strike (Closed Loop, 16 B, reversibel,
4 beleggestützte Codierungen). Ein bestätigter A53-Schreibzugriff öffnet den A53-seitigen
Patchpfad = Weg zum Patchen der eigenen Adressprüfung des Lesehandlers.

## 9. Artefakte

- `workbench/hw-capture/a53-sram-full.bin` — SRAM 768 KB, 2 Geräte, quervalidiert
- `workbench/hw-capture/a53-el3-log.txt` — EL3-Boot-Log (×2)
- `workbench/hw-capture/a53-dump-1360.txt` — MDSR-/DRAM-Laufprotokoll (st=0x20)
- `workbench/hw-capture/a53-syshub-tlb.bin` — 8 Byte (leere Antwort)
- `a53_kernel_lib/` — Bibliothek (read/msgbuf/syshub/translation/write-probe) + Runner (`main.c`, `main_dram.c`, `main_full.c`)
- `a53_full_psd.elf` — kombinierter Payload (Release `full-run`, wartet auf Lauf)
- `byepervisor-reborn_kenrel_hv_a53_dumper_enjoy/byepervisor-reborn/` — Scene-HV-Dumper (Release `a53-dumper`)
- Ghidra-Projekt `secret`: Labels für Kernel 13.60 gespeichert
- `docs/PS5_FPKG_CRITICAL_PATH_13.60_EN.md` — FPKG-Kernpfad (Knoten für Knoten)
