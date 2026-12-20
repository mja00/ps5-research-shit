# A53-KAMPAGNE — AKTUELLER STAND
**Datum:** 2026-11-17 · **Firmware:** 13.60 Retail · **Status:** laufende Untersuchung; Aussagen zur Speicherkarte werden überprüft

---

## 1. ZIEL

Die Welt des A53-Koprozessors auf einer PS5 mit Retail-Firmware 13.60 erfassen — seine Firmware, seinen Speicher und seine Konfiguration — und verstehen, warum der Pfad von x86 zum A53 blockiert ist. Anschließend soll dieses Verständnis genutzt werden, um für das FPKG-Ziel die gemeinsame Bridge (Mapper) zu erreichen.

---

## 2. VORHANDENES MATERIAL (Aufzeichnungen)

| Material | Größe | Quelle | Status |
|---|---|---|---|
| **A53-SRAM-Aufzeichnung** | 768 KB | a53-sram-full.bin (Hardware-Aufzeichnung) | **1338 ARM64-Funktionen dekodiert und analysierbar** — der Firmwarecode des A53 liegt im Klartext vor |
| **A53-DRAM-Dump (A53-Adressraum)** | 238 MB | Lauf von a53_pt1 (`/data/a53-pt-*.bin`) | pagetable (64 MB) + pagetable2nd (192 MB) + rings + mmprivate + iommummio + mmdriverparam + mmtrctail |
| **a53mm_context (live)** | 2 464 B | Lauf von a53_open1 | globaler Zustand des x86-Treibers, zur Laufzeit ausgelesen |
| **„Text“-Aufzeichnungen des Controller-DRAMs** | ~536 KB | Lauf von a53_firmware_6 | strukturierte Tabellen mit Speicherzuordnungsdatensätzen, keine Controller-Instruktionen. Die Zuordnung zu den A53-DRAM-VA-Bereichen ist ungeklärt. |
| **PUP-Kettenwerkzeuge** | — | pup-decrypt + pup-unpacker | bereit für die Untersuchung der Bootkette |
| **Kernel 13.60 + Ghidra** | 45 MB | Dump-Kernel-13.60/kernel_13.60.elf | vollständig indiziert; Offsets zur Laufzeit verifiziert |

---

## 3. DEKODIERTE ERKENNTNISSE (Kernel-Seite, FW 13.60)

### 3.1 Der a53mm-Treiber (in den Kernel einkompiliert)
- **a53mm_context** bei Image+`0x3A88318` (VA `0xffffffff83c88318`), 0x9a0 Bytes:
  - `+0x028` Zustandsmutex · `+0x118` Zustandsautomat (0=DORMANT, aktueller Wert **2**) ·
  - `+0x320` current_owner (int, −1 = frei) · `+0x790` Sperre für nur ein Öffnen ·
  - `+0x850` Flag „opened“
- **Zuordnungsdatensätze** (Name/PA/Größe/KVA) liegen im Kontext — aus der Hardware ausgelesen:
  `pagetable` PA 0x54000000 64 MB · `pagetable_2nd` PA 0x58000000 192 MB ·
  `rings` PA 0x7f800000 · `MMPrivate` PA 0x06800000 · `MMDriverParam` PA 0x47f200000 ·
  `iommummio` PA 0xfdd88000 · `admincmdbuf` PA 0x0a200000 · `MMTrcTail` PA 0x0ba00000 ·
  `iommurb` PA 0x8a3420000 · `sdma0` PA 0x027f8000/0x64844000
- **Geräteöffnungen:** Sowohl `a53mm` als auch `a53mmsys` haben in cdevsw `d_open = NULL` sowie ein `d_fdopen`-Stub, der bedingungslos **0 zurückgibt**. Das EBUSY bei `/dev/a53mm` stammt aus der Richtlinienschicht OBERHALB des Treibers (`mp4_device_open`: Berechtigungsprüfung → EPERM, Capability 0x7d → EPERM, Einzelöffnungs-Flag → busy), nicht aus dem Treiber.

### 3.2 Die Mapper-Befehle (dekodiert)
- **`a53mm_give_direct_mem_to_mapper`** bei VA `0xffffffff80a196b0` — Argumente
  `(pid, va, len, align, mode, out)`; pinnt Host-Seiten, erstellt eine PTE
  `{0x1d1|flags, mode<<28 | len<<7 | offset>>21}`, übermittelt sie an den **PTE-Ring**
  (Kontext+`0x440`) und sendet anschließend die Secure-Mail **„AmmGiveDmem“ (Code 0x51)**.
- **Ioctl 0xC030AC02 auf /dev/a53mm** bildet einen Host-VA-Bereich auf den A53-Mapper ab —
  „der Host behält seine VA und kann direkt auf dieselben Bytes zugreifen.“
- **a53mmsys-ioctl-Verarbeitung** (Öffnen funktioniert): `0xC004B50C` liest current_owner,
  `0xC010B504` ruft a53mm_unmap_shared_memory auf, `0xC018B507` listet Controller-Datensätze
  (0x28-Byte-Einträge aus MMPrivate), `0xC018B508` übersetzt A53↔Host-PA
  (`m_gameBudgetPA_2M << 21 <= pa <= +num2MiBPaPages<<21`).

### 3.3 Verifizierte Primitive
- `kernel_copyout` (dmap) funktioniert für jeden RAM-Bereich, den der Kernel abbildet — 238 MB nachgewiesen.
- 4 Patchstellen zur Laufzeit verifiziert (Familie der mp4-Validatoren); jeder Payload prüft die automatische Rücknahme.
- `resolve_kernel_base` funktioniert trotz KASLR (Image-Delta wird pro Boot gemessen).

---

## 4. DEKODIERTE ERKENNTNISSE (A53-Seite)

### 4.1 SRAM-Aufzeichnung und die Referenz 1.00
Die 768-KiB-SRAM-Aufzeichnung ist das verfügbare SRAM-Abbild von 13.60, nicht das vollständige A53-Firmwareabbild. Das symbolisierte FW-1.00-ELF ist für Namen und Verhalten nützlich, aber seine Adressen und sein Layout lassen sich nicht mit einem festen Offset übertragen. Der erste bildübergreifende Scan fand nur drei exakte Übereinstimmungen vollständiger Funktionen; semantische Entsprechungen müssen getrennt von exakten Treffern ausgewiesen werden.

### 4.2 Aufgezeichnete Seitentabellen-Zuordnungen — aktiver Root ungeklärt
- Im Pool „pagetable“ wurden 356 echte PT-Seiten gefunden (der Rest besteht aus Poison `0x12` und privaten Blobs mit hoher Entropie).
- **29 584 gültige Einträge / 1 871 eindeutige Ziel-PAs.** Vorherrschende Bereiche:
  - `0x80100000000` (21 915 Einträge) — der I/O-Adressraum des A53
  - `0x00000000-0x00ffffff` (1 854) — niedriger Speicher einschließlich EL3-Bereich
  - `0x200000000` (1 246), `0x100000000` (591)
  - `0xff00000000`/`0xfd00000000` (599) — hoher MMIO-Bereich
  - `0x61/0x63/0x6f000000` (216) — private, bisher nicht getestete Bereiche
- Diese Seiten stammen aus den als `pagetable`/`pagetable2nd` bezeichneten Zuordnungen; der Dump enthält PTE-ähnliche, Poison-, Null- und hochentropische Seiten. Ihre Verbindung zum aktiven A53-CPU-Stage-1-Root oder zu einem bestimmten aktiven Mapper-Root ist nicht nachgewiesen. Der Zuordnungsname oder PTE-ähnliche Werte sind kein Beleg dafür, dass diese Seiten die Ausführungs-MMU des A53 steuern.
- Das Vorhandensein von x86-Seitentabelleneinträgen, ein erfolgreicher Lesezugriff und die Zuordnung einer Adresse zum aktiven A53-Adressraum sind getrennte Aussagen. Siehe die gemessenen dmap-Walks und Leseergebnisse in `DMAP_FINDINGS_REPORT_EN.md` und im Adressraum-Ledger.

### 4.3 Negative Ergebnisse (sachlich)
- **Keine AES-128/256-Schlüsselpläne gefunden** — SRAM (768 KB) und alle 238 MB DRAM wurden gescannt (keyfind-Werkzeug, beide Schlüsselgrößen, vollständige Prüfung der Schlüsselplan-Beziehungen). Damit ist belegt, dass in den gescannten Aufzeichnungen keine passenden Schlüsselpläne gefunden wurden; Speicherort der Schlüssel und vorübergehender Registerzustand bleiben ungeklärt.
- Bereiche mit hoher Entropie: Byte-Histogramm nahezu gleichverteilt (Maximum ≈1,3× Mittelwert), keine Wiederholung von 16-Byte-Blöcken → vereinbar mit starker Verschlüsselung oder einem blockweisen Keystream, NICHT mit einem XOR mit kurzem Schlüssel und NICHT mit einem Klartext-Schlüsselpuffer.
- `mmdriverparam` (320 KB) weist ab Byte 0 hohe Entropie auf; die Inhaltsidentität ist ungeklärt. Verschlüsselung, Kompression mit anschließender Verschlüsselung, Zufallsfüllung und andere Deutungen lassen sich anhand der derzeitigen Belege nicht unterscheiden.

---

## 5. WARUM DIE BRIDGE ENTSCHEIDEND IST

Das aktuelle Modell umfasst mehrere getrennte Adress- und Zugriffskontrollschichten. Die Aufzeichnungen belegen, dass einige Host-Zuordnungen von x86 aus lesbar sind; eine vollständige Kette Mapper/IOMA/G6/Host-PA oder die Rückführung der Controller-DRAM-Aufzeichnungen auf A53-Ausführungsbereiche ist damit noch nicht belegt.

- x86 kann einige Host-Zuordnungen lesen; dadurch sind sie jedoch nicht automatisch als A53-privater DRAM oder aktive Mapper-Tabellen identifiziert.
- Der aktive Mapper-Root, sein Adressraum und seine Beziehung zu den aufgezeichneten Seitentabellen-Zuordnungen müssen noch nachgewiesen werden.
- Vorgesehener Pfad: ioctl 0xC030AC02 (`a53mm`) oder Aufruf von
  `a53mm_give_direct_mem_to_mapper` im Kernel (keine Öffnungs-/Owner-Sperre erforderlich —
  der Dispatch ist lediglich ein Wrapper).

---

## 6. DIE PLÄNE

### Plan A — relevante Übersetzungstabellen identifizieren (offline priorisieren)
Die aufgezeichneten `pagetable`-Zuordnungen enthalten mögliche PTE-ähnliche Seiten, doch deren Eigentümer und aktiver Root sind unbekannt. Vor einem Vorschlag für Schreibzugriffe oder Remapping müssen Tabellenmenge, Adressraum und Aktualisierungs-/Invalidierungspfad ermittelt werden.

```
Schritt 1 (offline): TTBR-Schreiber von 13.60 finden und anhand von Codeverweisen
                     und aufgezeichneten Bytes Eigentümer des aktiven Roots/der Tabelle nachweisen
Schritt 2: tatsächliche G6/Host-PA- und Mapper-IOMA-Pfade aus Code und Daten herleiten
Schritt 3: erst nach Nachweis dieser Fakten und eines unterstützten reversiblen Pfads
           prüfen, ob ein Hardware-Canary gerechtfertigt ist
```
Risikohinweis: TLB-Caching und sein Verhalten müssen anhand des Codes geklärt werden, bevor ein Live-Remapping erwogen wird. Ein Canary gilt nicht als sicher oder reversibel; zunächst muss ein Wiederherstellungspfad nachgewiesen werden.

### Plan B — Schlüssel-Orakel
Negativer Keyfind-Befund → in den gescannten Aufzeichnungen wurden keine passenden erweiterten AES-Schlüsselpläne gefunden; daraus geht nicht hervor, wo die Schlüssel gespeichert sind. Ein Crypto-Oracle-Pfad über die Mailbox ist eine separate Hypothese und bleibt gegenüber der Klärung der Speicherkarte nachrangig.

### Plan C — give_dmem-Injektion
`a53mm_give_direct_mem_to_mapper` direkt im Kernel aufrufen (die „Code-Injektion, die wir aufzurufen wissen“). Vollständig dekodiert, bei Bedarf baubar. Abkürzung zur Bridge, die die a53mm-Öffnungssperre umgeht.

---

## 7. FESTGEHALTENE ERKENNTNISSE (nicht erneut ermitteln)

1. dmap-Lesezugriffe: jeden Chunk mit Walk-Gate prüfen (MCE = Machine Check bei Lücken), nur exakte Größen verwenden.
2. Ein Payload pro Zyklus, nummeriert; der Tester verwendet die höchste Nummer; als ZIP MIT Quellen bereitstellen.
3. Kalte Lesezugriffe > Live-Catches. Keine timingabhängigen Payloads.
4. Nach jedem Payload mit Ressourcenfehler vollständig neu starten (fd-Lecks bleiben während des Boots bestehen).
5. Öffentliche Payloads verwenden ausschließlich nichtoffizielle Toolchains (`-UseSonyClang` = nur intern).
6. sdbgp als *Bug* wurde mit 12.40 beendet — als *genutzter Dienst* besteht es weiterhin; die Sperre liegt in der vorgelagerten Richtlinienebene, die Plan A/C umgeht.
7. Dokumentation auf Englisch in `/docs/`. Kernel-Offsets stehen in `src/kernel_offsets_1360.h`
   (nur zur Laufzeit verifizierte Werte — der alte ST-Cluster lag 32 MB daneben; am 2026-11-16 korrigiert).

---

## 8. AGENDA FÜR DIE NÄCHSTE SITZUNG

1. Den 13.60-Code und die aufgezeichneten Tabellen prüfen, um den aktiven Root und Tabellenbesitzer zu identifizieren.
2. Die Kandidaten-Lesezugriffe auf hohe Host-PAs und die Beziehung G6→Host-PA klären.
3. Schreibzugriffe/Canary-Ideen zurückstellen, bis Übersetzung und Wiederherstellungspfad nachgewiesen sind.
4. Crypto-Oracle- und Sicherheitsbefunde als getrennte Hypothesen behandeln, bis sie jeweils evidenzbasiert geprüft wurden.

---

## 9. UPDATE STRIKE 4 (a53_mmu0, Hardware 2026-11-17)

Nur lesender Recon-Lauf (Tester Axelv). Einzelheiten: `A53_MMU_UNLOCK_PLAN_EN.md §5`
und `TEST_LOG_13.60_EN.md §S6`.

**Kernaussage:** Ein nur lesender Hardwarelauf lieferte an der Kandidaten-Host-PA
`0x800000000` (numerisch ×16 der Referenz-LMA `0x80000000`) Bytes, die nicht nur aus FF bestanden; die direkte Kandidaten-PA lieferte ausschließlich FF. Damit ist bestätigt, dass die Kandidaten-Host-PA lesbar ist; ein A53-Alias oder eine Verschlüsselung ist **nicht** bewiesen. Geschwisteransichten (Root `0x88000000`, beide Ansichten, direkte Ansichten) = ausschließlich FF; Syshub-MMIO wurde bei allen getesteten mem_types verweigert; SRAM-Offsets von 1.00 lassen sich nicht auf 13.60 übertragen.

**Neue Referenzebene (Dokumente der nächtlichen Sitzung):**
- `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` — Adressraummodell
  (x86 PA / dmap / A53 G6 / A53 VA / Mapper-IOMA) und Tabelle zur Belegstärke
- `A53_KERNEL_INTERFACE_MAP_EN.md` — vollständiger Katalog der Kernel↔A53-Schnittstellen
  (SDBGP-Transport, a53mm-Mapper, Syshub/Secure-Mail, TMR, AUTHID, ZCN-BAR2-Doorbell)
- `A53_SECURITY_FINDINGS_EN.md` — Forschungsbefunde, die evidenzbasiert geprüft werden müssen,
  bevor Einstufungen zu Schweregrad oder Ausnutzbarkeit als belegt gelten
- `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` — keine AES-Schlüsselpläne gefunden;
  Identität und Transformation der hochentropischen Bereiche bleiben ungeklärt

**Überarbeitete nächste Schritte:**
1. Offline: mem_type-Enum aus den Handlern von `deci5s_sdbgp_context` aus 1.00 dekodieren
   → vollständige Auswahl der Debug-Fenster → Typ finden, der A53-MMIO (`0x03230000`)
   und G6-DRAM erreicht (der Hebel).
2. `a53_mmu1` erstellen = sichern → EINEN Routing-Eintrag ändern (vorgesehener Pfad) →
   mmu0-Dump erneut ausführen (Teile 2/5) → Differenz messen → wiederherstellen.
   Ziel: Dump über Debug.
3. Befund S-15 (ZCN-PASID-Bypass) als parallelen Schlüssel-/Flash-Pfad bewerten.
4. Testsitzungen serialisieren (die SRAM-Baseline änderte sich zwischen Aufzeichnungen;
   eine parallele Sitzung könnte den Konsolenzustand verändert haben).
