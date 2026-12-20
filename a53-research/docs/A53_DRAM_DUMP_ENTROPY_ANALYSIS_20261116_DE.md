# A53-DRAM-Dump-Satz — Inhaltsidentität und Entropie-/Schlüsselsuche

**Datum:** 2026-11-16 · **Aktualisiert:** 2026-11-17 (Überprüfung der Querverweise und Speicherbelege)
**Eingabe:** `E:\Download\Nouveau dossier\dump` (Lauf a53_pt1, 128 Dateien) + `a53-sram-full.bin`
**Werkzeuge:** `workbench/entropy_keyhunt/analyze_dumps.py`, `probe2.py`, `probe3.py`, `probe4.py` (Bericht in `workbench/entropy_keyhunt/report.txt`)
**Frage:** Was sind diese Daten, und sind Schlüssel in der Entropie verborgen?

---

## 1. Inventar (aufgezeichnetes Material)

| Bereich | PA-Basis | Aufgezeichnet | Inhaltsidentität |
|---|---|---|---|
| `pagetable` | 0x54000000 | 64 MB (fehlt der Chunk-Endteil 0x0-0x200000?) | A53-Mapper-Seitentabellen + Poison + Nullen |
| `pagetable2nd` | 0x58000000 | 174 MB (0x1400000-0xC000000; erste 20 MB fehlen) | Mischung: Nullen/Poison/PT-Seiten + **~60 MB hochentropischer Bereich** |
| `mmprivate` | 0x06800000 | 6,8 MB (0x200000-0x8080000) | Nullen + **Live-Controllerzähler** + ~2,7 MB hohe Entropie |
| `mmdriverparam` | 0x47f200000 | 320 KB | Blob mit 100 % hoher Entropie |
| `rings` | 0x7f800000 | 64 KB | im Wesentlichen leer (Leerlauf) |
| `iommummio` | 0xfdd88000 | 16 KB | nahezu leer (2 Werte) |
| `mmtrctail` | 0x0ba00000 | 16 KB | nahezu leer (1 Wert) |
| `a53-el3-region` | — | 160 KB | **byteidentischer CODE wie SRAM[0:160K]** (2 Laufzeitdatenbereiche unterscheiden sich: 0x16b18-0x16fff, 0x27258-0x27fff = 4752 B) |
| `a53-ctrl-*` (3 Dateien) | G6 0x88400000+ | 536 KB | **KEIN Mapper-Zustand — Live-Speicherzuordnungsdatensätze des Spielprozesses** |
| `a53-physmap/physavail.txt` | — | binär | u64-Paare (Basis, Ende) (siehe §5) |

## 2. Der hochentropische Bereich (~67 MB) — die „Entropie“-Frage

Gemessen (korrekte Skala 0–8): `pagetable2nd` 0x03400000-0x08600000 (PA 0x5b400000-0x61e00000, 60 MB),
`mmprivate` 0x600000-0x8080000 (PA 0x6e00000-0x7000000, 2,7 MB), `mmdriverparam` (320 KB):

- Entropie der ganzen Datei **H = 7.996-8.000** (256-Byte-Histogramm über 8 MB) — nahe an der Obergrenze für starke Verschlüsselung/Zufallsdaten.
- H je 1-KB-Block = 7.74-7.85 (echte Zufallsdaten, 1 KB ≈ 7.90±0.05 — nur geringe lokale Verzerrung).
- **Alle ausgerichteten 16-Byte-Blöcke sind eindeutig** (0 Duplikate in Chunk-Abschnitten mit 20 480 / 131 072 Blöcken).
- Keine Stride-Autokorrelation (s4/s8/s16/s64 ≈ 0.001-0.004) → keine PTEs und keine Look-ahead-Tabellen zur Dekompression.
- Keine Container-/Magic-Header (zlib/gzip/lz4/xz/zstd/oodle) in der Nähe der Bereichsanfänge.
- **Keine AES-128/256-Schlüsselpläne** — vollständiger Scan an jedem Offset, BEIDE Byte-Reihenfolgen (vorwärts + umgekehrte Speicherung), alle 128 Dateien + SRAM, exakte Prüfung der Schlüsselplan-Beziehungen. Bestätigt und erweitert den früheren negativen Befund von `aes_keyfind`.
- **Keine Wiederverwendung des Keystreams**: Deduplizierung ausgerichteter 16-Byte-Blöcke über Bereiche hinweg fand zwischen den hochentropischen Bereichen keine Wiederholungen (die 987 964 Wiederholungen liegen alle innerhalb der ctrl-Datensatztafeln — dieselben Datensätze sind über die 3 Controller gespiegelt).

**Fazit: In den gescannten Aufzeichnungen wurde weder ein erweiterter AES-128/256-Schlüsselplan noch ein wiederholter ausgerichteter Block gefunden.** Dadurch werden die hochentropischen Bereiche weder als Ciphertext klassifiziert noch wird bewiesen, dass Schlüssel nur in Hardware-Slots/Registern existieren; ebenso wenig werden Kompression mit anschließender Verschlüsselung, Zufallsfüllung oder andere Formate ausgeschlossen. Entropie und ein fehlender Container-Header können diese Fälle nicht unterscheiden.

## 3. Tatsächlicher Inhalt der einzelnen Bereiche

### 3.1 `pagetable` (PA 0x54000000)
Poison = Byte `0x12` (bestätigt: durchgehend 2 MB `0x12` bei Chunk 0x1800000). Echte PT-Seiten sind die Bereiche mit niedriger Entropie (s16-Autokorrelation 0.25-0.29, die 356 Seiten / 29 584 Einträge der Kampagne). Chunks 0x18-0x26 bestehen fast vollständig aus Poison; 0x2e-0x3c enthalten eine Mischung aus Nullen/PT.

### 3.2 `pagetable2nd` (PA 0x58000000)
- 0x1400000-0x3200000: Nullen + Poison + einige PT-Seiten.
- **0x3400000-0x8600000: der hochentropische Bereich mit 60 MB** (Werte über den gesamten u64-Bereich, Bit 0 exakt 50,0 %, <2^52 = 0 % — rein pseudorandom).
- 0x8800000-0x9000000: Poison/Nullen; 0x9200000-0xbe00000: weitere „m“-Chunks mit partiellen Duplikaten (gemischter Inhalt).

### 3.3 `mmprivate` (PA 0x06800000)
- 0x200000-0x600000: überwiegend Nullen + vereinzeltes Poison.
- Seiten im Bereich 0x400000 = **Live-Zähler**: 476/512 u64 sind null, 42 enthalten kleine Nichtnullwerte (0xd8, 0x4, 0xfff, 0xcc0...); Seite N unterscheidet sich von N+1 nur um ~447 B, wobei Slotwerte in Schritten von +0xc0/+0x20 fortschreiten → Ring mit Controllerdatensätzen/-zählern. *Dies ist ein Live-Zustand des A53, les- und beschreibbar.*
- 0x600000-0x8080000: hochentropischer Bereich (gleiches Profil wie §2).

### 3.4 `mmdriverparam` (PA 0x47f200000)
Ab Byte 0 durchgehend hohe Entropie (Anfang `ef6cf64a1e1cfd0b01ee612e...`, zufälliges Ende). 100 % eindeutige 16/512/4096-B-Blöcke. Kein bekannter Container-Header gefunden. **Inhaltsidentität und Transformation sind ungeklärt**: Diese Beobachtungen beweisen weder Verschlüsselung noch Scrubbing oder ein komprimiertes SRAM-Abbild. Auch die Verbindung zu einer A53-/ZCN-Konfigurationsklasse benötigt einen verifizierten Zeiger-/Ownership-Pfad und lässt sich nicht allein aus ähnlichem Namen oder ähnlicher Zuordnungsgröße ableiten.

### 3.5 `a53-el3-region`
Code ist identisch mit SRAM[0:160K] (gleiche Offsets) — der Code der A53-Kernfirmware, den wir bereits besitzen; nur zwei kleine Laufzeitdatenbereiche weichen von der älteren SRAM-Aufzeichnung ab (frische Zähler/Logs). **Kein neuer Codeinhalt.** Seine `bl`-Ziele reichen über das SRAM-Fenster hinaus (0x18145ec, 0x1871f58 ×40, 0x1877038 ×32, 0x41b09c ×54) → der SRAM-Kern ruft die größere nichtresidente Firmware auf (VA ungefähr Bereich 0x1871f58), die uns NICHT im Klartext vorliegt — vereinbar mit „Spezifikationstabelle liegt außerhalb des lesbaren Fensters“.

### 3.6 `a53-ctrl-*` — falsch benannt, tatsächlich wertvoll
Datensatztafeln, Stride **0x178** Byte/Datensatz, Felder: Namenszeichenfolge (+0x20), u32-ID (0xd409/0xd40e...), u32 0x20,
u64-Maske `0xffff000000000000`, u32 0x7a99, **zwei Kernel-VA `0xfffffd0f84403db0`, `0xfffffd0f84401490`**.
Namen: `CompositorShmPooledMem`, `SysCore.elf`, `mono local heap (je)`, `hermes-free-heap`, `__vm_gc_heap`,
`yoga heap`, `ScePsmResourceHeap`, `libSceGvMp4Parser.sprx`, `libSceRemotePlayClientIpc.sprx`,
`SceKernelTlsBlkApp20`, `stack guard`, `SUBSCRIPTIONS-FETCH-FROM-ENTITLEMENT`, `pscheckout`...
io_ctrl: 19,4 % der u64-Werte sind PA `0x8xxxxxxxxx` (Game-Budget-PAs). Erste u64-Werte: `0xf678000`, `0x1f1624000`,
KVA `0xfffffd0f84400468`.
Die Dateien enthalten strukturierte Tabellen mit Speicherzuordnungsdatensätzen, Spiel-/Modulnamen und Feldern, die wie Kernel-VA/PA aussehen; die drei Aufzeichnungen teilen Datensätze. Das stützt die Klassifizierung ihres *Inhalts* als Zuordnungsmetadaten und nicht als Controller-Instruktionen. Es beweist für sich genommen weder, welchem Prozess/Kontext jeder Datensatz gehört, noch dass die aufgeführten PAs aktive Mapper-Ziele sind oder diese Bytes die A53-Controller-DRAM-VA-Bereiche belegen.

## 4. `rings` / `iommummio` / `mmtrctail` — bei der Aufzeichnung im Leerlauf

- rings bei 0x7f800000: 6 nicht-nullwertige u64-Werte (`0xc0000000` ×4, `0xc0010000`, `0x40000001`) — Ring-Deskriptoren im Ruhezustand.
- iommummio: `0x1000` bei +0x18, `0x10` bei +0x2020. mmtrctail: `0x40000000` bei 0.

## 5. physmap / physavail dekodiert (x86-Seite, 13.60, dieser Boot)

- `physmap` (10 Paare): `[0x40000,0x6c000) [0x100000,0x60800000) [0x60c00000,0x64000000) [0x64829000,0x7a200000) [0x7f800000,0x7f9d0000) [0x474600000,0x47f300000) [0x880000000,0x894380000) [0x895040000,0x8e0000000) [0x8e2000000,0x8e3200000) [0x8f4000000,0x900000000)`
- `physavail` (6 Paare): `[0x40000,0x6c000) [0x100000,0x34c00000) [0x60c00000,0x64000000) [0x6482c000,0x7a200000) [0x7f800000,0x7f9d0000) [0x47f200000,0x47f2e8000)`
- **Jede von uns gedumpte A53-Zuordnung liegt innerhalb physmap**: MMPrivate 0x06800000, admincmdbuf 0x0a200000,
  MMTrcTail 0x0ba00000, pagetable 0x54000000, pagetable2nd 0x58000000, rings 0x7f800000,
  MMDriverParam 0x47f200000 ∈ [0x474600000,0x47f300000). Deshalb funktionierte `kernel_copyout` über 238 MB.
- Die niedrigen Kandidaten **0x88100000 / 0x88400000 fehlen in den Allokatorlisten**, aber der gemessene x86-dmap-Walk fand dafür vorhandene Identity-Einträge; Lesezugriffe lieferten ausschließlich `0xFF`. Listenzugehörigkeit und Seitentabellen-Präsenz sind unterschiedliche Sachverhalte; die Quelle der gelesenen Bytes bleibt unbekannt.
- Hinweis: physavail endet bei 0x34c00000, während physmap bis 0x60800000 reicht → 0x34c00000-0x60800000 ist abgebildet, aber reserviert (Kernel/HV/Scratch).
- Freier physavail-Abschnitt von `MMDriverParam`: [0x47f200000,0x47f2e8000) = genau die Umgebung des 320-KB-Blobs.

## 6. Antworten

1. **„Was ist das?“** — `pagetable`/`pagetable2nd` enthalten eine Mischung aus Poison, Nullen, PTE-ähnlichen Seiten und hochentropischen Bereichen; der aktive CPU-Übersetzungs-Root ist nicht identifiziert. `mmprivate` enthält spärliche controllerähnliche Zustände und hochentropische Bereiche. `mmdriverparam` bleibt unklassifiziert. `ctrl-*` enthalten Tabellen mit Zuordnungsdatensätzen; ihre Beziehung zu den A53-Controller-Ausführungsbereichen ist ungeklärt. `el3-region` überlappt das SRAM-Abbild.
2. **„Sind Schlüssel in der Entropie verborgen?“** — In diesen Scans wurden keine erweiterten Schlüsselpläne oder wiederholten ausgerichteten Blöcke gefunden. Dieser negative Befund identifiziert die hochentropischen Blobs nicht und belegt nicht, wo Schlüssel liegen.
3. Verbleibende Schlüsselpfade (aus Plan B der Kampagne + neuer Option + ZCN-DWARF-Analyse):
   - **Crypto-Oracle** über die dekodierte Mailbox (A53IO-Entschlüsselung 0x21 / Kraken 0x28 als Oracle).
   ZCN-Symbol-/Decompilierungsnotizen (§8) beschreiben mögliche Kryptografiekomponenten (Queues, AES-XTS, IDMA/ODMA und KMB-bezogene Namen). Sie belegen weder, dass die aufgezeichneten Bereiche diese Pipeline durchlaufen haben, noch dass Schlüssel niemals im Speicher auftreten können; dies als separate Hypothese behandeln.
   - **NEU — Aufzeichnung während der Nutzung**: Der Schlüsselplan könnte während einer aktiven Entschlüsselung vorübergehend im SRAM vorhanden sein.
     Payload-Entwurf: A53IO-Entschlüsselungsanfragen in einer Schleife mit einem Scratch-Buffer ausführen und anschließend sofort das SRAM-Kryptotreiberfenster per SDBGP dumpen (sowie die `0x229xxxx`-Globals, auf die der SRAM-Kern zugreift). Falls die Firmware pro Vorgang Schlüssel in einen Stack-/Heap-Schlüsselplan erweitert, könnte ein Burst-Dump ihn erfassen. Einen Payload-Slot wert.
   - **NEU — PASID-Bypass** (S-15, Hoch): Befehlsbit 26 der ZCN-Kryptoengine überschreibt das PASID-Feld, sodass Befehle mit Kernel-PASID die Kryptopipeline erreichen können. Zusammen mit dem Pfad zur KMB-Aufzählung (S-17) eröffnet dies einen Kanal zum Prüfen von Key-Slot-Inhalten über Angriffe mit gewähltem Klartext, ohne dass der AES-Schlüsselplan überhaupt im Speicher liegen muss. Siehe `A53_SECURITY_FINDINGS_EN.md` S-15/S-17.

## 7. Umsetzbare nächste Schritte

1. `a53-ctrl-*` in Kampagnendokumenten als **Spiel-Speicherzuordnungsdatensätze** neu kennzeichnen (sie sind die in der Kampagne fälschlich als „Kernel-Zeigertabellen (Mapper-Zustand)“ bezeichneten Dateien): Datensatz mit Stride 0x178 vollständig dekodieren (Name, ID, Größe, Maske, KVA×2) — es handelt sich um einen Live-Index dessen, was der Mapper abbildet.
2. Ring der mmprivate-Zähler bei PA 0x6c00000: zwei Aufzeichnungen im Abstand von 1 s vergleichen (zwei Payloads oder /data-Dumps), um die „tickenden“ Felder zu finden — Live-Heartbeat der Controller.
3. Experiment mit Aufzeichnung während der Nutzung (§6.3b) für den vorübergehenden Schlüsselplan.
4. Hochentropische Bereiche **unklassifiziert** lassen. Erneut mit dekodiertem Producer-/Consumer-Pfad, passendem Klartext oder validiertem Format prüfen; Entropie allein klärt die Kompressions-/Verschlüsselungsfrage nicht.
5. **NEU** — PASID-Bypass-Test (§8, S-15): ZCN-Befehle mit gesetztem Bit 26 + Kernel-PASID erstellen, um zu testen, ob die Kryptomaschine Befehle aus dem Kernel-Adressraum akzeptiert. Bei Bestätigung zugängliche KMB-Slots aufzählen (S-17-Pfad: Fehler bei unzulässigem Zugriff sind behebbar und ermöglichen das Prüfen der Slots nacheinander).
6. `mmdriverparam`-Zuordnung nur über eine verifizierte Adress- oder Aufruf-/Datenreferenzkette einer ZCN-`MMDriverParam`-Klasse zuordnen. Nicht annehmen, dass der Blob verschlüsselt ist oder der Klasse gehört.

## 8. ZCN-Kryptoengine — Architektur der Schlüsselspeicherung (2026-11-17)

DWARF-Symbolanalyse von `a53_dwarf` und Ghidra-Decompilierung liefern Kontext zu einer möglichen ZCN-Architektur.
Sie liefern keine vollständige Inhalts-zu-Pipeline-Kette für diese Host-seitigen Dumps:

### 8.1 Hardwarearchitektur

| Komponente | Detail |
|---|---|
| MMIO-Basis | 0x022E0000 (ZCN-Registerbereich) |
| Virtuelle Queues | 19 VQs (Befehlsübermittlungskanäle) |
| Kryptopipeline | AES-XTS (Festplattenverschlüsselung) + SHA-256 (Integrität, trotz „SHA-3“ in den Codenamen) + CMAC + ZLIB |
| DMA-Engines | IDMA (Eingabe) / ODMA (Ausgabe) — Schnittstellen identifiziert; CPU-Sichtbarkeit ist nicht für jeden Vorgang verifiziert |
| Schlüsselspeicher | **Key Material Blocks (KMBs)** — Hardware-Key-Slot-Schnittstelle vorhanden; Leseverhalten nicht vollständig geklärt |
| Klassenhierarchie | `A53::ZCN::ZcnDriver` → `A53::ZCN::ZcnVq` (je Queue) → PTDMA/IDMA/ODMA-Engines |

**Geltungsbereich:** Das Vorhandensein dieser Klassen/Funktionen zeigt nicht, dass `mmdriverparam`, der 60-MB-hochentropische Bereich oder der hochentropische `mmprivate`-Bereich deren Eingabe/Ausgabe ist. Die vorgeschlagenen Erklärungen zu Eigentümerschaft, Verschlüsselung und Schlüsselspeicherung bleiben Hypothesen, bis ein konkreter Laufzeit-Adress-/Datenflussbezug nachgewiesen ist.

### 8.2 Warum Schlüssel in den Dumps nicht auftauchen

1. **KMB-Schnittstellen existieren:** ZCN-Symbole und -Code zeigen KMB-bezogene Schnittstellen; diese Aufzeichnungen belegen jedoch weder das vollständige Leseverhalten der Slots noch die Schlüsselherkunft.
2. **Der Kryptodatenpfad ist diesen Blobs nicht zugeordnet:** IDMA-/Krypto-/ODMA-Schnittstellen existieren, aber der hochentropische 67-MB-Bereich wurde nicht als deren Ausgabe identifiziert.
3. **Im gescannten Bytebereich keine Schlüsselpläne gefunden:** Der Scan fand keine passenden AES-Schlüsselpläne; dies beweist nicht, dass die Erweiterung ausschließlich in Hardware erfolgt, und schließt vorübergehende/nicht aufgezeichnete Zustände nicht aus.
4. **Zeitpunkt der Aufzeichnung liefert nur begrenzte Aussagen:** Snapshots belegen weder einen vorübergehenden Zustand während aktiver Vorgänge noch, ob ein solcher Zustand gelöscht wurde.

### 8.3 Sicherheitsfolgen für den Dump-Satz

- Der Blob `mmdriverparam` und hochentropische Bereiche sind unklassifiziert; es gibt keinen verifizierten Adress-/Datenflussbezug zu den ZCN-Klassen und keinen Nachweis einer AES-XTS-Verschlüsselung.
- **Befund S-18 (Informativ):** Die Firmware verwendet intern SHA-256, obwohl Namenskonventionen im Quellcode auf „SHA-3“ verweisen — dadurch sinkt die theoretische Sicherheit gegenüber Kollisionsangriffen von 256 auf 128 Bit.

### 8.4 Querverweise

| Dokument | Relevanz |
|---|---|
| `A53_SECURITY_FINDINGS_EN.md` | S-15 (PASID-Bypass), S-16 (ReqID auf null gesetzt), S-17 (KMB-Aufzählung), S-18 (SHA-256) |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` §11 | IOC-Subsystem, NVMe-Register, AUTHID-Sperren |
| `A53_KERNEL_INTERFACE_MAP_EN.md` §3-4 | SDBGP- und a53mm-Transport zum Erfassen dieser Dumps |
| `A53_CROSSREF_EVIDENCE.md` §19 | Funktionskatalog der ZCN-Kryptoengine (durch DWARF bestätigte Namen) |

---
*Skripte: `workbench/entropy_keyhunt/` (`analyze_dumps.py` = Klassifikator + Scans, `probe2-4.py` = Detailanalysen).*
*Hinweis: Die erste Entropiekarte in 4-KB-Schritten in `analyze_dumps.py` verwendete eine Normalisierung (`×8/log2(4096)`), die die Entropie um 33 % unterschätzt; ihre Klasse „m“ entspricht real H ≥ 7.5. Die hier zitierten Werte sind korrigiert.*
*Über alle Analysen hinweg sind 18 Sicherheitsbefunde dokumentiert — den vollständigen Katalog enthält `A53_SECURITY_FINDINGS_EN.md`.*
*Ungefähr 140 Firmwarefunktionen wurden über Ghidra-DWARF-Querverweise benannt — die vollständige Liste steht in `A53_CROSSREF_EVIDENCE.md`.*
