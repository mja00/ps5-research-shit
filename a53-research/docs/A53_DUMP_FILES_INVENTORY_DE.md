# PS5 A53 Secure-Coprozessor — Inventar der Dump-Dateien

**Datum**: 2026-11-17  
**Firmware**: 13.60  
**Ziel**: Sicherer PS5-Aeolia-Coprozessor (A53)  
**Dump-Verzeichnis**: `E:\Download\Nouveau dossier\dump`  
**Dateien insgesamt**: 130  
**Gesamtgröße**: 239,39 MB

---

## 1. Zusammenfassung

Dieses Dokument inventarisiert 130 Binärdateien, die über das SDBGP-Debugprotokoll aus dem Speicher des sicheren PS5-Cortex-A53-Koprozessors erfasst wurden. Die Dateien enthalten rohe Speicherbereiche — keine Firmware-Binärdateien im herkömmlichen Sinn — und wurden über `kernel_copyout` aus dem FreeBSD-Direct-Map-Adressraum (dmap) bezogen, der durch die A53-IOMMU-Seitentabelleninfrastruktur übersetzt wird.

Der Dump-Satz umfasst:

- **62 MB** IOMMU-Seitentabelleneinträge (primärer Satz)
- **170 MB** sekundäre Seitentabellenzuordnungen, einschließlich eines etwa 60 MB großen hochentropischen Bereichs mit ungeklärter Identität
- **6,3 MB** MMC-private Controllerbereiche (Live-Zustand)
- **524 KB** Controller-DRAM-Datensätze (Speicherkarte des laufenden Spiels)
- **160 KB** EL3-Firmwarecode (einzige ausführbare Datei im Satz)
- **320 KB** hochentropische `mmdriverparam`-Zuordnung mit ungeklärter Identität
- **64 KB** DMA-Ringbuffer-Deskriptoren
- **16 KB** IOMMU-MMIO-Registerbereich
- **16 KB** MMC-Trace-Tail-Zeiger
- **256 Byte** physisches Speicherlayout auf der x86-Seite

Zusammen liefern diese Dateien den umfassendsten jemals von einer Produktions-PS5 mit Firmware 13.60 erfassten Einblick in den Laufzeitspeicherzustand des A53.

---

## 2. Capture-Methode

### 2.1 Protokoll

Alle Aufzeichnungen wurden über die **SDBGP**-Schnittstelle (System Debug Protocol) erstellt, die auf der x86-Seite (FreeBSD) der PS5 über `/dev/mp4/dump` verfügbar ist. Das Protokoll ermöglicht dem x86-Kernel, Leseanfragen an vom A53 verwaltete Speicherbereiche zu senden.

### 2.2 Übersetzungskette

```
x86 kernel_copyout(dmap_va)
       |
       v
  FreeBSD dmap: VA = 0xFFFFFE0000000000 + PA
       |
       v
  Host Physical Address (PA)
       |
       v
  A53 IOMMU translates G6 VA -> Host PA
       |
       v
  A53 controller memory (the actual data)
```

Die x86-Seite sieht A53-Speicherbereiche als physische Host-Adressen innerhalb ihrer `physmap`-Bereiche. Das Primitiv `kernel_copyout` kopiert Daten von diesen PAs über das virtuelle Fenster der FreeBSD-Direct-Map.

### 2.3 Namenskonvention

Dateien folgen diesem Muster:

```
a53-pt-<region_name>-<hex_offset>.bin    -- Page-table-dumped region chunks
a53-ctrl-<controller_name>.bin           -- Controller DRAM records
a53-el3-region.bin                       -- EL3 firmware SRAM
a53-phys*.txt                            -- x86-side physical memory layout
```

Das Präfix `pt-` kennzeichnet Bereiche, die beim IOMMU-Seitentabellen-Walk identifiziert wurden. Der hexadezimale Offset ist der Byte-Offset ab der PA-Basis des Bereichs. Jeder Chunk ist normalerweise 2 MB (0x200000 Byte) groß, außer kürzere End-Chunks.

---

## 3. Vollständiges Dateiinventar

### 3.1 Zusammenfassung nach Kategorie

| Kategorie | Präfix | Dateien | Größe | PA-Basis | Inhaltstyp |
|---|---|---:|---:|---:|---|
| Seitentabellen (primär) | `a53-pt-pagetable-` | 31 | 62,00 MB | 0x54000000 | IOMMU-PTEs + Poison + Nullen |
| Seitentabellen (sekundär) | `a53-pt-pagetable2nd-` | 85 | 170,00 MB | 0x58000000 | PTE-/Poison-/Nullbereiche plus ~60 MB hochentropischer Bereich, Identität ungeklärt |
| MMC-Privatspeicher | `a53-pt-mmprivate-` | 4 | 6,31 MB | 0x06800000 | Zähler/strukturierte Bytes plus hochentropischer Bereich, Identität ungeklärt |
| Controller-DRAM | `a53-ctrl-*` | 3 | 0,51 MB | G6 0x88400000+ | Live-Speicherzuordnungsdatensätze des Spiels |
| `mmdriverparam`-Zuordnung | `a53-pt-mmdriverparam-` | 1 | 0,31 MB | 0x47F200000 | Hohe Entropie; Inhaltsidentität/Transformation ungeklärt |
| EL3-Firmware | `a53-el3-region` | 1 | 0,16 MB | SRAM | Ausführbarer ARM64-Code |
| DMA-Ringbuffer | `a53-pt-rings-` | 1 | 0,06 MB | 0x7F800000 | Befehls-/Antwort-Ringdeskriptoren |
| IOMMU-MMIO | `a53-pt-iommummio-` | 1 | 0,02 MB | 0xFDD88000 | Hardware-Registerbereich |
| MMC-Trace-Tail | `a53-pt-mmtrctail-` | 1 | 0,02 MB | 0x0BA00000 | Zeiger auf Tracebuffer |
| Physische Karte (x86) | `a53-physmap` | 1 | 160 B | n/a | Host-physmap-Bereiche |
| Verfügbarer physischer Speicher (x86) | `a53-physavail` | 1 | 96 B | n/a | Freie Host-Speicherbereiche |
| **Gesamt** | | **130** | **239,39 MB** | | |

### 3.2 Vollständige Dateiliste

#### Seitentabellen — primärer Satz (31 Dateien, 62 MB)

| # | Dateiname | Offset | Größe | PA-Bereich |
|---|---|---|---|---|
| 1 | `a53-pt-pagetable-00000000.bin` | 0x0000000 | 2 MB | 0x54000000-0x541FFFFF |
| 2 | `a53-pt-pagetable-00200000.bin` | 0x0200000 | 2 MB | 0x54200000-0x543FFFFF |
| 3 | `a53-pt-pagetable-00400000.bin` | 0x0400000 | 2 MB | 0x54400000-0x545FFFFF |
| 4 | `a53-pt-pagetable-00600000.bin` | 0x0600000 | 2 MB | 0x54600000-0x547FFFFF |
| 5 | `a53-pt-pagetable-00800000.bin` | 0x0800000 | 2 MB | 0x54800000-0x549FFFFF |
| 6 | `a53-pt-pagetable-00a00000.bin` | 0x0A00000 | 2 MB | 0x54A00000-0x54BFFFFF |
| 7 | `a53-pt-pagetable-00c00000.bin` | 0x0C00000 | 2 MB | 0x54C00000-0x54DFFFFF |
| 8 | `a53-pt-pagetable-00e00000.bin` | 0x0E00000 | 2 MB | 0x54E00000-0x54FFFFFF |
| 9 | `a53-pt-pagetable-01000000.bin` | 0x1000000 | 2 MB | 0x55000000-0x551FFFFF |
| 10 | `a53-pt-pagetable-01200000.bin` | 0x1200000 | 2 MB | 0x55200000-0x553FFFFF |
| 11 | `a53-pt-pagetable-01400000.bin` | 0x1400000 | 2 MB | 0x55400000-0x555FFFFF |
| 12 | `a53-pt-pagetable-01600000.bin` | 0x1600000 | 2 MB | 0x55600000-0x557FFFFF |
| 13 | `a53-pt-pagetable-01800000.bin` | 0x1800000 | 2 MB | 0x55800000-0x559FFFFF |
| 14 | `a53-pt-pagetable-01a00000.bin` | 0x1A00000 | 2 MB | 0x55A00000-0x55BFFFFF |
| 15 | `a53-pt-pagetable-01c00000.bin` | 0x1C00000 | 2 MB | 0x55C00000-0x55DFFFFF |
| 16 | `a53-pt-pagetable-01e00000.bin` | 0x1E00000 | 2 MB | 0x55E00000-0x55FFFFFF |
| 17 | `a53-pt-pagetable-02000000.bin` | 0x2000000 | 2 MB | 0x56000000-0x561FFFFF |
| 18 | `a53-pt-pagetable-02200000.bin` | 0x2200000 | 2 MB | 0x56200000-0x563FFFFF |
| 19 | `a53-pt-pagetable-02400000.bin` | 0x2400000 | 2 MB | 0x56400000-0x565FFFFF |
| 20 | `a53-pt-pagetable-02600000.bin` | 0x2600000 | 2 MB | 0x56600000-0x567FFFFF |
| 21 | `a53-pt-pagetable-02800000.bin` | 0x2800000 | 2 MB | 0x56800000-0x569FFFFF |
| 22 | `a53-pt-pagetable-02a00000.bin` | 0x2A00000 | 2 MB | 0x56A00000-0x56BFFFFF |
| 23 | `a53-pt-pagetable-02c00000.bin` | 0x2C00000 | 2 MB | 0x56C00000-0x56DFFFFF |
| 24 | `a53-pt-pagetable-02e00000.bin` | 0x2E00000 | 2 MB | 0x56E00000-0x56FFFFFF |
| 25 | `a53-pt-pagetable-03000000.bin` | 0x3000000 | 2 MB | 0x57000000-0x571FFFFF |
| 26 | `a53-pt-pagetable-03200000.bin` | 0x3200000 | 2 MB | 0x57200000-0x573FFFFF |
| 27 | `a53-pt-pagetable-03400000.bin` | 0x3400000 | 2 MB | 0x57400000-0x575FFFFF |
| 28 | `a53-pt-pagetable-03600000.bin` | 0x3600000 | 2 MB | 0x57600000-0x577FFFFF |
| 29 | `a53-pt-pagetable-03800000.bin` | 0x3800000 | 2 MB | 0x57800000-0x579FFFFF |
| 30 | `a53-pt-pagetable-03a00000.bin` | 0x3A00000 | 2 MB | 0x57A00000-0x57BFFFFF |
| 31 | `a53-pt-pagetable-03c00000.bin` | 0x3C00000 | 2 MB | 0x57C00000-0x57DFFFFF |

**Abdeckung**: Durchgehend, 0x54000000-0x57DFFFFF (62 MB). Keine Lücken.

#### Seitentabellen — sekundärer Satz (85 Dateien, 170 MB)

| # | Dateiname | Offset | Größe | PA-Bereich |
|---|---|---|---|---|
| 1 | `a53-pt-pagetable2nd-01400000.bin` | 0x1400000 | 2 MB | 0x59400000-0x595FFFFF |
| 2 | `a53-pt-pagetable2nd-01600000.bin` | 0x1600000 | 2 MB | 0x59600000-0x597FFFFF |
| 3 | `a53-pt-pagetable2nd-01800000.bin` | 0x1800000 | 2 MB | 0x59800000-0x599FFFFF |
| 4 | `a53-pt-pagetable2nd-01a00000.bin` | 0x1A00000 | 2 MB | 0x59A00000-0x59BFFFFF |
| 5 | `a53-pt-pagetable2nd-01c00000.bin` | 0x1C00000 | 2 MB | 0x59C00000-0x59DFFFFF |
| 6 | `a53-pt-pagetable2nd-01e00000.bin` | 0x1E00000 | 2 MB | 0x59E00000-0x59FFFFFF |
| 7 | `a53-pt-pagetable2nd-02000000.bin` | 0x2000000 | 2 MB | 0x5A000000-0x5A1FFFFF |
| 8 | `a53-pt-pagetable2nd-02200000.bin` | 0x2200000 | 2 MB | 0x5A200000-0x5A3FFFFF |
| 9 | `a53-pt-pagetable2nd-02400000.bin` | 0x2400000 | 2 MB | 0x5A400000-0x5A5FFFFF |
| 10 | `a53-pt-pagetable2nd-02600000.bin` | 0x2600000 | 2 MB | 0x5A600000-0x5A7FFFFF |
| 11 | `a53-pt-pagetable2nd-02800000.bin` | 0x2800000 | 2 MB | 0x5A800000-0x5A9FFFFF |
| 12 | `a53-pt-pagetable2nd-02a00000.bin` | 0x2A00000 | 2 MB | 0x5AA00000-0x5ABFFFFF |
| 13 | `a53-pt-pagetable2nd-02c00000.bin` | 0x2C00000 | 2 MB | 0x5AC00000-0x5ADFFFFF |
| 14 | `a53-pt-pagetable2nd-02e00000.bin` | 0x2E00000 | 2 MB | 0x5AE00000-0x5AFFFFFF |
| 15 | `a53-pt-pagetable2nd-03000000.bin` | 0x3000000 | 2 MB | 0x5B000000-0x5B1FFFFF |
| -- | *(Lücke: Offset 0x3200000 fehlt)* | 0x3200000 | -- | 0x5B200000-0x5B3FFFFF |
| 16 | `a53-pt-pagetable2nd-03400000.bin` | 0x3400000 | 2 MB | 0x5B400000-0x5B5FFFFF |
| 17 | `a53-pt-pagetable2nd-03600000.bin` | 0x3600000 | 2 MB | 0x5B600000-0x5B7FFFFF |
| 18 | `a53-pt-pagetable2nd-03800000.bin` | 0x3800000 | 2 MB | 0x5B800000-0x5B9FFFFF |
| 19 | `a53-pt-pagetable2nd-03a00000.bin` | 0x3A00000 | 2 MB | 0x5BA00000-0x5BBFFFFF |
| 20 | `a53-pt-pagetable2nd-03c00000.bin` | 0x3C00000 | 2 MB | 0x5BC00000-0x5BDFFFFF |
| 21 | `a53-pt-pagetable2nd-03e00000.bin` | 0x3E00000 | 2 MB | 0x5BE00000-0x5BFFFFFF |
| 22-85 | `a53-pt-pagetable2nd-04000000.bin` bis `a53-pt-pagetable2nd-0be00000.bin` | 0x4000000-0xBE00000 | je 2 MB | 0x5C000000-0x63FFFFFF |

**Abdeckung**: 0x59400000-0x63FFFFFF (170 MB von insgesamt 192 MB erfasst).  
**Lücken**: Erste 20 MB fehlen (Offsets 0x0000000-0x13FFFFF), außerdem eine 2-MB-Lücke bei Offset 0x3200000.

#### MMC-Privatspeicher (4 Dateien, 6,31 MB)

| # | Dateiname | Offset | Größe | PA-Bereich |
|---|---|---|---|---|
| 1 | `a53-pt-mmprivate-00200000.bin` | 0x200000 | 2 MB | 0x06A00000-0x06BFFFFF |
| 2 | `a53-pt-mmprivate-00400000.bin` | 0x400000 | 2 MB | 0x06C00000-0x06DFFFFF |
| 3 | `a53-pt-mmprivate-00600000.bin` | 0x600000 | 2 MB | 0x06E00000-0x06FFFFFF |
| 4 | `a53-pt-mmprivate-00800000.bin` | 0x800000 | 320 KB | 0x07000000-0x0704FFFF |

**Abdeckung**: 0x06A00000-0x0704FFFF (6,31 MB). Die ersten 2 MB fehlen (Offset 0x0-0x1FFFFF).

#### Controller-DRAM-Datensätze (3 Dateien, 524 KB)

| # | Dateiname | Größe |
|---|---|---|
| 1 | `a53-ctrl-ctrl_dram_text.bin` | 140 KB |
| 2 | `a53-ctrl-io_ctrl_dram_text.bin` | 284 KB |
| 3 | `a53-ctrl-mm_ctrl_dram_text.bin` | 100 KB |

**Adressraum**: G6-Basis 0x88400000+. Dies sind virtuelle Adressen im A53-G6-(Gast-)Adressraum, keine Host-PAs.

#### Einzeldateien

| # | Dateiname | Größe | PA |
|---|---|---|---|
| 1 | `a53-pt-mmdriverparam-00000000.bin` | 320 KB | 0x47F200000 |
| 2 | `a53-el3-region.bin` | 160 KB | SRAM (lokal) |
| 3 | `a53-pt-rings-00000000.bin` | 64 KB | 0x7F800000 |
| 4 | `a53-pt-iommummio-00000000.bin` | 16 KB | 0xFDD88000 |
| 5 | `a53-pt-mmtrctail-00000000.bin` | 16 KB | 0x0BA00000 |
| 6 | `a53-physmap.txt` | 160 B | n/a (x86-Seite) |
| 7 | `a53-physavail.txt` | 96 B | n/a (x86-Seite) |

---

## 4. Detaillierte Analyse der Bereiche

### 4.1 IOMMU-Seitentabellen — primärer Satz (`a53-pt-pagetable-*`)

**Dateien**: 31 Chunks, 62 MB  
**PA-Bereich**: 0x54000000-0x57DFFFFF  
**Entropie**: Gemischt — niedrig (Nullen/Poison) und mittel (gültige PTEs)

#### Was ist das?

Der primäre Satz von A53-IOMMU-Seitentabelleneinträgen. Die IOMMU (von AMD/Sony als „Syshub“ bezeichnet) ist die Adressübersetzungsschicht, die G6-virtuelle Adressen (Sicht des A53 auf den Speicher) physischen Host-Adressen (Ort der Daten im DRAM) zuordnet. Diese 62 MB enthalten die vollständige Infrastruktur der Übersetzungstabellen für den primären Adressraum.

#### Aufschlüsselung des Inhalts

Der 62-MB-Bereich enthält eine Mischung aus drei Inhaltstypen:

| Inhaltstyp | Bytewert | Bedeutung |
|---|---|---|
| Gültige PTE-Einträge | Strukturierte u64 | Echte Seitentabellenübersetzungen (G6 VA -> Host PA) |
| Poison-Bytes | wiederholtes 0x12 | Freigegebene/deallozierte Seiten (Poison-Marker des Slab-Allokators) |
| Nullbytes | 0x00 | Nicht verwendete/nicht allozierte Seitentabellen-Slots |

Eine frühere Kampagnenanalyse identifizierte **356 Seiten** mit **29 584 gültigen PTE-Einträgen** über die gesamten 62 MB. Der Rest besteht aus Poison (freigegebene Seiten) und Nullen (nie alloziert).

#### Sicherheitsrelevanz

Diese PTEs legen fest, auf welchen Host-Speicher der A53 zugreifen kann. Die Rekonstruktion der vollständigen Übersetzungskarte aus diesen Einträgen zeigt:
- jede Host-PA, die der A53 berühren darf
- die Rechtebits jeder Abbildung (Lesen/Schreiben/Ausführen)
- welche G6-virtuellen Bereiche aktiv bzw. freigegeben sind
- die Speicher-Isolationsgrenze zwischen A53 und x86

#### Verwendung im Bounty-Bericht

Entscheidend für den Nachweis des Umfangs des A53-Speicherzugriffs und zur Ermittlung, ob sicherheitskritische Host-Bereiche über IOMMU-Abbildungen erreichbar sind.

---

### 4.2 IOMMU-Seitentabellen — sekundärer Satz (`a53-pt-pagetable2nd-*`)

**Dateien**: 85 Chunks, 170 MB  
**PA-Bereich**: 0x58000000-0x63FFFFFF (Gesamtbereich 192 MB, 20 MB + 2 MB nicht erfasst)  
**Entropie**: Gemischt — Nullen/Poison/PTE-ähnliche Einträge im unteren Bereich, **nahezu maximale Entropie (H=7.996-8.000) in einem ~60-MB-Abschnitt unbekannter Identität**

#### Was ist das?

Der sekundäre Seitentabellensatz belegt den PA-Bereich direkt oberhalb des primären Satzes. Der untere Teil (Offsets 0x1400000-0x3200000) enthält PTE-ähnliche Daten; ein großer zusammenhängender Block (Offsets ~0x3400000-0x8600000, ungefähr 60 MB) hat hohe Entropie, aber Inhalt und Producer sind ungeklärt. Derzeit gibt es keinen Beleg, der ihn als AES-XTS-Ausgabe oder Seitendaten identifiziert.

#### Inhaltsbereiche

| Offsetbereich | PA-Bereich | Inhalt | Entropie |
|---|---|---|---|
| 0x0000000-0x13FFFFF | 0x58000000-0x593FFFFF | **Nicht erfasst** (erste 20 MB) | Unbekannt |
| 0x1400000-0x31FFFFF | 0x59400000-0x5B1FFFFF | PTEs + Poison + Nullen | Niedrig–mittel |
| 0x3200000-0x33FFFFF | 0x5B200000-0x5B3FFFFF | **Lücke** (nicht erfasst) | Unbekannt |
| 0x3400000-0x85FFFFF | 0x5B400000-0x603FFFFF | **Unklassifizierter hochentropischer Bereich (~60 MB)** | H = 7.996-8.000 |
| 0x8600000-0xBFFFFFF | 0x60400000-0x63FFFFFF | Gemischte PTE-ähnliche/Poison-/hochentropische Daten | Variabel |

#### Der hochentropische Bereich (Identität ungeklärt)

Der 60-MB-Abschnitt hat eine Shannon-Entropie von 7.996-8.000 Bit/Byte und liegt damit nahe am Maximum für bytegleichverteilte Daten. Entropie unterscheidet nicht zwischen Verschlüsselung, komprimierten und anschließend verschlüsselten Daten, Zufalls-/nicht initialisierten Inhalten oder anderen Quellen. Keine verifizierte Adresse oder Datenflussverknüpfung ordnet ihn der ZCN-AES-XTS-Pipeline oder dem IOC-Pfad zu.

Wichtige Merkmale:
- **Im dokumentierten Scan wurden keine passenden AES-Schlüsselpläne gefunden**; daraus geht nicht hervor, wo Schlüssel liegen.
- **Es wurden keine Header oder Magic-Bytes gefunden**; dies belegt keinen Ciphertext.
- Solange Abschnitt, Format und Transformation nicht identifiziert sind, kann kein Entschlüsselungspfad vorgeschrieben werden.

#### Sicherheitsrelevanz

Die Belege weisen nur einen erfassten hochentropischen Bereich nach. Sie beweisen weder verschlüsselte Storage-I/O noch hardwaregebundene Schlüssel oder eine Beziehung zu FPKG-/Spieldaten.

#### Verwendung im Bounty-Bericht

Dokumentiert gemessene Dump-Bereiche und Entropie; Inhaltsidentität, Krypto-Zuordnung und Aussagen zur Schlüsselspeicherung bleiben ungeklärt.

---

### 4.3 Private MMC-Controllerbereiche (`a53-pt-mmprivate-*`)

**Dateien**: 4 Chunks, 6,31 MB  
**PA-Bereich**: 0x06A00000-0x0704FFFF (erste 2 MB ab 0x06800000 nicht erfasst)  
**Entropie**: Gemischt — Nullen/Poison, Live-Zähler, dann ein hochentropischer Abschnitt unbekannter Identität

#### Was ist das?

Die Dump-Bezeichnung legt privaten MMC-Speicher nahe, aber Capture-Herkunft und Eigentümerschaft sind vom Inhalt getrennt zu behandeln. Der Bereich enthält strukturierte zählerähnliche Bytes und einen hochentropischen Abschnitt, dessen Producer und Identität ungeklärt sind.

#### Inhaltsbereiche

| Offsetbereich | PA-Bereich | Inhalt | Beschreibung |
|---|---|---|---|
| 0x200000-0x3FFFFF | 0x06A00000-0x06BFFFFF | Nullen + Poison | Freigegebene/unbenutzte Controllerseiten |
| 0x400000-0x400FFF | 0x06C00000-0x06C00FFF | **Live-Controllerzähler** | 42 nicht-nullwertige u64-Werte in einem 512-Einträge-Array |
| 0x400000-0x5FFFFF | 0x06C00000-0x06DFFFFF | Gemischte Nullen + Zählerbereich | Aktiver Controller-Datensatzring |
| 0x600000-0x84FFFF | 0x06E00000-0x0704FFFF | **Hochentropischer Bereich (~2,7 MB; unklassifiziert)** | H ≈ 8; Producer ungeklärt |

#### Live-Controllerzähler

Bei Offset 0x400000 (PA 0x06C00000) erfasste der Dump ein Array mit 512 u64-Werten:
- **476 Einträge**: null (inaktive/unbenutzte Slots)
- **42 Einträge**: nicht-nullwertig, mit Stride-Mustern **+0xC0** und **+0x20**
- Dies ist ein **aktiver Ring von Controllerdatensätzen** — Live-Betriebszustand des A53

Dieser Speicher ist von der x86-Seite sowohl **lesbar als auch beschreibbar** und könnte daher ein Ansatzpunkt sein, um das Verhalten des A53-Controllers zu überwachen oder zu beeinflussen.

#### Sicherheitsrelevanz

Die beschreibbaren Live-Zähler bilden eine Lese-/Schreibschnittstelle zu erfasstem Zustand. Der hochentropische Abschnitt von 2,7 MB ist unklassifiziert; es ist nicht belegt, dass er Controllerzustand oder ZCN-AES-XTS-Ausgabe enthält.

#### Verwendung im Bounty-Bericht

Dokumentiert einen Live-Lese-/Schreibkanal zum Controllerzustand des A53 mit Betriebszählern, die zur Aktivitätskorrelation überwacht und möglicherweise zur Zustandsprüfung manipuliert werden können.

---

### 4.4 Controller-DRAM-Datensätze (`a53-ctrl-*`)

**Dateien**: 3 Dateien, insgesamt 524 KB  
**Adressraum**: virtuelle G6-Basis 0x88400000+  
**Entropie**: Niedrig–mittel (strukturierte Datensätze mit ASCII-Zeichenfolgen)

#### Was ist das?

Diese drei Dateien enthalten die **Live-Sicht der A53-Controller auf die Speicherkarte des laufenden Spiels**. Trotz der ursprünglichen Bezeichnung, die „Mapper-Zustand“ nahelegt, handelt es sich tatsächlich um Datensatztafeln der drei A53-Controller, die alle Speicherbereiche aufführen, die der aktuelle Spielprozess über das A53-Subsystem abgebildet hat.

#### Dateidetails

| Datei | Größe | Controller |
|---|---|---|
| `a53-ctrl-ctrl_dram_text.bin` | 140 KB | Hauptcontroller |
| `a53-ctrl-io_ctrl_dram_text.bin` | 284 KB | I/O-Controller |
| `a53-ctrl-mm_ctrl_dram_text.bin` | 100 KB | Speicherverwaltungscontroller |

#### Datensatzstruktur

Jeder Datensatz verwendet einen **Stride von 0x178 Byte** und enthält:

| Feld-Offset | Typ | Inhalt | Beispiel |
|---|---|---|---|
| +0x00 | u32 | Datensatz-ID | 0xD409, 0xD40E |
| +0x20 | char[] | Zeichenfolge mit Bereichsnamen | „CompositorShmPooledMem“, „SysCore.elf“, „mono local heap“ |
| +0x40 | u64 | Maske | 0xFFFF000000000000 |
| +0x48 | u64 | Kernel-VA #1 | 0xFFFFfd0f84403db0 |
| +0x50 | u64 | Kernel-VA #2 | (variabel) |
| verschieden | u64 | Game-Budget-PAs | Bereich 0x8xxxxxxxxx |

Etwa **19,4 % der u64-Werte** in diesen Dateien sind physische Game-Budget-Adressen im Bereich 0x8xxxxxxxxx.

#### Duplikate zwischen Controllern

Alle drei Controller teilen **denselben Datensatzsatz** — dieselben benannten Bereiche erscheinen in allen drei Dateien. Dies bestätigt, dass die drei A53-Controller eine einheitliche Sicht auf das Speicherlayout des Spiels haben.

#### Sicherheitsrelevanz

Legt die interne Sicht des A53 auf die Speicherkarte eines laufenden Spiels offen, einschließlich benannter Bereichskennungen (CompositorShmPooledMem, SysCore.elf usw.), virtueller Kernel-Adressen und physischer Game-Budget-Adressen.

#### Verwendung im Bounty-Bericht

Entscheidend zur Korrelation von FPKG-entschlüsselten Buffer-Positionen, zur gezielten Auswahl bestimmter Mapper-Lesezugriffe und zum Verständnis, was der Spielprozess über das A53-Subsystem abgebildet hat.

---

### 4.5 `mmdriverparam`-Zuordnung (`a53-pt-mmdriverparam-*`; Inhalt unklassifiziert)

**Datei**: 1 Datei, 320 KB  
**PA**: 0x47F200000  
**Entropie**: H ~ 8.000 (ab Byte 0 hohe Entropie; Klassifikation ungeklärt)

#### Was ist das?

Der Name `mmdriverparam` und die DWARF-Klasse `A53::ZCN::MMDriverParam` sind suggestiv, aber kein verifizierter Zeiger oder Datenfluss identifiziert diesen Capture als Instanz dieser Klasse oder als ZCN-Konfiguration. Die ZCN-Firmware stellt AES-XTS-bezogene Schnittstellen bereit; deren Beziehung zu sämtlicher A53-Storage-I/O ist hier nicht belegt.

#### Inhalt

Die Datei weist **ab Byte 0 hohe Entropie** auf. Es wurden kein Standardheader und keine erkennbare Klartextstruktur gefunden; Verschlüsselung, Kompression, Zufallsfüllung und andere Deutungen bleiben ungeklärt.

Das Fehlen eines Standardheaders oder einer erkennbaren Struktur belegt keine monolithische Verschlüsselung; Kompression, Zufallsfüllung und andere Formate bleiben möglich.

#### Sicherheitsrelevanz

Falls diese Zuordnung später mit der Klasse `MMDriverParam` verknüpft werden kann, könnte sie Treiberparameter beschreiben; Inhalt und Zusammenhang mit einer Verschlüsselungsrichtlinie sind derzeit nicht belegt.

#### Anforderungen an eine Entschlüsselung

Für diesen unklassifizierten Bereich ist keine Entschlüsselungsmethode belegt. KMB-bezogene Schnittstellen existieren in der Firmware; dies zeigt jedoch nicht, dass der Bereich mit einem KMB-Schlüssel verschlüsselt wurde oder Schlüssel grundsätzlich unsichtbar für Software sind.

---

### 4.6 EL3-Firmwarecode (`a53-el3-region.bin`)

**Datei**: 1 Datei, 160 KB  
**Ort**: A53-SRAM (prozessorlokal, keine Host-PA)  
**Entropie**: Niedrig–mittel (ausführbarer ARM64-Code + Datenabschnitte)

#### Was ist das?

Die Firmware des Exception Level 3 (EL3) des A53 — der **höchstprivilegierte Code**, der auf dem sicheren ARM-Cortex-A53-Koprozessor läuft. Dies ist der **einzige ausführbare Code** im gesamten Dump-Satz; alle übrigen Dateien sind Datenbereiche.

Dieses Binärabbild ist **byteidentisch** mit dem SRAM-Inhalt an Offsets [0:160K], also demselben Code, der in Ghidra als `a53-reconstructed.elf` geladen wurde.

#### Inhaltsaufteilung

| Offsetbereich | Inhalt |
|---|---|
| 0x00000-0x16B17 | Code + schreibgeschützte Daten (identisch mit SRAM) |
| 0x16B18-0x16FFF | **Laufzeitdaten** (Zähler/Log — weicht vom SRAM-Snapshot ab) |
| 0x17000-0x27257 | Code + schreibgeschützte Daten (identisch mit SRAM) |
| 0x27258-0x27FFF | **Laufzeitdaten** (Zähler/Log — weicht vom SRAM-Snapshot ab) |

Die zwei Laufzeitdatenbereiche (insgesamt 4 752 Byte bei 0x16B18-0x16FFF und 0x27258-0x27FFF) enthalten Live-Zähler und Logeinträge, die sich zwischen Capture-Snapshots unterscheiden. Das bestätigt, dass die laufende Firmware sie aktiv beschreibt.

#### Externe Branch-Ziele

Der EL3-Code enthält `BL`-Instruktionen (Branch with Link), die auf Adressen **außerhalb** des SRAM-Fensters zielen:

| Zieladresse | Bedeutung |
|---|---|
| 0x18145EC | außerhalb des SRAM — Aufruf in nichtresidente Firmware |
| 0x1871F58 | außerhalb des SRAM — Aufruf in nichtresidente Firmware |
| 0x1877038 | außerhalb des SRAM — Aufruf in nichtresidente Firmware |
| 0x41B09C | außerhalb des SRAM — Aufruf in nichtresidente Firmware |

Diese Branch-Ziele zeigen, dass die 160-KB-SRAM-Aufzeichnung nicht den gesamten Code enthält, den diese Referenzen erreichen. Backing-Ziel und die Frage, ob der Code resident, geladen, verschlüsselt oder anderswo erfasst wurde, bleiben ungeklärt.

#### Analysezustand

Vollständig in Ghidra analysiert mit **mehr als ~210 benannten Funktionen**, darunter:
- SDBGP-Protokollhandler
- MMC-Controllerinitialisierung
- DMA-Ringverwaltung
- IOMMU-Seitentabelleneinrichtung
- Konfiguration der ZCN-Kryptoengine
- Durchsetzung der AUTHID-basierten Zugriffskontrolle

#### Sicherheitsrelevanz

Dies ist die Trust Root — der höchstprivilegierte Code des A53. Kontrollfluss, Zugriffskontrollentscheidungen und Kryptoschlüsselverwaltung bestimmen die gesamte Sicherheitslage des A53-Subsystems.

---

### 4.7 DMA-Ringbuffer (`a53-pt-rings-*`)

**Datei**: 1 Datei, 64 KB  
**PA**: 0x7F800000  
**Entropie**: Sehr niedrig (nahezu leer)

#### Was ist das?

DMA-Ringbuffer-Deskriptoren für den Befehls-/Antworttransport zwischen MMC-Controller und A53-Kernel. Diese Ringe transportieren Storage-I/O-Befehle von der x86-Seite durch den A53 und zurück.

#### Inhalt

Der 64-KB-Bereich ist nahezu leer — es wurden nur **6 nicht-nullwertige u64-Werte** gefunden:

| Wert | Anzahl | Bedeutung |
|---|---:|---|
| 0xC0000000 | 4 | Zeiger auf Ringbasisadressen |
| 0xC0010000 | 1 | Ring mit Offset (wahrscheinlich Antwort-Ring) |
| 0x40000001 | 1 | Ringstatus-/Steuerwort |

Dies stellt den **Leerlaufzustand** der Befehlsring-Infrastruktur dar. Die Ringe sind initialisiert, aber zum Zeitpunkt des Captures waren keine Befehle in Bearbeitung.

#### Sicherheitsrelevanz

Die Ringdeskriptoren zeigen den DMA-Befehlstransportmechanismus. Ein aktiver Capture während Storage-I/O könnte Befehlsstrukturen offenlegen, möglicherweise einschließlich Datenbuffern vor der Verschlüsselung oder Schlüsselreferenzen.

#### Verwendung im Bounty-Bericht

Dokumentiert die Befehls-Transportarchitektur. Ein gezielter Capture während aktiver I/O (z. B. beim Laden eines Spiels) würde deutlich mehr Daten liefern.

---

### 4.8 IOMMU-MMIO-Register (`a53-pt-iommummio-*`)

**Datei**: 1 Datei, 16 KB  
**PA**: 0xFDD88000  
**Entropie**: Sehr niedrig (nahezu leer)

#### Was ist das?

Der IOMMU-(Syshub-)MMIO-Registerbereich — die Hardwareregister, die die Adressübersetzungseinheit steuern. Dies ist die Konfigurationsschnittstelle derselben IOMMU, deren Seitentabellen in den Dateien `pagetable` und `pagetable2nd` erfasst wurden.

#### Inhalt

Im gesamten 16-KB-Bereich gibt es nur **2 nicht-nullwertige Werte**:

| Offset | Wert | Wahrscheinliche Bedeutung |
|---|---|---|
| +0x0018 | 0x1000 | Seitentabellen-Basisregister (4-KB-Ausrichtung) |
| +0x2020 | 0x10 | Steuer-/Statusregister |

#### Sicherheitsrelevanz

IOMMU-MMIO-Register steuern die Adressübersetzungsrichtlinie. Der geringe Inhalt deutet darauf hin, dass der Großteil der Übersetzungssteuerung über die Seitentabellen selbst und nicht über MMIO-Registermanipulation erfolgt.

---

### 4.9 MMC-Tracebuffer-Ende (`a53-pt-mmtrctail-*`)

**Datei**: 1 Datei, 16 KB  
**PA**: 0x0BA00000  
**Entropie**: Sehr niedrig (ein einzelner nicht-nullwertiger Wert)

#### Was ist das?

Der Tail-Zeiger des MMC-Trace-/Debug-Buffers. Der MMC-Controller des A53 verwaltet für Diagnosezwecke einen zirkulären Tracebuffer; dieser Bereich enthält den Schreibzeiger darauf, wo der nächste Trace-Eintrag geschrieben wird.

#### Inhalt

Einzelner Wert bei Offset 0:

| Offset | Wert | Bedeutung |
|---|---|---|
| +0x0000 | 0x40000000 | Tail-Zeiger des Tracebuffers |

Der Wert 0x40000000 (Offset 1 GB) deutet darauf hin, dass der Tracebuffer selbst an einer anderen physischen Adresse liegt und dieser Bereich nur den Schreibzeiger speichert.

#### Sicherheitsrelevanz

Teil der Debug-/Trace-Infrastruktur des A53. Der Tracebuffer selbst (an der Adresse, auf die dieser Zeiger verweist) würde bei einem Capture detaillierte Betriebsprotokolle des Controllers enthalten.

---

### 4.10 Physisches Speicherlayout auf der x86-Seite (`a53-physmap.txt`, `a53-physavail.txt`)

**Dateien**: 2 Textdateien, insgesamt 256 Byte  
**Format**: Binäre u64-Paare (base, end)

#### Was ist das?

Die Sicht der x86-Seite (FreeBSD) auf den physischen Speicher, wie sie von den Kernel-Arrays `physmap` und `physavail` gemeldet wird. Dies sind dieselben Datenstrukturen, mit denen der FreeBSD-Kernel physische Speicherzuordnungen verwaltet.

#### physmap (160 Byte = 10 Bereiche)

Das Array `physmap` führt alle physischen Speicherbereiche auf, die für den x86-Kernel sichtbar sind:

| Bereich # | Basis | Ende | Größe |
|---|---|---|---|
| 1-10 | 0x40000 | 0x900000000 | gesamter Bereich ungefähr 36 GB |

Dies deckt den gesamten physischen Host-Adressraum von 256 KB bis 36 GB ab.

#### physavail (96 Byte = 6 Bereiche)

Das Array `physavail` listet die zur Zuweisung verfügbaren (freien) Speicherbereiche auf:

| Bereich # | Obergrenze | Hinweis |
|---|---|---|
| 1-6 | 0x34C00000 | Obergrenze des freien Speichers bei ungefähr 845 MB |

#### Zentrale Erkenntnis

**Jede gedumpte A53-Zuordnung liegt innerhalb der physmap-Bereiche** — dies ist der grundlegende Grund, warum `kernel_copyout` funktioniert. Die Speicherbereiche des A53 sind physische Host-Adressen, die der x86-Kernel sehen und aus denen er kopieren kann.

Die Carve-outs bei **0x88100000** und **0x88400000** (wo die Controller-DRAM-Datensätze liegen) **fehlen sowohl in physmap als auch physavail**. Dies bestätigt das x86-seitige Ausschlussmodell: Diese Adressen sind für den A53 reserviert und ausdrücklich aus der physischen Speicherverwaltung des x86-Kernels ausgespart. Der x86-Kernel kann sie weiterhin über dmap lesen, verwaltet oder allokiert sie jedoch nicht über FreeBSD.

---

## 5. Karte der physischen Adressen

Das folgende Diagramm zeigt alle gedumpten Bereiche im physischen Host-Adressraum, von niedrigen zu hohen Adressen:

```
Physischer Host-Adressraum
==========================

0x06800000 +--------------------------+
           | (nicht erfasst - 2 MB)  |   MMC-Privatspeicher
0x06A00000 +--------------------------+   PA-Basis: 0x06800000
           | mmprivate-Chunks         |   6,31 MB erfasst
           | (Nullen/Poison/Zähler/   |
           |  hohe Entropie; unbekannt)|
0x0704FFFF +--------------------------+

0x0BA00000 +--------------------------+
           | mmtrctail (16 KB)        |   Trace-Tail-Zeiger
0x0BA03FFF +--------------------------+

           ... (Lücke) ...

0x54000000 +--------------------------+
           | pagetable (primär)       |   IOMMU-Seitentabellen
           | 31 Chunks, durchgehend   |   62 MB
           | (PTEs + Poison + Nullen) |
0x57DFFFFF +--------------------------+

0x58000000 +--------------------------+
           | (nicht erfasst - 20 MB) |   IOMMU-Seitentabellen (2.)
0x593FFFFF |                          |   + hochentropischer Bereich (unklassifiziert)
0x59400000 +--------------------------+   170 MB erfasst
           | pagetable2nd-Chunks      |
           | (PTEs, niedriger Bereich)|
0x5B1FFFFF +--------------------------+
           | (Lücke - 2 MB)           |
0x5B400000 +--------------------------+
           | HOCHENTROPISCHER BEREICH (~60 MB)|
           | Identität ungeklärt      |
0x603FFFFF +--------------------------+
           | gemischte PTE-ähnliche / hohe Entropie |
0x63FFFFFF +--------------------------+

0x7F800000 +--------------------------+
           | rings (64 KB)            |   DMA-Ringdeskriptoren
0x7F80FFFF +--------------------------+

           ... (Lücke bis über 4 GB) ...

0x47F200000+--------------------------+
           | mmdriverparam (320 KB)   |   nur Zuordnungsbezeichnung
           | 100 % hohe Entropie      |   (unbekannt)
0x47F24FFFF+--------------------------+

           ... (virtueller G6-Adressraum) ...

G6 0x88400000+                           Controller-DRAM
           | ctrl-ctrl_dram_text      |   (G6-Adressen,
           | ctrl-io_ctrl_dram_text   |    keine Host-PA)
           | ctrl-mm_ctrl_dram_text   |
           +--------------------------+

0xFDD88000 +--------------------------+
           | iommummio (16 KB)        |   IOMMU-MMIO-Register
0xFDD8BFFF +--------------------------+

SRAM (lokal)+--------------------------+
           | el3-region (160 KB)      |   EL3-Firmwarecode
           +--------------------------+   (prozessorlokal)
```

---

## 6. Zusammenfassung der hochentropischen Bereiche (Klassifikation ungeklärt)

Drei große hochentropische Bereiche wurden im Dump-Satz identifiziert; ihre Identität und Transformation sind ungeklärt:

| Bereich | Größe | Klassifikation | Entropie | Zuordnung |
|---|---|---|---|---|
| Hochentropischer Abschnitt in pagetable2nd | ~60 MB | Unbekannt | H = 7.996-8.000 | Keine Producer-/Consumer- oder Key-Slot-Verknüpfung belegt |
| Hochentropischer Abschnitt in mmprivate | ~2,7 MB | Unbekannt | H ~ 8.000 | Keine Producer-/Consumer- oder Key-Slot-Verknüpfung belegt |
| mmdriverparam (gesamte Datei) | 320 KB | Unbekannt | H ~ 8.000 | Inhaltsidentität und Transformation ungeklärt |

**Hochentropische Daten insgesamt in diesen Bereichen**: ~63 MB (~26 % des Dump-Satzes). Entropie allein klassifiziert sie nicht als verschlüsselt.

### Möglicher Verschlüsselungsmechanismus: ZCN AES-XTS (diesen Bereichen nicht zugeordnet)

Die Firmware stellt eine ZCN-Kryptopipeline bereit, zu der AES-XTS gehört; die verfügbaren Belege verknüpfen diese erfassten Abschnitte jedoch weder mit ihrer Eingabe noch ihrer Ausgabe. Folgendes ist ein möglicher Mechanismus, keine Klassifizierung der Dump-Daten:

1. Die **ZCN-Kryptoengine** (Hardwarebeschleuniger im A53) implementiert Verschlüsselung im AES-XTS-Modus.
2. KMB-(Key-Management-Block-)Schnittstellen erscheinen in der Firmware; die geprüften Belege klären weder die Speicherung jedes Schlüssels noch dessen Leseverhalten.
3. Ein vollständiger Schlüsselbereitstellungspfad und die Frage, ob Schlüsselmaterial jemals für Software sichtbar ist, bleiben ungeklärt.
4. Der dokumentierte Scan fand keine passenden AES-Schlüsselpläne; dies klassifiziert die hochentropischen Bereiche nicht und beweist nicht, dass Schlüssel niemals im softwarezugänglichen Speicher auftreten.

### Was für eine Entschlüsselung erforderlich wäre

| Ansatz | Methode | Machbarkeit |
|---|---|---|
| KMB-Extraktion | Hardwareangriff auf Schlüsselregister | Erfordert physischen Zugriff auf den Siliziumchip |
| ZCN-Oracle | Die Kryptoengine selbst über AUTHID-Manipulation zur Entschlüsselung verwenden | Erfordert den Erhalt einer privilegierten AUTHID (aktueller Forschungsansatz) |
| Schlüsselableitung | Schlüssel aus bekannten Klartext-/Ciphertext-Paaren rekonstruieren | Keine bekannten Klartextpaare verfügbar; AES-XTS ist dagegen resistent |

Die ZCN-Engine als Entschlüsselungsorakel zu nutzen, ist ein möglicher Forschungsweg — vorausgesetzt, Befehlszugriff, Auswahl des Key-Slots und beobachtbare Ausgabe werden unabhängig bestätigt. Das zitierte TMR-Feld allein belegt diese Voraussetzungen nicht.

---

## 7. Querverweise

Dieses Inventardokument steht in Beziehung zu mehreren begleitenden Analysedokumenten:

| Dokument | Zusammenhang |
|---|---|
| [A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md](A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md) | Entropiemessungen und Grenzen der Inhaltsklassifikation für Dump-Bereiche |
| [A53_ZCN_CRYPTO_ENGINE_EN.md](A53_ZCN_CRYPTO_ENGINE_EN.md) | ZCN-Kryptoschnittstellen und Beleggrenzen bei der Zuordnung von Dump-Inhalt oder Schlüsselverhalten |
| [A53_FLASH_STORAGE_ARCHITECTURE_EN.md](A53_FLASH_STORAGE_ARCHITECTURE_EN.md) | IOC-Firmware-Schnittstellen und Hypothesen zum Storage-Datenfluss; kein nachgewiesener Producer-Bezug zu hochentropischen Captures |
| [A53_KERNEL_INTERFACE_MAP_EN.md](A53_KERNEL_INTERFACE_MAP_EN.md) | SDBGP-Protokolldokumentation — Transportebene für diese Captures über /dev/mp4/dump |
| [A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md](A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md) | Maßgebliche physische Speicherkarte für x86- und A53-Seite mit den Adressräumen aller Bereiche |
| [X86_A53_RAM_ACCESS_MODEL_EN.md](X86_A53_RAM_ACCESS_MODEL_EN.md) | Analyse der physmap-/physavail-Daten und des dmap-basierten `kernel_copyout`-Mechanismus sowie des x86-seitigen Ausschlussmodells für A53-Speicher |
| [A53_CAMPAIGN_STATE_20261116_EN.md](A53_CAMPAIGN_STATE_20261116_EN.md) | Aktueller Kampagnenstatus einschließlich AUTHID-/TMR-Forschungsansatz, der den Zugriff auf ein ZCN-Krypto-Oracle ermöglichen könnte |
| [A53_SECURITY_FINDINGS_EN.md](A53_SECURITY_FINDINGS_EN.md) | Sicherheitsrelevante Firmwarebefunde, darunter AUTHID-basierte Zugriffskontrolle und DVM-/SDP-Steuermechanismen |

---

## 8. Anhang: Referenz der Dateigrößen

Vollständige Aufstellung aller 130 Dateien mit exakten Bytezahlen:

| Dateiname | Byte | Lesbare Größe |
|---|---:|---|
| `a53-ctrl-ctrl_dram_text.bin` | 143,360 | 140 KB |
| `a53-ctrl-io_ctrl_dram_text.bin` | 290,816 | 284 KB |
| `a53-ctrl-mm_ctrl_dram_text.bin` | 102,400 | 100 KB |
| `a53-el3-region.bin` | 163,840 | 160 KB |
| `a53-physavail.txt` | 96 | 96 B |
| `a53-physmap.txt` | 160 | 160 B |
| `a53-pt-iommummio-00000000.bin` | 16,384 | 16 KB |
| `a53-pt-mmdriverparam-00000000.bin` | 327,680 | 320 KB |
| `a53-pt-mmprivate-00200000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00400000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00600000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00800000.bin` | 327,680 | 320 KB |
| `a53-pt-mmtrctail-00000000.bin` | 16,384 | 16 KB |
| `a53-pt-pagetable-00000000.bin` .. `-03c00000.bin` | 2,097,152 je Datei | je 2 MB (×31) |
| `a53-pt-pagetable2nd-01400000.bin` .. `-0be00000.bin` | 2,097,152 je Datei | je 2 MB (×85) |
| `a53-pt-rings-00000000.bin` | 65,536 | 64 KB |
| **Gesamt** | **251,015,424** | **239,39 MB** |
