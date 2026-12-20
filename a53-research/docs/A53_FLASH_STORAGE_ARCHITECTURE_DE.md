# A53-Flash-Speicherarchitektur — IOC-Subsystem und NVMe-Controller

**Ziel**: Firmware 13.60 des sicheren PS5-A53-Coprozessors (Aeolia/Belize)  
**Analysebasis**: EL3-Live-SRAM-Dump + DRAM-Hardware-Dump + DWARF-Symbole (FW 01.00)  
**Datum**: 2026-11-17  
**Einstufung**: Bug-Bounty-Bericht — Sicherheitsanalyse

---

## Inhaltsverzeichnis

1. [Zusammenfassung](#1-zusammenfassung)
2. [NVMe-Controller-Hardware](#2-nvme-controller-hardware)
3. [Überblick über das IOC-Subsystem](#3-überblick-über-das-ioc-subsystem)
4. [Befehlspipeline](#4-befehlspipeline)
5. [10-Wege-Befehls-Dispatch](#5-10-wege-befehls-dispatch)
6. [Flash-Lesepfad](#6-flash-lesepfad)
7. [Flash-Schreibpfad](#7-flash-schreibpfad)
8. [NVMe-Einreichungs-/Abschlusswarteschlangen](#8-nvme-einreichungsabschlusswarteschlangen)
9. [Ringpuffer-Infrastruktur](#9-ringpuffer-infrastruktur)
10. [Hashtabellen-Infrastruktur](#10-hashtabellen-infrastruktur)
11. [SRAM-Cache-Schicht](#11-sram-cache-schicht)
12. [Flashbereichsprüfung](#12-flashbereichsprüfung)
13. [AUTHID-Autorisierung für Flash](#13-authid-autorisierung-für-flash)
14. [Bandbreite und Leistung](#14-bandbreite-und-leistung)
15. [Sicherheitsbefunde](#15-sicherheitsbefunde)
16. [Querverweise](#16-querverweise)

---

## 1. Zusammenfassung

Der sichere PS5-A53-Coprozessor (ARM Cortex-A53 auf EL3) verwaltet alle NVMe-Flash-Speichervorgänge über das **IOC**-Subsystem (I/O Controller). Das IOC ist eines der drei Hauptsubsysteme der A53:

- **MMC** (Memory Management Controller) — IOMMU-/GPU-Seitentabellen
- **IOC** (I/O Controller) — NVMe-Flash-Lese-/Schreibzugriffe
- **ZCN** (Zcrypt/Compression) — Kryptografie- und Kompressions-Engine

Das IOC fungiert als Sicherheitsinstanz zwischen der x86-Host-CPU und dem internen Flash-Speicher. Jeder Flash-Lese- oder Schreibzugriff aus dem FreeBSD-Kernel läuft über die A53, wo AUTHID-basierte Autorisierungssperren entscheiden, ob der anfordernde Prozess auf den Flash zugreifen darf. Das IOC-Subsystem verwaltet:

- Initialisierung und Lebenszyklus des NVMe-Controllers
- Befehlswarteschlangen über Ringpuffer und Hashtabellen zur Nachverfolgung laufender Befehle
- SRAM-Caching von Flash-Daten mit Einträgen, die über Referenzzähler verwaltet werden
- Ausführung einer mehrstufigen Pipeline (Dispatch, Allokation, Einreichen, Abschluss)
- Flashbereichsprüfung (Seitenausrichtung, Größenlimits, Konfigurationssperre)
- Bandbreitenüberwachung und Hardware-Timer-Instrumentierung

Die durch DWARF-Symbole bestätigte Klasse `A53::IOC::IoController` besitzt das IOC-Controllerobjekt, eine über 0x3EDC Byte große Struktur mit Teilstrukturen für Ringe, Hashtabellen, NVMe-Warteschlangen, Kanalbitmaps und AUTHID-Berechtigungsfelder.

**Wichtige Größenordnung**: 36 SRAM-Funktionen, 17 DRAM-Funktionen, 118 DRAM-Referenzen aus SRAM-Code. Die Trennung zwischen SRAM und DRAM erzeugt eine zweistufige Architektur: Der zeitkritische Dispatch läuft aus eng gekoppeltem SRAM, während umfangreicher Datenpfadcode und Validierungslogik im langsameren DRAM liegen.

**Grenze der Belege zur Speicherkarte (2026-11-17):** Diese Funktions-/Bereichsbezeichnungen stammen aus Firmwareanalyse und EL3-Layout. Sie belegen nicht, dass die x86-Erfassungsdateien `a53-ctrl-*` die Backing-Bytes dieser DRAM-Funktionen enthalten. Diese Dateien lassen sich derzeit als Allokationsdatensätze einlesen; die mögliche Host-PA↔G6-Übersetzung bleibt ungeklärt (siehe Ledger der dualen Speicherkarte).

---

## 2. NVMe-Controller-Hardware

### 2.1 Registerkarte

Das IOC greift über memory-mapped I/O-Register auf die NVMe-Controller-Hardware zu. Diese liegen im durch Syshub-TLB abgebildeten Bereich und sind nur für die A53 auf EL3 zugänglich.

| Adresse | Breite | Register | Standard-NVMe-Name | Zugriff |
|---------|--------|----------|--------------------|--------|
| `0x04468800` | 32 Bit | NVMe-Controllerkonfiguration | CC (Controller Configuration) | R/W |
| `0x04468804` | 32 Bit | NVMe-Controllerstatus | CSTS (Controller Status) | R |
| `0x04468808` | 32 Bit | Attribute der Admin-Warteschlangen | AQA (Admin Queue Attributes) | R/W |
| `0x0446880C` | 32 Bit | Basisadresse der Admin-SQ, niedrig | ASQ untere 32 Bit | R/W |
| `0x04468810` | 32 Bit | Basisadresse der Admin-SQ, hoch | ASQ obere 32 Bit | R/W |
| `0x04468814` | 32 Bit | Basisadresse der Admin-CQ | ACQ-Basis | R/W |
| `0x02060018` | 32 Bit | Kopfzeiger der Abschlusswarteschlange | CQ-Kopfindex | R |
| `0x020C7000` | 32 Bit | E/A-Abschlusszähler 1 | Herstellerspezifisch | R |
| `0x02060010` | 32 Bit | E/A-Abschlusszähler 2 | Herstellerspezifisch | R |
| `0x02290298` | 32 Bit | E/A-Abschlusszähler 3 | Herstellerspezifisch | R |

### 2.2 Hardware-Timer

| Adresse | Breite | Funktion |
|---------|--------|----------|
| `0x0201005C` | 32 Bit | Untere 32 Bit des Timers |
| `0x02010058` | 32 Bit | Obere 32 Bit des Timers |

Der Timer wird von `IOC_hwTimerRead64` als 64-Bit-Wert gelesen:

```c
// IOC_hwTimerRead64 (0x04C184AC)
undefined8 IOC_hwTimerRead64(void) {
    return CONCAT44(DAT_02010058, DAT_0201005C);  // {high, low}
}
```

Dieser Timer wird beim Eintritt in `IOC_commandDispatch10way` abgetastet, um jeden Befehls-Dispatch mit einem Zeitstempel zu versehen.

### 2.3 Sequenz zum Aktivieren des NVMe-Controllers

Die Funktion `IOC_nvmControllerEnable` (0x04C16994) verwaltet das Aktivieren und Deaktivieren des Controllers:

```c
void IOC_nvmControllerEnable(undefined8 param_1, uint param_2) {
    if ((param_2 & 1) == 0) {
        // DEAKTIVIEREN: obere AQA-Bits setzen (0xC0000000 = SQ-/CQ-Größenfelder)
        func_0x00122c68(0x641861e);       // Trace-/Protokollaufruf
        DAT_04468808 = DAT_04468808 | 0xC0000000;
    } else {
        // AKTIVIEREN: alle Controllerregister auf null setzen (vollständiger Reset)
        func_0x00122c68(0x6418119);       // Trace-/Protokollaufruf
        DAT_04468800 = 0;   // CC = 0 (Controller deaktivieren)
        DAT_04468808 = 0;   // AQA = 0
        DAT_04468810 = 0;   // ASQ high = 0
        DAT_04468814 = 0;   // ACQ = 0
    }
}
```

**Beobachtung**: Der Aktivierungspfad setzt zuerst alle Register auf null; danach schreibt anderer Initialisierungscode (hier nicht gezeigt) die korrekten Konfigurationswerte. Der Deaktivierungspfad setzt die Bits [31:30] des AQA-Registers. Diese zweiphasige Aktivierung (Nullsetzen, dann konfigurieren) ist ein übliches NVMe-Initialisierungsmuster. Der Parameter `param_2 & 1` ist der Aktivieren/Deaktivieren-Umschalter — `1` löst einen vollständigen Reset aus, `0` ändert nur AQA.

---

## 3. Überblick über das IOC-Subsystem

### 3.1 Layout des Controllerobjekts

Das IOC-Controllerobjekt (in den meisten Funktionen als `param_1` übergeben) ist eine Struktur mit mehr als `0x3EDC` Byte. Wichtige, aus der Dekompilierung abgeleitete Offsets:

| Offset | Größe | Feld | Zweck |
|--------|------|-------|-------|
| `+0x0017` | Byte | Kanalflags | Zustandsbits des Gerätekanals |
| `+0x001A` | Byte | Kanalmaske | Erwartete Bereitschaftsmaske der Kanäle |
| `+0x0140` | Struktur | Ringstruktur 1 | Pipeline-Ring (Teilstruktur) |
| `+0x0200` | Struktur | Ringstruktur 2 | E/A-Ring (Teilstruktur) |
| `+0x02C0` | Struktur | NVMe-SQ-Zustand | Nachverfolgung der Submission Queue |
| `+0x02E4` | u32 | SQ-Endzeiger | Zuletzt bekannter SQ-Endzeiger |
| `+0x0300` | Struktur | Befehlsring A | Quelle der Pipeline-Befehle |
| `+0x0310` | Struktur | Befehlsring B | Sekundäre Befehlsquelle |
| `+0x0344` | Array | Statistiken pro Kanal (je 12 Byte) | Nach Kanalindex, bis zu 26 Kanäle |
| `+0x0380` | Struktur | Hashtabelle A | Befehlsnachverfolgung |
| `+0x038C` | Struktur | Hashtabelle B | Sekundäre Nachverfolgung |
| `+0x0390` | Struktur | Befehlsring C | Hauptbefehlsring für Dispatch |
| `+0x0394` | u64 | Ringmetadaten | Gepackte Felder für Kopf/Ende/Anzahl |
| `+0x039C` | Struktur | Flash-Befehlsring | Flash-spezifischer Befehlsring |
| `+0x03A8` | Struktur | Abschlusszustand A | Abschlussnachverfolgung |
| `+0x03B0` | Struktur | Abschlusszustand B | Sekundärer Abschlusszustand |
| `+0x0410` | Struktur | PTDMA-VQ-Zustand | Virtuelle PT-DMA-Warteschlange |
| `+0x0468` | Struktur | NVMe-Konfiguration A | NVMe-Konfigurationsblock |
| `+0x0474` | u32 | Steuerflags | Ausführungssteuerung (Bit 11 = Stopp) |
| `+0x0475` | Byte | Pipeline-Flags | Bit 3 = Pipeline deaktiviert |
| `+0x0478` | Struktur | NVMe-Konfiguration B | Zusätzliche NVMe-Konfiguration |
| `+0x0480` | Struktur | Hauptring | Hauptstruktur des Dispatch-Rings |
| `+0x04A3` | Byte | Audit-Flags | Bit 2 = Details unterdrücken (S-13) |
| `+0x04A8` | u64 | Bitmap ausgeführter Befehle | Bit pro aktivem Befehlsslot |
| `+0x04B0` | u64 | Kanalberechtigungsbitmap | 26-Bit-Maske (& 0x3FFFFFF) |
| `+0x04B8` | u64 | AUTHID-/Berechtigungsflags | 0x1000=Lesen, 0x2000=Schreiben, Bit 5=Audit |
| `+0x04C0` | Array | Pipeline-Stufenzustand | Gepackter 4-Bit-Status je Stufe |
| `+0x04D0` | u64 | Maske aktiver Pipelines | Bit pro aktivem Pipeline-Kanal |
| `+0x04D8` | u64 | NVMe-CQ-Zustand | Kopf/Ende/Phase der Abschlusswarteschlange |
| `+0x04EC` | u32 | CQ-Basisadresse | Speicherbasis der Abschlusswarteschlange |
| `+0x04FC` | u64 | NVMe-Konfiguration C | Zusätzliche NVMe-Parameter |
| `+0x0504` | u32 | NVMe-Konfiguration D | NVMe-Konfigurationswort |
| `+0x0508` | Struktur | Ausführungskontext | Batch-Zustand je Ausführung |
| `+0x076C` | u32 | Prioritätsstufe | Untere 3 Bit = aktuelle Priorität |
| `+0x11BF` | Byte | Warteschlangen-Featureflags | Bit 1 = Warteschlangenmodus aktiviert |
| `+0x1304` | Array | Bandbreitenlimits | Bandbreitenbegrenzungen je Kanal (Stride 12 Byte) |
| `+0x1556` | Array | Bandbreitenzähler | 16-Bit-Zähler je Kanal (Stride 2 Byte) |
| `+0x3C8C` | u32 | Warteschlangenmodus | 0 = einzelne Warteschlange, ungleich null = mehrere |
| `+0x3C90` | u16 | Warteschlangenzähler A | Nachverfolgung des SQ-Platzes |
| `+0x3C92` | u16 | Warteschlangenzähler B | Nachverfolgung des CQ-Platzes |
| `+0x3C94` | u16 | Warteschlangenzähler C | SQ-Schwellenwert |
| `+0x3C96` | u16 | Warteschlangenzähler D | CQ-Schwellenwert |
| `+0x3EDC` | Byte | Flash-Konfiguration | Bit 2 = Flash-Prüfung aktiviert |

### 3.2 Aufteilung der Funktionen auf SRAM und DRAM

Der IOC-Code ist auf zwei Speicherbereiche verteilt:

| Bereich | Adressbereich | Anzahl Funktionen | Aufgabe |
|--------|--------------|------------------|------|
| SRAM | `0x04C16994`--`0x04C1D288` | 36 | Zeitkritischer Pfad: Dispatch, Pipeline, Ring-/Hashtabellenoperationen, NVMe-Abschlüsse |
| DRAM | `0x04E28110`--`0x04E5C51C` | 17 | Umfangreichere Aufgaben: Validierung, Allokation, Blockdekodierung, Bandbreite, Cacheverwaltung |

**SRAM-Funktionen** sind zeitkritisch: Befehls-Dispatch, Hashtabellenoperationen, Ringpufferverwaltung, Verarbeitung von NVMe-Abschlüssen und Ausführung der Pipelineschleife laufen aus eng gekoppeltem SRAM, um die Latenz zu senken.

**DRAM-Funktionen** übernehmen weniger zeitkritische Vorgänge: Flashbereichsprüfung, Dekodierung der Blockgröße, Platzprüfung in NVMe-Warteschlangen, Befehlsallokation, Prüfung der Gerätebereitschaft, Referenzzählung des SRAM-Cache und Bandbreitenverwaltung.

### 3.3 IOC-Funktionskatalog

#### SRAM-Funktionen (zeitkritischer Pfad)

| Adresse | Name | Zweck |
|---------|------|---------|
| `0x04C16994` | `IOC_nvmControllerEnable` | NVMe-Controller aktivieren/deaktivieren |
| `0x04C169F0` | `io_controller_dram_entry` | IOC-DRAM-Initialisierungseinstieg |
| `0x04C17098` | `IOC_ringInit` | Ringpuffer initialisieren |
| `0x04C1712C` | `IOC_ringInsertFreeElement` | Element in freie Ringliste zurückgeben |
| `0x04C17168` | `IOC_hashTableInsert` | Schlüssel-Wert-Paar in Hashtabelle einfügen |
| `0x04C17244` | `IOC_ringRemoveFreeElement` | Element aus freier Ringliste entnehmen |
| `0x04C17280` | `IOC_hashTableLookup` | Wert anhand des Schlüssels nachschlagen |
| `0x04C172F4` | `IOC_hashTableFind` | Eintrag mit Iteratorzustand suchen |
| `0x04C173B0` | `IOC_hashTableRemove` | Eintrag nach Schlüssel und Wert entfernen |
| `0x04C184AC` | `IOC_hwTimerRead64` | 64-Bit-Hardwaretimer auslesen |
| `0x04C184D0` | `IOC_processNvmCompletions` | Einträge der NVMe-Abschlusswarteschlange verarbeiten |
| `0x04C18710` | `IOC_execute` | Haupteinstieg der Ausführung |
| `0x04C1882C` | `IOC_executeCommands` | Batch-Befehlsausführungsschleife |
| `0x04C19124` | `IOC_authidGatedFlashDispatch` | AUTHID-Sperre für Flash-Vorgänge |
| `0x04C19254` | `IOC_executePipelineLoop` | Ausführungsschleife der Pipeline-Stufen |
| `0x04C1ABA4` | `IOC_commandDispatch10way` | 10-Wege-Befehlsrouter |

#### DRAM-Funktionen (Validierung/Allokation)

| Adresse | Name | Zweck |
|---------|------|---------|
| `0x04E28110` | `IOC_nvmDriverIsSqSpaceAvailable` | Prüfen, ob in der NVMe-SQ Platz ist |
| `0x04E282D0` | `IOC_setCommandRingExecutingCommandCompleted` | Befehlsslot als abgeschlossen markieren |
| `0x04E28398` | `IOC_validateFlashRange` | Flash-Offset und -Größe prüfen |
| `0x04E284C8` | `IOC_sramCacheRefDecrement` | SRAM-Cache-Referenzzähler dekrementieren |
| `0x04E28510` | `IOC_ringElementAddress` | Physische Adresse eines Ringelements berechnen |
| `0x04E28540` | `IOC_flashBlockSizeDecode` | Flash-Blockgröße aus gepacktem Feld dekodieren |
| `0x04E285B8` | `IOC_isNvmQueueSpaceAvailable` | NVMe-Warteschlangenkapazität prüfen |
| `0x04E28618` | `IOC_isDeviceChannelReady` | Bereitschaft eines Gerätekanals prüfen |
| `0x04E28688` | `IOC_allocateFlashCommand` | Flash-Befehl allokieren und initialisieren |
| `0x04E286CC` | `IOC_bandwidthCounterUpdate` | Bandbreitenzähler pro Kanal aktualisieren |

---

## 4. Befehlspipeline

### 4.1 Ende-zu-Ende-Ablauf

Eine Flash-E/A-Anfrage durchläuft vom x86-Kernel bis zum physischen Flash folgenden Pfad:

```
x86-FreeBSD-Kernel
    |
    |-- ioctl(0xC030AC03) auf /dev/a53mm
    |   (call_indirect: Kernel -> gemeinsamer Ringpuffer)
    |
    v
Gemeinsamer Befehlsringpuffer (Host-PA, z. B. 0x15E40000)
    |
    |-- A53 fragt ab oder wird über ZCN-BAR2-Doorbell benachrichtigt
    |
    v
A53 EL3: IOC_execute (0x04C18710)
    |-- Liest SQ-Basisadresse aus DAT_04468810
    |-- Erkennt neue Befehle (SQ-Endzeiger hat sich geändert)
    |-- Richtet Ausführungskontext ein (12+ Ring-/Konfigurationsverweise)
    |
    v
IOC_executeCommands (0x04C1882C)
    |-- Verarbeitet PTDMA-VQ-Abschlüsse (Kanäle 1–4)
    |-- Durchläuft Befehlsringeinträge
    |-- Dekodiert Befehlsopcode (7-Bit-Feld, Bits 0–6)
    |-- Leitet an den passenden Handler weiter
    |
    +-- [Opcode 0x21–0x43] -> IOC-Pipeline-Befehle
    |       |
    |       v
    |   IOC_executePipelineLoop (0x04C19254)
    |       |-- Prüft AUTHID-Berechtigung (obj+0x4B8)
    |       |-- Prüft Kanalberechtigungsbitmap (obj+0x4B0)
    |       |-- Prüft Bereitschaft der Pipeline-Stufe
    |       |-- Leitet über Funktionszeigertabelle weiter
    |       |-- Bei Fehler: IOC_authidGatedAuditTrace
    |       |-- Übergänge der Pipeline-Stufen über 4-Bit-Zustandsautomaten
    |       |
    |       v
    |   IOC_authidGatedFlashDispatch (0x04C19124)
    |       |-- Extrahiert Kanal (Bits 27–31)
    |       |-- Prüft Berechtigungsflags: 0x1000=Lesen, 0x2000=Schreiben
    |       |-- Prüft Kanalbitmap bei obj+0x4B0
    |       |-- Protokolliert Ereignis, wenn autorisiert
    |       |
    |       v
    |   [DRAM] IOC_validateFlashRange (0x04E28398)
    |       |-- Prüft Hauptschalter (Bit 2 bei obj+0x3EDC)
    |       |-- Prüft 18-Bit-Seitenausrichtung
    |       |-- Prüft, ob der Bereich eine 256-KiB-Grenze überschreitet
    |       |
    |       v
    |   [DRAM] IOC_allocateFlashCommand (0x04E28688)
    |       |-- Allokiert NVMe-Befehlsdeskriptor
    |       |-- Richtet DMA-Adressen, Größen und Flags ein
    |       |
    |       v
    |   [DRAM] IOC_isNvmQueueSpaceAvailable (0x04E285B8)
    |       |-- Prüft, ob SQ/CQ Platz haben
    |       |
    |       v
    |   NVMe-Submission-Queue-(SQ)-Schreibzugriff
    |       |-- SQE in SQ-Speicher schreiben
    |       |-- Doorbell auslösen (SQ-Endzeiger aktualisieren)
    |
    +-- [Opcode 0x75] -> direkter NVMe-Pfad
    +-- [Opcode 0x05–0x06] -> No-op / bestätigen
    +-- [Opcode 0x08] -> abhängig vom Richtungsbit
    +-- [Opcode 0x04] -> Status abhängig von Richtung
    |
    v
NVMe-Controller (Hardware)
    |-- Verarbeitet SQE (Flash lesen oder schreiben)
    |-- Stellt CQE ein (Completion Queue Entry)
    |
    v
IOC_processNvmCompletions (0x04C184D0)
    |-- Liest CQ-Kopf aus DAT_02060018
    |-- Durchläuft CQ-Einträge
    |-- Extrahiert Status und Befehls-ID
    |-- Ruft Abschluss-Handler auf
    |-- Aktualisiert CQ-Consumer-Index
    |
    v
Antwort wird an den x86-Kernel zurückgegeben
```

### 4.2 Ausführungseinstieg

`IOC_execute` (0x04C18710) ist der Haupteinstieg und wird aufgerufen, wenn die A53 neue Befehle erkennt:

```c
void IOC_execute(long param_1) {
    int prev_tail = *(int *)(param_1 + 0x2E4);     // gespeicherter SQ-Endzeiger
    
    // Aktuelle SQ-Basisadresse aus NVMe-Hardware lesen
    func_0x04fbdefc(param_1 + 0x2C0, DAT_04468810 & 0x3FFFFFFF);
```

Die auf `DAT_04468810` angewendete Maske `& 0x3FFFFFFF` entfernt die oberen 2 Bits der SQ-Basisadresse und deutet auf einen 30-Bit-Adressraum für die NVMe-Controlleransicht hin.

### 4.3 Batch-Ausführung

`IOC_executeCommands` (0x04C1882C) ist die Hauptverarbeitungsschleife:

1. Verarbeitet zuerst PTDMA-Virtual-Queue-Abschlüsse für die Kanäle 1–4.
2. Durchläuft den Befehlsring bei `param_1 + 0x390`.
3. Für jeden Ringeintrag:
   - Liest Flags und Opcode des Eintrags.
   - Vergleicht die Prioritätsstufe mit `obj+0x76C` (3-Bit-Priorität, 0–7).
   - Dekodiert den 7-Bit-Opcode aus Bits [6:0] des Eintrags.
   - Leitet an den entsprechenden Handler weiter.
4. Nach Verarbeitung aller bereiten Befehle:
   - Führt die Pipelineschleife für jeden Kanal (1–4) aus.
   - Verarbeitet Flash-Befehle über `IOC_authidGatedFlashDispatch`.
   - Führt die letzte Pipeline-Stufe für Kanal 0 aus.

---

## 5. 10-Wege-Befehls-Dispatch

`IOC_commandDispatch10way` (0x04C1ABA4) leitet Befehle über eine Sprungtabelle mit 10 Einträgen weiter:

```c
undefined8 IOC_commandDispatch10way(void) {
    IOC_hwTimerRead64();                // Dispatch mit Zeitstempel versehen
    
    if (((in_w3 < 2) || (in_w3 < 5)) && (in_w4 - 4U < 10)) {
        // Sprungtabelle bei 0x640DBC8, indiziert über (command_type - 4)
        // 10 gültige Einträge: Befehlstypen 4 bis 13
        return jump_table[in_w4 - 4]();
    }
    return 1;   // ungültiger Befehlstyp
}
```

Die Sprungtabelle bei `0x640DBC8` enthält 10 Byte-Offsets, die in Code ab `0x04C1AC4C` zeigen. Der Parameter `in_w3` scheint einen Prioritäts-/Klassenwert zu kodieren (muss kleiner als 5 sein, mit Sonderbehandlung für Werte unter 2). Befehlstypen 4–13 sind gültig; alle anderen geben Fehlercode 1 zurück.

**Abgeleitete Befehlstypen** (10-Wege-Dispatch, Indizes 0–9 entsprechen den Befehlen 4–13):

| Index | Code | Wahrscheinliche Funktion |
|-------|------|--------------------------|
| 0 | 4 | Status/Abfrage |
| 1 | 5 | No-op/Bestätigung |
| 2 | 6 | No-op/Bestätigung |
| 3 | 7 | Steuerung/Konfiguration |
| 4 | 8 | Vorgang abhängig von Richtung |
| 5 | 9 | Pipeline-Vorgang |
| 6 | 10 | Flash-Lesen |
| 7 | 11 | Flash-Schreiben |
| 8 | 12 | Flash-Löschen/Trim |
| 9 | 13 | Flash-Administration/-Steuerung |

Die genaue Semantik jedes Slots erfordert weitere Ablaufverfolgung. Der 10-Wege-Dispatch führt zur Pipelineschleife, in der AUTHID-Sperren und Flashbereichsprüfungen stattfinden.

---

## 6. Flash-Lesepfad

### 6.1 Schritt für Schritt

Eine Flash-Leseanfrage durchläuft folgende Stufen:

1. **Kernelanfrage**: Der x86-Kernel sendet ein ioctl an `/dev/a53mm` und legt einen Lesebefehl in den gemeinsam genutzten Ringpuffer.
2. **Befehlserkennung**: `IOC_execute` liest die NVMe-SQ-Basisadresse (`0x04468810 & 0x3FFFFFFF`) und erkennt, dass sich der SQ-Endzeiger bei `obj+0x2E4` geändert hat.
3. **Befehlsdekodierung**: `IOC_executeCommands` extrahiert den 7-Bit-Opcode. Flash-Lesebefehle liegen im Bereich `0x21`–`0x43`.
4. **Prioritätsprüfung**: Die Priorität des Befehls (Bits des Eintrags) wird mit `obj+0x76C & 7` verglichen. Befehle unterhalb der aktuellen Prioritätsschwelle werden zurückgestellt.
5. **AUTHID-Prüfung — Dispatch-Sperre**: `IOC_authidGatedFlashDispatch` extrahiert:
   - Kanalindex: Bits [31:27] des Befehlsparameters (5 Bit, bis zu 26 Kanäle)
   - Richtung: Bit 9 des Befehlsparameters (0 = Lesen)
   - Erforderliche Berechtigung: `0x1000` für Lesezugriffe
   - Prüft `(0x1000 & *(obj+0x4B8)) != 0` — Berechtigungsflag muss gesetzt sein
   - Prüft `(1 << channel) & *(obj+0x4B0) & 0x3FFFFFF` — Kanal muss autorisiert sein
6. **AUTHID-Prüfung — Pipeline-Sperre**: `IOC_executePipelineLoop` führt eine zweite Autorisierungsprüfung aus:
   - Liest `*(obj+0x4B8)` — bei null sind keine Pipeline-Vorgänge erlaubt
   - Prüft `(1 << channel) & *(obj+0x4B0) & 0x3FFFFFF` — Kanalbitmap
   - Bei Autorisierung wird der Trace-Handler auf `0x04C1A234` gesetzt
7. **Flashbereichsprüfung**: `IOC_validateFlashRange` (DRAM):
   - Prüfung des Hauptschalters: Bit 2 bei `obj+0x3EDC` muss gesetzt sein.
   - Seitenausrichtung: Die Bits [17:14] der Offset-Bits [17:0] müssen null sein (Prüfung der 18-Bit-Seitengranularität).
   - Bereichsprüfung: `(offset & 0x3FFFF) + (size - 1) < 0x40000` — darf 256 KiB nicht überschreiten.
   - Grenzenüberschreitung: Überschreitet der Bereich eine 256-KiB-Grenze, werden beide Seiten validiert.
8. **Prüfung des Warteschlangenplatzes**: `IOC_isNvmQueueSpaceAvailable` prüft NVMe-SQ-/CQ-Zähler auf freien Platz. Im Mehrwarteschlangenmodus (`obj+0x3C8C != 0`) wird anhand der Befehlsrichtung zwischen SQ- und CQ-Zählern ausgewählt.
9. **Befehlsallokation**: `IOC_allocateFlashCommand` allokiert einen NVMe-SQE-Deskriptor und füllt LBA-Adresse, Übertragungslänge und Flags (Leserichtung = Basisflag `0x10000`).
10. **NVMe-Übermittlung**: Das SQE wird in die NVMe-Submission-Queue geschrieben und die Doorbell ausgelöst (SQ-Endzeiger aktualisieren).
11. **Hardwareausführung**: Der NVMe-Controller liest vom Flash.
12. **Abschluss**: `IOC_processNvmCompletions` liest den CQ-Kopf aus `DAT_02060018`, durchläuft Abschlussdatensätze, extrahiert Befehls-ID und Status und leitet an den Abschluss-Handler weiter. Daten werden per DMA in den Zielbuffer übertragen.
13. **Antwort**: Der Abschluss wird über Pipeline und Ringinfrastruktur an den x86-Kernel zurückgegeben.

### 6.2 Eigenschaften des Datenpfads

- **Seitengranularität**: Ausrichtung auf 16 KiB (0x4000) wird durch die Prüfung erzwungen.
- **Maximale Einzelübertragung**: 256 KiB (0x40000).
- **Caching**: Lesedaten können in der SRAM-Cache-Schicht zwischengespeichert werden (Abschnitt 11).
- **Bandbreitenbegrenzung**: Zähler pro Kanal (Abschnitt 14) können Lesezugriffe drosseln.

---

## 7. Flash-Schreibpfad

### 7.1 Schritt für Schritt

Der Schreibpfad folgt denselben Pipeline-Stufen wie der Lesepfad, mit folgenden Unterschieden:

1. **Richtungsbit**: Bit 9 des Befehlsparameters ist gesetzt (`param & 0x200 != 0`) und kennzeichnet einen Schreibvorgang.
2. **Berechtigungsprüfung**: Das erforderliche Berechtigungsflag ist `0x2000` (Flash-Schreiben) statt `0x1000` (Flash-Lesen):

```c
// Aus IOC_authidGatedFlashDispatch:
uVar2 = 0x1000;                      // Standard = Lesen
if ((param_5 & 0x200) != 0) {
    uVar2 = 0x2000;                   // Schreibflag
}
if (((uVar2 & *(ulong *)(param_1 + 0x4B8)) != 0) && ...)
```

3. **Flashbereichsprüfung**: Identisch zum Lesepfad — dieselbe Seitenausrichtung und dasselbe Maximum von 256 KiB werden erzwungen.
4. **Befehlsallokation**: `IOC_allocateFlashCommand` wird mit Schreib-Richtungsflags aufgerufen. Die DMA-Richtung ist umgekehrt: Daten fließen vom Hostspeicher zum Flash.
5. **NVMe-Schreibbefehl**: Das SQE kodiert einen Schreib-Opcode. Der NVMe-Controller schreibt auf den Flash.
6. **Abschluss**: Der Schreibabschluss enthält einen Erfolgs-/Fehlerstatus sowie mögliche Fehlercodes des Flash-Controllers.

### 7.2 Schreibspezifische Sicherheitskontrollen

- **Eigenes Berechtigungsflag**: Schreiben erfordert `0x2000` bei `obj+0x4B8`, getrennt vom Leseflag `0x1000`. Ein leseberechtigter Prozess ist nicht notwendigerweise schreibberechtigt.
- **Gleiche Kanalbitmap**: Die 26-Bit-Kanalbitmap bei `obj+0x4B0` wird für Lese- und Schreibautorisierung gemeinsam genutzt.
- **Gleiche Validierung**: Die Flashbereichsprüfung ist richtungsunabhängig — Lese- und Schreibzugriffe laufen beide durch `IOC_validateFlashRange`.

---

## 8. NVMe-Einreichungs-/Abschlusswarteschlangen

### 8.1 Architektur der Submission Queue

Der NVMe-SQ-Zustand liegt bei `obj+0x2C0`, der Endzeiger bei `obj+0x2E4`. Die SQ-Basisadresse wird aus Hardware-Register `0x04468810` gelesen.

```c
// Aus IOC_execute:
func_0x04fbdefc(param_1 + 0x2C0, DAT_04468810 & 0x3FFFFFFF);
```

Die Maske `& 0x3FFFFFFF` weist auf eine 30-Bit-physische Adresse (1 GiB adressierbarer Bereich aus Sicht des NVMe-Controllers) hin.

**SQ-Platzprüfung** (`IOC_nvmDriverIsSqSpaceAvailable`, 0x04E28110):

```c
undefined4 IOC_nvmDriverIsSqSpaceAvailable(uint *param_1, uint param_2) {
    uVar1 = FUN_0501b118(param_1, param_2 & 0xFFFF, 2, &local_14);
    if ((int)uVar1 != 1) {
        local_14 = 0xFFFFFFFF;    // kein Platz verfügbar
    }
    return local_14;
}
```

Die SQ-Platzprüfung ruft `FUN_0501b118` mit einer Anforderung von 2 Slots auf. Ist kein Platz verfügbar, gibt sie `0xFFFFFFFF` zurück (Sentinel für „kein Platz“).

### 8.2 Verarbeitung der Completion Queue

`IOC_processNvmCompletions` (0x04C184D0) verarbeitet NVMe-CQ-Einträge:

```c
void IOC_processNvmCompletions(long param_1) {
    uVar4 = *(ulong *)(param_1 + 0x4D8);     // CQ-Zustand: Phase/Kopf/Ende gepackt
    uVar3 = (uint)uVar4;
    
    // Phasenbitprüfung: (head ^ (head >> 8)) & 0xFF != 0 bedeutet ausstehende Einträge
    if (((uVar3 ^ uVar3 >> 8) & 0xFF) != 0) {
        uVar8 = uVar4 >> 0x30;               // Consumer-Index (obere 16 Bit)
        uVar5 = (ulong)DAT_02060018;         // Hardware-CQ-Kopfzeiger
        uVar6 = DAT_02060018 & 0xFFFF;
        
        if (uVar6 != (ushort)(uVar4 >> 0x30)) {
            // CQ-Einträge vom Software-Kopf bis zum Hardware-Kopf durchlaufen
            while (true) {
                uVar1 = (uint)uVar4 & 0xFF;      // aktueller Index
                if (uVar1 == (uVar3 & 0xFF) || uVar7 == uVar6) break;
                
                // CQE lesen: Basis + (Index * Eintragsgröße) + 0x10
                // Eintragsgröße = (2 << (queue_depth_bits)) * 4
                uVar2 = *(uint *)(CQ_base + index_offset + 0x10);
                
                if ((2 < uVar2 >> 0x1E)) {       // Statusprüfung (obere 2 Bit)
                    // Abschluss verarbeiten
                    func_0x04c1d090(param_1 + 0x508,
                                   param_1 + 0x390,
                                   uVar2 & 0x7FFF);  // Befehls-ID (15 Bit)
                    
                    if ((uVar2 >> 0x19 & 1) != 0) {
                        // Consumer-Index vorrücken
                        uVar8 = (ulong)(uVar7 + 1 & 0xFFFF);
                    }
                }
                uVar4 = (ulong)(uVar1 + 1);       // nächster Eintrag
            }
            
            // CQ-Zustand aktualisieren: Flags erhalten, Kopfindex ändern
            *(ulong *)(param_1 + 0x4D8) =
                *(ulong *)(param_1 + 0x4D8) & 0xFFFFFFFF00FF
                | (ulong)((new_head & 0xFF) << 8)
                | new_consumer_idx << 0x30;
        }
    }
}
```

**CQ-Zustandswort** bei `obj+0x4D8` (gepackte 64 Bit):

| Bits | Feld |
|------|------|
| [7:0] | Phasen-/Statusbyte |
| [15:8] | Software-CQ-Kopfindex |
| [47:16] | Reserviert/Flags |
| [63:48] | Consumer-Index |

**CQ-Eintragsformat** (bei Offset +0x10 innerhalb des Eintrags):

| Bits | Feld |
|------|------|
| [14:0] | Befehls-ID (15 Bit) |
| [25] | Consumer-Vorrück-Flag |
| [31:30] | Statuscode (muss für Verarbeitung > 2 sein) |

Die CQ-Tiefe ist in Bits [23:21] des Zustandsworts als `2 << depth_bits` kodiert. Dadurch entstehen CQ-Größen von 4, 8, 16, 32 usw. Einträgen.

### 8.3 Weiterleitung des Befehlsabschlusses

Bei der Verarbeitung eines Abschlusses sucht `func_0x04c1d090` den ursprünglichen Befehl anhand seiner 15-Bit-Befehls-ID (`& 0x7FFF`) im Befehlsring bei `obj+0x390`. Die Befehls-ID verknüpft den Abschluss mit der ursprünglichen Anfrage und ermöglicht dem IOC, die Antwort an den richtigen Aufrufer weiterzuleiten.

Die Funktion `IOC_setCommandRingExecutingCommandCompleted` (0x04E282D0) löscht das Bit des Befehls in der Bitmap ausgeführter Befehle:

```c
void IOC_setCommandRingExecutingCommandCompleted(long param_1, uint param_2) {
    // Bit dieses Befehlsslots in der 11-Bit-Bitmap ausgeführter Befehle löschen
    *(ulong *)(param_1 + 0x4A8) =
        (uint)*(ulong *)(param_1 + 0x4A8)
        & (1 << (param_2 & 0x1F) ^ 0xFFFFFFFF)
        & 0x7FF;
    
    // Bits [27:24] des Status von Befehlsring B löschen
    *(ulong *)(param_1 + 0x310) =
        *(ulong *)(param_1 + 0x310) & 0xFFFFFFFFF0FFFFFF;
}
```

Die 11-Bit-Bitmap ausgeführter Befehle bei `obj+0x4A8` begrenzt die Zahl gleichzeitiger laufender Befehle auf 11 Slots (Bits 0–10, Maske `& 0x7FF`).

---

## 9. Ringpuffer-Infrastruktur

### 9.1 Layout der Ringstruktur

Jeder Ringpuffer verwendet einen 24-Byte-Header (0x18):

| Offset | Größe | Feld |
|--------|------|-------|
| `+0x00` | u64 | Konfiguration / Funktionszeiger |
| `+0x08` | u64 | Datenbasisadresse (Zeiger auf Ringspeicher) |
| `+0x10` | u16 | Elementanzahl (Kapazität) |
| `+0x12` | u16 | (Padding) |
| `+0x14` | u32 | Freilisten-Offset = (Anzahl * 16) - 8 |

### 9.2 Initialisierung

`IOC_ringInit` (0x04C17098):

```c
void IOC_ringInit(undefined8 *param_1, undefined8 param_2,
                  ushort param_3, undefined8 param_4) {
    *(ushort *)(param_1 + 2) = param_3;        // Elementanzahl
    *param_1 = param_4;                         // Konfiguration / Hashfunktion
    param_1[1] = param_2;                       // Datenbasisadresse
    
    // Freiliste beginnt bei Offset (Anzahl * 16 - 8) ab Datenbasis
    *(uint *)((long)param_1 + 0x14) = (uint)param_3 * 0x10 + -8;
    
    // Datenbereich mit 0xFF füllen (alle Einträge frei)
    memset(param_2, (ulong)param_3 << 3, 0xFF);
    
    // prev/next des letzten Elements auf sich selbst initialisieren
    uVar1 = *(ushort *)(param_1 + 2) - 1;
    *(last_element) = uVar1 | (uVar1 * 0x10000);
    
    // Alle Elemente in die Freiliste einfügen
    for (uVar2 = 0; uVar2 < param_3 - 1; uVar2++) {
        IOC_ringInsertFreeElement((long)param_1, uVar2);
    }
}
```

Jeder Ringeintrag belegt 8 Byte im Hashtabellenbereich (Schlüssel-Wert-Paare) und 4 Byte im Freilistenbereich. Die Freiliste verwendet eine doppelt verkettete Liste mit 16-Bit-prev-/next-Indizes, gepackt in 32-Bit-Wörter:

```
Freilisten-Eintrag (4 Byte): [prev:16][next:16]
```

### 9.3 Operationen der Freiliste

**Freies Element einfügen** (`IOC_ringInsertFreeElement`, 0x04C1712C):

```c
void IOC_ringInsertFreeElement(long param_1, ushort param_2) {
    ushort tail = *(short *)(param_1 + 0x10) - 1;     // letzter Slot
    long free_base = *(long *)(param_1 + 8) + *(uint *)(param_1 + 0x14);
    
    uint *tail_entry = (uint *)(free_base + tail * 4);
    uint old_tail = *tail_entry;
    
    // next des Endes auf neues Element setzen
    *(ushort *)((long)tail_entry + 2) = param_2;
    
    // prev-Eintrag von old_tail auf neues Element setzen
    *(ushort *)(free_base + ((old_tail >> 14) & 0x3FFFC)) = param_2;
    
    // Neues Element: prev=old_tail_next, next=tail
    *(uint *)(free_base + param_2 * 4) = (old_tail & 0xFFFF0000) | (uint)tail;
}
```

**Freies Element entfernen** (`IOC_ringRemoveFreeElement`, 0x04C17244):

```c
void IOC_ringRemoveFreeElement(long param_1, ulong param_2) {
    long free_base = *(long *)(param_1 + 8) + *(uint *)(param_1 + 0x14);
    uint entry = *(uint *)(free_base + (param_2 & 0xFFFF) * 4);
    
    ushort next = (ushort)entry;
    ushort prev = (ushort)(entry >> 16);
    
    // Verknüpfung lösen: next.prev = prev
    *(short *)(free_base + next * 4 + 2) = prev;
    // Verknüpfung lösen: prev.next = next
    *(short *)(free_base + prev * 4) = next;
    
    // Entferntes Element auf sich selbst verweisen lassen (nicht mehr in Liste)
    *(uint *)(free_base + (param_2 & 0xFFFF) * 4) =
        (uint)param_2 & 0xFFFF | (uint)param_2 << 16;
}
```

### 9.4 Adressierung der Ringelemente

`IOC_ringElementAddress` (0x04E28510) berechnet die physische Datenadresse für ein Ringelement:

```c
long IOC_ringElementAddress(uint *param_1, long param_2, int param_3) {
    uint uVar1 = *param_1;
    int block_size = IOC_flashBlockSizeDecode(param_1);
    return (ulong)(ushort)uVar1 + param_2 + (ulong)(uint)(block_size * param_3);
}
```

Die Adresse wird berechnet als `Basisoffset + Datenbasis + (Blockgröße * Elementindex)`. Die Blockgröße wird aus dem gepackten Feld im ersten Wort des Deskriptors dekodiert (Abschnitt 12.2).

---

## 10. Hashtabellen-Infrastruktur

Das IOC verwendet Hashtabellen zur Nachverfolgung laufender Befehle und ordnet Befehls-IDs Werten (etwa Ring-Slot-Indizes) zu. Die Hashtabelle nutzt denselben Datenspeicher wie der Ringpuffer: Die ersten `bucket_count` Einträge dienen als Hash-Buckets; der Überlaufbereich verwendet die Freiliste des Rings für Knoten der Kollisionskette.

### 10.1 Format der Hashtabelleneinträge

Jeder Eintrag ist 8 Byte (64 Bit) groß und folgendermaßen gepackt:

| Bits | Feld |
|------|------|
| [31:0] | Schlüssel (Befehls-ID / Suchschlüssel) |
| [47:32] | Wert (16 Bit — Ring-Slot, Befehls-Tag usw.) |
| [63:48] | Verkettungszeiger (16-Bit-Index; `0xFFFF` = Ende der Kette) |

### 10.2 Hashfunktion

Die Hashfunktion wird über einen Funktionszeiger aufgerufen, der bei Offset `+0x00` der Ring-/Hashstruktur gespeichert ist:

```c
uVar4 = (*(code *)*param_1)((ulong)param_2);    // hash(key)
```

Das Ergebnis wird per ganzzahligem Modulo `bucket_count` auf einen Bucket-Index reduziert:

```c
ushort bucket_count = *(ushort *)(param_1 + 2);
uint bucket = (hash & 0xFFFF) % bucket_count;
```

Da die Hashfunktion über einen Zeiger aufgerufen wird, würde eine Beschädigung der Struktur bei Offset 0 den Aufruf auf eine beliebige Funktion umlenken — ein Szenario ähnlich einer VTable-Beschädigung.

### 10.3 Einfügen

`IOC_hashTableInsert` (0x04C17168):

```c
void IOC_hashTableInsert(undefined8 *param_1, uint key, uint value) {
    uint bucket = hash(key) % bucket_count;
    uint64_t existing = table[bucket];
    
    if ((int)existing == -1) {
        // Leerer Bucket: direkt speichern
        table[bucket] = (key) | (value << 32) | 0xFFFF000000000000;
    } else {
        // Kollision: Überlaufknoten aus Freiliste allokieren
        ushort node = IOC_ringPeekLastElement(ring);
        IOC_ringRemoveFreeElement(ring, node);
        
        // Neuer Bucket-Kopf verweist auf Überlauf; alter Eintrag wandert in Überlauf
        table[bucket] = key | (value << 32) | ((uint64_t)node << 48);
        overflow[node] = existing;    // alter Eintrag wird Kettenende
    }
}
```

**Kollisionsauflösung**: Verkettung mit offenen Ketten. Neue Einträge kommen an den Bucket-Kopf; bestehende Einträge werden in den Überlaufbereich verschoben. Der Verkettungszeiger in Bits [63:48] zeigt auf den nächsten Überlaufknoten. `0xFFFF` beendet die Kette.

### 10.4 Nachschlagen

`IOC_hashTableLookup` (0x04C17280):

```c
undefined4 IOC_hashTableLookup(undefined8 *param_1, int search_key) {
    uint bucket = hash(search_key) % bucket_count;
    
    do {
        entry = table[index];
        index = bucket_count + (entry >> 48);    // Kette verfolgen
    } while ((int)entry != search_key && entry >> 48 != 0xFFFF);
    
    if ((int)entry == search_key)
        return (uint)(entry >> 32);    // Wertfeld
    else
        return 0xFFFFFFFF;             // nicht gefunden
}
```

**Sicherheitshinweis (S-11)**: Die Schleife hat weder Iterationszähler noch Zykluserkennung. Ein beschädigter Verkettungszeiger, der einen Zyklus erzeugt, würde die A53 bei EL3 unbegrenzt aufhängen.

### 10.5 Find (Iterator)

`IOC_hashTableFind` (0x04C172F4) ist eine zustandsbehaftete Suche, die Iteratorzustand für nachfolgende Vorgänge speichert:

```c
void IOC_hashTableFind(long *state, undefined8 *table, int search_key) {
    uint bucket = hash(search_key) % bucket_count;
    
    state[1] = search_key;                                // Suchschlüssel speichern
    *state = table_base + bucket_count * 8;               // Überlaufbasis
    state[2] = table[bucket];                             // aktueller Eintrag
    
    if ((int)state[2] == search_key) return;              // im Bucket gefunden
    
    // Kette durchlaufen
    do {
        if (chain_link == 0xFFFF) {
            *(uint *)(state + 2) = 0x8FFFFFFF;            // Sentinel: nicht gefunden
            return;
        }
        entry = overflow[chain_link];
        state[2] = entry;
    } while ((int)entry != search_key);
}
```

Der Sentinelwert `0x8FFFFFFF` bedeutet „nicht gefunden“ und ist von gültigen Einträgen unterscheidbar, da Bit 31 gesetzt ist.

### 10.6 Entfernen

`IOC_hashTableRemove` (0x04C173B0) entfernt einen Eintrag, der sowohl Schlüssel als auch Wert entspricht:

```c
void IOC_hashTableRemove(undefined8 *param_1, int key, uint value) {
    uint bucket = hash(key) % bucket_count;
    
    // Kette durchlaufen; vorherigen Eintrag zum Entfernen der Verknüpfung speichern
    do {
        if ((int)entry == key && (entry >> 32 & 0xFFFF) == (value & 0xFFFF)) {
            // Treffer — Verknüpfung lösen
            if (is_bucket_head) {
                if (chain_link == 0xFFFF) {
                    // Einziger Eintrag des Buckets: auf -1 setzen
                    table[bucket] = 0xFFFFFFFFFFFFFFFF;
                } else {
                    // Nächsten Ketteneintrag zum Bucket-Kopf machen
                    table[bucket] = overflow[chain_link];
                    IOC_ringInsertFreeElement(ring, chain_node);
                }
            } else {
                // Mittleres/letztes Element der Kette lösen und Knoten freigeben
                IOC_ringInsertFreeElement(ring, current_node);
                // Verkettungszeiger des vorherigen Eintrags aktualisieren
                prev.chain_link = current.chain_link;
            }
            return;
        }
    } while (true);    // !! nicht begrenzt — S-11
}
```

**Sicherheitshinweis**: Da die `do { ... } while (true)`-Schleife nur durch `return` endet, kann diese Funktion nicht terminieren, wenn der Schlüssel nicht gefunden wird und die Kette zirkulär ist.

---

## 11. SRAM-Cache-Schicht

### 11.1 Referenzzählung

Der SRAM-Cache verwendet bytegroße Referenzzähler, deren oberes Bit als Flag dient:

| Bit | Feld |
|-----|------|
| [6:0] | Referenzzähler (0–127) |
| [7] | Verwaltungsflag (gesetzt = Eintrag wird verwaltet/nachverfolgt) |

**Dekrementieren** (`IOC_sramCacheRefDecrement`, 0x04E284C8):

```c
bool IOC_sramCacheRefDecrement(uint *param_1, uint param_2) {
    byte *ref_ptr = (byte *)(param_1 + param_2 + 4);  // ref bei Basis + Offset + 4
    byte ref = *ref_ptr;                                // LESEN
    
    if ((ref & 0x7F) != 0) {
        if (ref == 0x81) {
            // Flag gesetzt + letzte Referenz: Bereinigung auslösen
            FUN_04e55928(param_1, param_2);
        } else {
            *ref_ptr = ref - 1;                         // SCHREIBEN (nicht atomar!)
        }
    }
    return (ref & 0x7F) != 0;    // true, wenn der Wert vorher ungleich null war
}
```

**Analyse des kritischen Pfads**:

- `ref == 0x81`: Flag (0x80) + Zählerstand 1 löst `FUN_04e55928` aus. Diese Bereinigungsfunktion gibt den Cache-Eintrag frei und aktualisiert Verwaltungsbitmaps.
- `ref == 0x01`: Zählerstand 1 ohne Flag. Dekrement ergibt `0x00` (Zähler 0, Flag nicht gesetzt). Der Eintrag kann zurückgewonnen werden.
- `ref == 0x80`: Flag gesetzt, Zähler 0. Die Prüfung `(ref & 0x7F) != 0` ist falsch, daher geschieht nichts — Dekrement eines verwalteten Eintrags mit Zähler 0 ist ein No-op.

**Sicherheitslücke (S-12)**: Die Read-Modify-Write-Sequenz (`ref` lesen, dann `ref-1` schreiben) ist nicht atomar. Es gibt weder LDREX/STREX-Paar für exklusives Laden/Speichern noch Spinlock oder Interrupt-Deaktivierung. Zwei gleichzeitige Dekremente können:
- beide `ref=0x81` lesen und beide Bereinigung aufrufen → Double-Free
- beide `ref=2` lesen und beide `1` schreiben → Referenzverlust

### 11.2 Blockverwaltung

Cacheblöcke werden über `IOC_ringElementAddress` adressiert:

```c
address = base_offset + data_base + (block_size * element_index)
```

Dabei ist `block_size` aus einem gepackten Konfigurationswort dekodiert (Abschnitt 12.2). Dadurch erhält jeder Cache-Eintrag einen Slot fester Größe in einem zusammenhängenden SRAM-Bereich.

### 11.3 Verdrängung

Erreicht der Referenzzähler eines Cache-Eintrags null (oder null bei gelöschtem Flag), kann der Eintrag verdrängt werden. Die Bereinigungsfunktion `FUN_04e55928` (wird bei `ref == 0x81` aufgerufen):
- setzt den Inhalt des Cache-Eintrags auf null
- aktualisiert eine Verwaltungsbitmap bei `param_1 + 2`
- gibt den Slot des Eintrags an den freien Pool zurück

Die Bitmapmanipulation in der Bereinigungsfunktion ist ebenfalls nicht atomar und verstärkt dadurch das Rennrisiko aus S-12.

---

## 12. Flashbereichsprüfung

### 12.1 Validierungslogik

`IOC_validateFlashRange` (0x04E28398) erzwingt drei Prüfungen:

```c
int IOC_validateFlashRange(long param_1, ulong offset, ulong size,
                           uint param_4, uint param_5) {
    // PRÜFUNG 1: Hauptschalter
    if ((*(byte *)(param_1 + 0x3EDC) >> 2 & 1) == 0) {
        return 0;    // Flash-Zugriff deaktiviert — still verweigern
    }
    
    // PRÜFUNG 2: Seitenausrichtung (18-Bit-Grenze)
    if ((size >> 18 & 0x3FFF) != 0) {
        return 5;    // Nicht ausgerichtet — Fehlercode 5
    }
    
    // PRÜFUNG 3: Bereichsgrenze
    ulong last_byte = (ulong)((int)size - 1);
    int result1 = FUN_04e337dc(param_1, offset, param_4, param_5);
    
    if ((offset & 0x3FFFF) + last_byte < 0x40000) {
        result2 = 0;    // innerhalb eines einzelnen 256-KiB-Blocks
    } else {
        // Überschreitet 256-KiB-Grenze: auch Endadresse prüfen
        result2 = FUN_04e337dc(param_1, last_byte + offset, param_4, param_5);
    }
    
    if (result1 != 0) result2 = result1;
    return result2;
}
```

**Validierungsparameter**:

| Prüfung | Bedingung | Grenze |
|-------|-----------|-------|
| Hauptschalter | Bit 2 von `obj+0x3EDC` | Ein/Aus-Sperre |
| Seitenausrichtung | `size >> 18 & 0x3FFF == 0` | 256-KiB-Ausrichtung (Bits [31:18] müssen null sein) |
| Bereichsgröße | `(offset & 0x3FFFF) + (size-1) < 0x40000` | Maximal 256 KiB pro Vorgang |
| Grenzüberschreitung | Anfang und Ende werden validiert | Über `FUN_04e337dc` |

Die Funktion `FUN_04e337dc` führt anhand von `param_4` und `param_5` zusätzliche Prüfung je Block durch (wahrscheinlich NSID-/Partitionsprüfungen).

### 12.2 Dekodierung der Blockgröße

`IOC_flashBlockSizeDecode` (0x04E28540) interpretiert ein gepacktes Konfigurationswort, um die Flash-Blockgröße zu bestimmen:

```c
int IOC_flashBlockSizeDecode(uint *param_1) {
    uint field = *param_1 >> 24 & 0xF;        // 4-Bit-Größencode (Bits [27:24])
    int size = 1 << field;                     // Zweierpotenz als Basisgröße
    
    if ((*param_1 & 0x10000000) != 0) {        // Bit 28 = Flag für keine Zweierpotenz
        size = 9 << ((field - 3) & 0x1F);     // 9 * 2^(field-3)
    }
    return size;
}
```

**Blockgrößentabelle** (abgeleitet):

| Bits [27:24] | Bit 28=0 (Zweierpotenz) | Bit 28=1 (keine Zweierpotenz) |
|--------------|------------------------|---------------------------|
| 0 | 1 | 9 >> 3 (ungültig) |
| 1 | 2 | 9 >> 2 (ungültig) |
| 2 | 4 | 9 >> 1 (ungültig) |
| 3 | 8 | 9 |
| 4 | 16 | 18 |
| 5 | 32 | 36 |
| 6 | 64 | 72 |
| 7 | 128 | 144 |
| 8 | 256 | 288 |
| 9 | 512 | 576 |
| 10 | 1024 | 1152 |
| 11 | 2048 | 2304 |
| 12 | 4096 | 4608 |

Der Modus ohne Zweierpotenz (`bit 28 = 1`) erzeugt Vielfache von 9, was wahrscheinlich Sektoren mit Metadaten entspricht (512-Byte-Sektor + Overhead = 576 Byte usw.).

---

## 13. AUTHID-Autorisierung für Flash

### 13.1 Architektur der Sperren

Flash-Vorgänge durchlaufen **zwei** AUTHID-Sperren sowie eine Audit-Sperre:

```
Eingehender Flash-Befehl
       |
       v
  [Sperre 1] IOC_authidGatedFlashDispatch (0x04C19124)
       |-- Berechtigungsflags prüfen (0x1000 oder 0x2000)
       |-- Kanalbitmap prüfen
       |
       v
  [Sperre 2] IOC_executePipelineLoop (0x04C19254)
       |-- obj+0x4B8 != 0 prüfen (irgendeine Berechtigung)
       |-- Kanalbitmap prüfen
       |
       v
  [Audit] IOC_authidGatedAuditTrace
       |-- Befehl protokollieren, wenn Audit aktiviert
       |
       v
  Flash-Vorgang wird fortgesetzt
```

### 13.2 Sperre 1: Flash-Dispatch

`IOC_authidGatedFlashDispatch` (0x04C19124) ist die primäre Autorisierungsprüfung:

```c
uint IOC_authidGatedFlashDispatch(long param_1, int param_2,
    undefined8 param_3, undefined4 param_4, ulong param_5) {
    
    uint channel = (param_5 >> 27) & 0x1F;     // 5-Bit-Kanal (0–25)
    uint flags = (uint)(param_5 >> 9) & 0x7FFFFF
                 & ((uint)param_5 >> 14 ^ 0xFFFFFFFF);
    
    // Statistiken je Kanal aktualisieren
    func_0x04fb28e4(param_1 + channel * 12 + 0x344,
                    (uint)param_5 >> 16 & 0x7FF,
                    flags & 1);
    
    // Autorisierung für bestimmte Befehls-Untertypen überspringen
    if ((param_5 & 0x300) == 0x100) {
        return flags & 1;
    }
    
    // Erforderliche Berechtigung bestimmen
    uint64_t required = 0x1000;         // Flash-Lesen
    if ((param_5 & 0x200) != 0) {
        required = 0x2000;              // Flash-Schreiben
    }
    
    // Autorisierungsprüfung
    if (((required & *(uint64_t *)(param_1 + 0x4B8)) != 0) &&
        ((1 << channel & (uint)*(uint64_t *)(param_1 + 0x4B0) & 0x3FFFFFF) != 0)) {
        // AUTORISIERT: Ereignis protokollieren
        IOC_traceEventCapture(param_1, &config, param_2, param_3, param_4, param_5);
    }
    
    return flags & 1;
}
```

**Wichtige Beobachtungen**:

- **Befehlsbits [9:8]**: Der Wert `0x100` (Bit 8 gesetzt, Bit 9 gelöscht) umgeht die Autorisierungsprüfung vollständig. Dies scheint ein Status-/Metadatenvorgang zu sein, der keine Flash-Berechtigungsflags benötigt.
- **Bit 9**: Bestimmt die Richtung Lesen (0) bzw. Schreiben (1).
- **Kanal**: In Bits [31:27] kodiert; unterstützt bis zu 26 Kanäle (durch `& 0x3FFFFFF` maskiert).
- **Statistikaktualisierung**: Jeder Befehl, autorisiert oder nicht, aktualisiert Statistiken pro Kanal bei `obj + channel*12 + 0x344`.

### 13.3 Sperre 2: Pipelineschleife

`IOC_executePipelineLoop` (0x04C19254) führt eine sekundäre Autorisierungsprüfung aus:

```c
// Aus IOC_executePipelineLoop:
if (*(long *)(param_1 + 0x4B8) == 0) {
    puVar17 = NULL;    // keine Berechtigung -> keine Pipeline-Vorgänge
} else {
    puVar17 = NULL;
    if (((uint)(1L << (channel & 0x3F)) &
         (uint)*(uint64_t *)(param_1 + 0x4B0) & 0x3FFFFFF) != 0) {
        puVar17 = &LAB_04c1a234;    // Trace-Handler setzen
    }
}
```

Diese Prüfung kontrolliert die gesamte Pipelineschleife. Ist `obj+0x4B8` null (keine Berechtigung), gibt die Pipeline einen Null-Handler zurück und führt effektiv keine Vorgänge aus. Ist der Kanal nicht in der Bitmap enthalten, bleibt der Trace-Handler null (keine Ereignisprotokollierung für nicht autorisierte Kanäle).

### 13.4 Layout der Berechtigungsflags

Das Wort `obj+0x4B8` dient sowohl als AUTHID-Identität als auch als Berechtigungsflags:

| Bit(s) | Berechtigung |
|--------|------------|
| 5 | Audit-Protokoll aktiviert (S-13: Löschen unterdrückt das gesamte Audit) |
| 12 (0x1000) | Flash-Leseautorisierung |
| 13 (0x2000) | Flash-Schreibautorisierung |
| Sonstige | AUTHID-Identitätsbits (durch kernel-seitige Sperren geprüft) |

### 13.5 Analyse der Umgehung

Die AUTHID-Sperren lesen `obj+0x4B0` und `obj+0x4B8` — Felder der gemeinsam genutzten `softc`-Struktur im ungeschützten Speicher (siehe S-01, S-10). Konkrete Umgehungsvektoren:

1. **softc-Beschädigung**: Kann eine DMA-Schreibprimitive (S-03, S-14) die softc-Struktur adressieren, kann ein Angreifer `obj+0x4B8 |= 0x3000` setzen (Lesen und Schreiben aktivieren) und `obj+0x4B0 = 0x3FFFFFF` (alle Kanäle).
2. **Befehlsbit-Manipulation**: Befehle mit Bits [9:8] = `0b01` (Wert `0x100`) überspringen Sperre 1 vollständig.
3. **TOCTOU zwischen Sperren**: softc-Werte könnten sich zwischen Sperre 1 (Dispatch) und Sperre 2 (Pipeline) ändern. In diesem Zeitfenster zwischen Prüfung und Nutzung werden möglicherweise nicht konsistente Werte gelesen.
4. **Kein Widerruf**: Die 26-Bit-Bitmap ist statisch. Einmal gewährter Kanalzugriff bleibt für die gesamte Sitzung bestehen; der Kernel kann einzelne Kanäle nicht widerrufen.

---

## 14. Bandbreite und Leistung

### 14.1 Bandbreitenzähler

`IOC_bandwidthCounterUpdate` (0x04E286CC) verfolgt den Durchsatz je Kanal:

```c
void IOC_bandwidthCounterUpdate(long param_1, ulong channel, uint *param_3) {
    ushort *counter = (ushort *)(param_1 + channel * 2 + 0x1556);
    uint limit = *(uint *)(param_1 + channel * 12 + 0x1304);
    
    uint new_count = (uint)*counter + (*param_3 & 0xF) + 1;
    
    ushort adjustment = 0;
    if ((limit & 0xFFFF) < new_count) {
        adjustment = ~(ushort)limit;    // am Limit sättigen
    }
    *counter = adjustment + (short)new_count;
}
```

**Bandbreitennachverfolgung pro Kanal**:

| Offset | Größe | Stride | Feld |
|--------|------|--------|-------|
| `obj+0x1304` | u32 | 12 Byte | Bandbreitenlimit (untere 16 Bit) |
| `obj+0x1556` | u16 | 2 Byte | aktueller Bandbreitenzähler |

Der Zähler steigt bei jedem Vorgang um `(command_field & 0xF) + 1`. Überschreitet er das Limit, wird er durch Addition von `~limit` sättigend angepasst (effektiv Überlauf auf null oder nahe null). Dies stellt einen Drosselmechanismus mit gleitendem Fenster bereit.

Die Extraktion `& 0xF` aus dem Befehlsparameter deutet auf eine 4-Bit-Kodierung der Übertragungsgröße hin: Jeder Schritt entspricht einer Bandbreiteneinheit (wahrscheinlich einem Flash-E/A-Block oder einer Seite). Der 16-Bit-Zählerbereich (0–65535) und Limits pro Kanal ermöglichen eine fein abgestufte Durchsatzkontrolle je Kanal.

### 14.2 Integration des Hardware-Timers

Der Hardware-Timer (`IOC_hwTimerRead64`, liest Register `0x0201005C`/`0x02010058`) wird beim Eintritt in `IOC_commandDispatch10way` abgetastet und liefert Zeitstempel mit Mikrosekundenauflösung für jeden Befehls-Dispatch. Das ermöglicht:

- **Latenzmessung**: Zeit zwischen Befehls-Dispatch und Abschluss
- **Ratenbegrenzung**: Zeitbasierte Durchsetzung in Verbindung mit Bandbreitenzählern
- **Fehlersuche**: Rekonstruktion des Befehlszeitstrahls

### 14.3 Bereitschaft des Gerätekanals

`IOC_isDeviceChannelReady` (0x04E28618) prüft, ob ein bestimmter Gerätekanal neue Befehle annehmen kann:

```c
byte IOC_isDeviceChannelReady(long param_1) {
    if (1 << (*(byte *)(param_1 + 0x17) & 0x1F)
        == (uint)*(byte *)(param_1 + 0x1A)) {
        return 0;    // Kanal ausgelastet
    } else {
        bool busy = FUN_04e50edc(param_1);
        return (busy ^ 0xFF) & 1;    // 1 = bereit, 0 = beschäftigt
    }
}
```

Die Prüfung vergleicht einen bitverschobenen Kanalindex (`1 << channel_id`) mit einer Bereitschaftsmaske bei Offset `+0x1A`. Stimmen sie überein, ist der Kanal ausgelastet. Andernfalls bestimmt eine zusätzliche Hardware-/Firmwareprüfung (`FUN_04e50edc`), ob der Kanal beschäftigt ist.

---

## 15. Sicherheitsbefunde

### 15.1 S-01 (Hoch): AUTHID-Sperren lesen ungeschütztes softc

**Funktionen**: `IOC_authidGatedFlashDispatch` (0x04C19124), `IOC_executePipelineLoop` (0x04C19254)

Beide IOC-AUTHID-Sperren lesen Berechtigungsflags bei `obj+0x4B8` und die Kanalbitmap bei `obj+0x4B0`. Diese Felder liegen in der `softc`-Struktur (private Treiberdaten), die in ungeschütztem Kernel-Speicher angelegt wird. Der Kernel hat vollständigen Lese-/Schreibzugriff auf diese Felder.

**Auswirkung auf Flash**: Ein Angreifer mit einer Kernel-Schreibprimitive kann:
- `obj+0x4B8 |= 0x3000` setzen, um sowohl Flash-Lese- als auch Flash-Schreibberechtigung zu gewähren
- `obj+0x4B0 = 0x3FFFFFF` setzen, um alle 26 Kanäle zu autorisieren
- danach passieren beide Sperren jeden Flash-Befehl

Der dekompilierte Code bestätigt, dass diese Felder durch keine Integritätsprüfung (MAC, Signatur oder versiegelter Speicher) geschützt werden. Die A53 vertraut den Werten unverändert.

### 15.2 S-11 (Mittel): Nicht begrenzte Hashtabellen-Kollisionsketten

**Funktionen**: `IOC_hashTableLookup` (0x04C17280), `IOC_hashTableRemove` (0x04C173B0), `IOC_hashTableFind` (0x04C172F4)

Alle drei Funktionen zum Durchlaufen der Hashtabelle verwenden nicht begrenzte Schleifen:

```c
// IOC_hashTableLookup
do {
    entry = *(table_base + index * 8);
    index = bucket_count + (entry >> 48);
} while ((int)entry != search_key && entry >> 48 != 0xFFFF);
```

```c
// IOC_hashTableRemove
do {
    // Kette durchlaufen, Schlüssel UND Wert vergleichen
} while (true);   // nur return-Anweisungen beenden die Schleife
```

**Angriffsvektor**: Wird eine Hashkette zu einem Zyklus beschädigt (z. B. durch DRAM-Beschädigung infolge S-04 PTE-TOCTOU oder durch S-10-softc-Beschädigung im Datenbereich der Hashtabelle), terminiert die Schleife nicht. Da die A53 auf EL3 (höchste ARM-Berechtigung) läuft, blockiert ein solcher Hänger systemweit alle IOMMU- und NVMe-Vorgänge.

**Zusätzlicher Vektor**: Die Hashfunktion wird über einen Funktionszeiger aufgerufen (`*(code *)*param_1`). Eine Beschädigung dieses Zeigers könnte das Hashing auf eine vom Angreifer kontrollierte Funktion umleiten, die alle Schlüssel demselben Bucket zuordnet und so auch ohne zyklische Verknüpfungen die Kettenlänge maximiert.

### 15.3 S-12 (Mittel): Nicht-atomarer SRAM-Cache-Referenzzähler

**Funktion**: `IOC_sramCacheRefDecrement` (0x04E284C8)

Der dekompilierte Code zeigt eine klassische nicht-atomare Read-Modify-Write-Operation:

```c
byte *ref_ptr = (byte *)(param_1 + param_2 + 4);
byte ref = *ref_ptr;         // LESEN
if ((ref & 0x7F) != 0) {
    if (ref == 0x81) {
        FUN_04e55928(param_1, param_2);    // bereinigen
    } else {
        *ref_ptr = ref - 1;               // SCHREIBEN (nicht atomar)
    }
}
```

Es werden keine LDREX/STREX-Instruktionen für exklusiven ARM-Zugriff verwendet. Es gibt weder Spinlock noch Interrupt-Deaktivierungsumhüllung. Der 7-Bit-Zähler (Maximum 127) reicht für Systeme mit vielen gleichzeitigen Referenzen nicht aus.

**Rennbedingungen**:

| Szenario | Anfangswert | Thread A liest | Thread B liest | Thread A schreibt | Thread B schreibt | Ergebnis |
|----------|---------|----------------|----------------|-----------------|-----------------|--------|
| Double-Free | 0x81 | 0x81 | 0x81 | cleanup() | cleanup() | doppelte Freigabe |
| Dekrement verloren | 0x02 | 0x02 | 0x02 | 0x01 | 0x01 | Zähler=1, sollte 0 sein |
| Überlauf | 0x7F | — | — | +1 = 0x80 | — | Flag gesetzt, Zähler=0 |

Die Bereinigungsfunktion `FUN_04e55928` ändert Verwaltungsbitmaps, die ebenfalls nicht gegen gleichzeitigen Zugriff geschützt sind, und verstärkt so das Rennen.

### 15.4 S-13 (Mittel): Unterdrückung des Audit-Protokolls

**Funktion**: `IOC_authidGatedAuditTrace` (wird aus `IOC_executePipelineLoop` aufgerufen)

Die Pipelineschleife ruft `IOC_authidGatedAuditTrace` sowohl bei Erfolg als auch bei Fehler auf:

```c
// Bei Pipelinefehler:
IOC_authidGatedAuditTrace(param_1, (long)param_2,
    channel, target_channel, local_64, error_code);

// Bei bestimmtem Erfolgsfall (0x2000000000007FFF):
IOC_authidGatedAuditTrace(param_1, (long)param_2,
    channel, target_channel, local_64, result);
```

Die Audit-Funktion selbst wird jedoch durch AUTHID-Berechtigungsflags kontrolliert (siehe S-13 im Hauptbericht zu Sicherheitsbefunden). Beschädigt ein Angreifer `obj+0x4B8`, sodass Bit 5 gelöscht wird, kann er:
1. sich Flash-Lese-/Schreibberechtigung geben (Bits 12–13)
2. gleichzeitig die gesamte Audit-Protokollierung unterdrücken (Bit 5)
3. beliebige Flash-Vorgänge spurlos ausführen

Die Kombination von S-01 (softc-Beschädigung) und S-13 (Audit-Unterdrückung) ermöglicht unauffällige Flash-Manipulation.

---

## 16. Querverweise

### 16.1 Zugehörige Dokumente

| Dokument | Relevanz |
|----------|-----------|
| `A53_SECURITY_FINDINGS_EN.md` | Hauptbericht zu Sicherheitsbefunden (S-01 bis S-18) |
| `A53_KERNEL_INTERFACE_MAP_EN.md` | Kernel-seitige `/dev/a53mm`- und SDBGP-Schnittstellen |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` | Layout des physischen Adressraums (NVMe-Registerzuordnung) |
| `A53_CAMPAIGN_STATE_20261116_EN.md` | Forschungsfortschritt und nächste Schritte |
| `X86_A53_RAM_ACCESS_MODEL_EN.md` | Host-seitiger Speicherzugriff auf A53-Bereiche |
| `DMAP_FINDINGS_REPORT_EN.md` | Messung der dmap-Basis und Seitentabellendurchläufe |
| `A53_MMU_UNLOCK_PLAN_EN.md` | A53-MMU-Analyse (Übersetzungstabellen der ersten Stufe) |
| `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` | Entropieanalyse des DRAM-Dumps |

### 16.2 Wichtige Querverweise

**Gemeinsame Infrastruktur von IOC und MMC**:
- Beide Subsysteme teilen dieselbe `softc`-Struktur (Offsets +0x4B0, +0x4B8).
- Beide verwenden identische Hashtabellenimplementierungen (gleiche Kollisionskettenstruktur).
- Beide sind von S-01 (AUTHID aus ungeschütztem softc) und S-11 (unbegrenzte Ketten) betroffen.

**IOC und Kernel-Schnittstelle**:
- Der Kernel kommuniziert über einen gemeinsam genutzten Ringpuffer bei gemessener Host-PA `0x15E40000`.
- Befehle gelangen über `/dev/a53mm`-ioctl `0xC030AC03` (call_indirect) hinein.
- AUTHID wird beim Öffnen des Geräts aus `ucred+0xBC` erfasst und in `softc+0x4B8` gespeichert.

**IOC und NVMe-Hardware**:
- Controllerregister bei `0x04468800`–`0x04468814` (durch Syshub-TLB abgebildet)
- Kopf der Abschlusswarteschlange bei `0x02060018`
- Hardware-Timer bei `0x0201005C`/`0x02010058`

**IOC und ZCN-Kryptografie**:
- Flash-Daten werden vor/nach NVMe-Vorgängen über ZCN ver- bzw. entschlüsselt.
- ZCN-PASID-Isolation (S-15) ist eine separate Sperre neben den IOC-AUTHID-Sperren.
- Flash-Integrität verwendet SHA-256 (S-18), obwohl die Bezeichnungen SHA-3 nahelegen.

---

*Ende des Dokuments.*
