# A53-ZCN-Kryptografie-Engine — Architektur, Schlüsselverwaltung und Kryptografie-Pipeline

**Ziel**: Sicherer ARM-Cortex-A53-Coprozessor der PlayStation 5 (Aeolia/Belize) — ZCN-Subsystem  
**Firmware**: 13.60 Retail (Live-SRAM) + 01.00 (DWARF-Symbole)  
**Datum**: 2026-11-17  
**Einstufung**: Bug-Bounty-Bericht — Sicherheitsanalyse  
**Begleitdokumente**: `A53_SECURITY_FINDINGS_EN.md` (S-15 bis S-18), `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md`, `A53_KERNEL_INTERFACE_MAP_EN.md`, `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md`

---

## Inhaltsverzeichnis

1. [Zusammenfassung](#1-zusammenfassung)
2. [Hardwarearchitektur](#2-hardwarearchitektur)
3. [Kryptografiealgorithmen](#3-kryptografiealgorithmen)
4. [Schlüsselverwaltung](#4-schlüsselverwaltung)
5. [DMA-Datenpfad](#5-dma-datenpfad)
6. [Befehlspipeline](#6-befehlspipeline)
7. [PSP-Kommunikation](#7-psp-kommunikation)
8. [AUTHID-Autorisierung](#8-authid-autorisierung)
9. [Firmware-Klassenhierarchie](#9-firmware-klassenhierarchie)
10. [Sicherheitsbefunde](#10-sicherheitsbefunde)
11. [Korrelation mit Entropieanalyse](#11-korrelation-mit-entropieanalyse)
12. [Querverweise](#12-querverweise)

---


<a id="1-executive-summary"></a>
## 1. Zusammenfassung

Die **ZCN**-Engine (Zcrypt/Compression/NVMe) ist der Hardware-Kryptografie-Beschleuniger im Titania-SoC der PS5. Verwaltet wird er vom ARM-Cortex-A53-Sicherheits-Coprozessor auf Exception Level 3 (EL3). Die Engine ist der einzige Pfad für alle Ver- und Entschlüsselungsvorgänge des Flash-Speichers und verarbeitet die Kryptografie-Pipeline, die jedes Byte schützt, das auf den NVMe-Flash der PS5 geschrieben oder von ihm gelesen wird.

Die Symbol- und Dekompilierungsbelege beschreiben Schnittstellen für AES-XTS, SHA-256, CMAC, ZLIB und Key Material Blocks (KMB). In den untersuchten Erfassungen wurden keine erweiterten AES-128/256-Schlüsselpläne gefunden. Dieser negative Scan beweist für sich genommen weder, dass alle Schlüssel ausschließlich in Hardware vorliegen, noch dass in der Firmware nie eine Schlüsselerweiterung stattfindet, noch dass jeder Dump mit hoher Entropie eine ZCN-Ausgabe ist.

Die Engine nutzt 19 virtuelle Warteschlangen (VQ) zur Befehlsübermittlung und drei DMA-Engines (IDMA, ODMA, PTDMA) für den Datentransport. Die PASID-basierte Isolation soll Befehle aus unterschiedlichen Adressräumen voneinander trennen. Die Analyse ergab jedoch, dass ein Befehl-Privilegienbit (Bit 26) diese Isolation umgehen kann (Befund S-15, hohe Schwere).

Dieses Dokument führt Befunde aus der Dekompilierung des Live-SRAM (FW 13.60), DWARF-Debugsymbolen (FW 01.00), der Analyse von Hardware-Registern und 238 MB DRAM-Dumpdaten zusammen.

**Hinweis zum Umfang der Speicherkarte (2026-11-17):** Die ZCN-Klassen und Kryptografiepfade der Firmware weisen für sich genommen keine bestimmte host-seitige Allokation als ZCN-Eingabe oder -Ausgabe aus. Für das erfasste `mmdriverparam`, die Bereiche hoher Entropie in `pagetable2nd`/`mmprivate` und mögliche Controller-Dumps ist in den derzeitigen Belegen zur Speicherkarte keine verifizierte Zeiger-/Datenflusskette zu dieser Engine vorhanden. Ihre Entropie beweist weder Verschlüsselung noch Kompression noch die Zuordnung zu einem Schlüssel-Slot.

---

<a id="2-hardware-architecture"></a>
## 2. Hardwarearchitektur

### 2.1 MMIO-Registerkarte

Die ZCN-Engine belegt einen dedizierten MMIO-Bereich ab der Basisadresse `0x022E0000`.

| Adresse | Register | Funktion | Zugriff |
|---------|----------|----------|--------|
| `0x022E0000` | ZCN Base | Engine-Basis / Status | R/W |
| `0x022E000C` | Mp4ZcnReqID_Config0 | Konfiguration des Request-ID-Filters 0 | R/W |
| `0x022E0010` | Mp4ZcnReqID_Config1 | Konfiguration des Request-ID-Filters 1 | R/W |
| `0x02290000` | Completion Status | PTDMA-Abschlussstatus-Byte | Lesen |
| `0x022902A8` | Ring Size | PTDMA-Ringgrößenregister (& 0x7FFF) | Lesen |
| `0x022902B4` | Producer Index | PTDMA-Producer-Index (& 0x7FFF) | Lesen |
| `0x022902F8` | Error Flags | Fehler-/Statusflags (Muster 0x800C0000) | Lesen |

### 2.2 BAR2-Doorbell-Register

Das ZCN-PCIe-Gerät stellt BAR2-gemappte Register bereit, die als Hardware-Doorbell für die Kommunikation von x86 zur A53 dienen:

| BAR2-Offset | Richtung | Zweck |
|-------------|-----------|---------|
| `0xF6000` | Schreiben | Doorbell-Auslöser (Befehlswert, z. B. `0x20303000`) |
| `0xF7000` | Schreiben | IOMMU-Bufferadresse [63:32] |
| `0xF8000` | Schreiben | IOMMU-Bufferadresse [31:0] |
| `0xF9000` | Schreiben | Bufferkapazität in Bytes |

Der x86-Kernel löst die Verarbeitung durch die A53 aus, indem er die IOMMU-Adresse eines Befehlsbuffers in die BAR2-Register schreibt und anschließend den Befehlswert an die Doorbell bei `0xF6000` schreibt. Die A53-Firmware übersetzt die IOMMU-Adresse über ihren Syshub-TLB, um den physischen Buffer zu finden.

### 2.3 Virtuelle Warteschlangen (VQs)

Die ZCN-Engine bietet **19 virtuelle Warteschlangen** zur Befehlsübermittlung. Jede VQ ist ein unabhängiger Befehlskanal mit eigenem Einreichungs- und Abschlussring. Die VQ-Architektur ermöglicht gleichzeitige Kryptografieoperationen aus verschiedenen Quellen, ohne dass diese sich gegenseitig blockieren.

```
                        ZCN Crypto Engine (MMIO 0x022E0000)
                        ══════════════════════════════════════
                                        │
              ┌─────────────────────────┴─────────────────────────┐
              │                                                     │
        ┌─────▼──────┐                                      ┌──────▼──────┐
        │  VQ[0..18] │   19 Virtual Queues                  │   KMB Slots │
        │  (command   │   (independent submission/           │   (key-slot │
        │   channels) │    completion rings)                 │   interface)│
        └─────┬──────┘                                      └──────┬──────┘
              │                                                     │
    ┌─────────┼─────────────┬───────────────────┐                  │
    │         │             │                   │                  │
┌───▼──┐  ┌──▼───┐  ┌─────▼─────┐  ┌─────────▼──────────────────▼──┐
│ IDMA │  │ ODMA │  │  PTDMA    │  │  Crypto Core                   │
│(input│  │(out- │  │ (page-tbl │  │  AES-XTS + SHA-256 + CMAC      │
│ DMA) │  │ DMA) │  │  DMA)     │  │  + ZLIB compression            │
└──────┘  └──────┘  └───────────┘  └────────────────────────────────┘
```

### 2.4 DMA-Engines

| Engine | Vollständiger Name | Aufgabe |
|--------|--------------------|---------|
| **IDMA** | Input DMA | Ruft Klartext/Chiffretext aus dem DRAM ab und überträgt ihn an den Kryptografie-Kern |
| **ODMA** | Output DMA | Schreibt verarbeitete Daten aus dem Kryptografie-Kern zurück in den DRAM |
| **PTDMA** | Page Table DMA | Verarbeitet Seitentabellenabfragen und Adressübersetzungen für Kryptografie-DMA-Vorgänge |

Bei Kryptografieoperationen fließen Daten ausschließlich durch die DMA-Engines. Die CPU verarbeitet Klartext oder Chiffretext nie direkt — dies ist eine bewusste Sicherheitsentscheidung, die verhindert, dass Schlüsselmaterial und sensible Daten in CPU-zugänglichem Speicher auftauchen.

---

<a id="3-crypto-algorithms"></a>
## 3. Kryptografiealgorithmen

### 3.1 AES-XTS — Festplattenverschlüsselung

AES-XTS (XEX-basierter Tweakable-Codebook-Modus mit Ciphertext Stealing) ist der primäre Verschlüsselungsalgorithmus für den gesamten NVMe-Flashspeicher. Jeder auf den Flash geschriebene Sektor wird mit AES-XTS verschlüsselt, und jeder gelesene Sektor wird entschlüsselt.

- **Zweck**: Vollständige Verschlüsselung des NVMe-Speichers
- **Schlüsselgröße**: 256 Bit (zwei 128-Bit-Schlüssel: einer für die Blockverschlüsselung, einer für die Tweak-Verschlüsselung)
- **Tweak**: Sektorbezogen (aus der LBA abgeleitet); gewährleistet für jeden Sektor einen eindeutigen Chiffretext, selbst bei identischem Klartext
- **Hardwareimplementierung**: Die Schlüsselerweiterung findet vollständig in der ZCN-Hardware-Engine statt. Die Firmware lädt Schlüssel in KMB-Slots; die Engine führt die Schlüsselplanung intern aus.

### 3.2 SHA-256 — Datenintegrität

SHA-256 stellt Integritätsprüfung für Flash-Daten bereit.

- **Zweck**: Hashbasierte Integritätsprüfungen gespeicherter Daten
- **Hinweis zur Implementierung (S-18)**: Die Firmwarefunktion `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) schreibt standardmäßige SHA-256-Start-Hashwerte in den SRAM-Hashkontext der ZCN-Engine, obwohl der Funktionsname „SHA-3“ (Keccak) nahelegt. Die IV-Konstanten bestätigen SHA-256:

```c
// Aus zcnDriverInitializeSramSha3Context (DWARF 0x06033590):
// Standardmäßige SHA-256-Initialisierungsvektoren nach FIPS 180-4:
H[0] = 0x6a09e667;  H[1] = 0xbb67ae85;
H[2] = 0x3c6ef372;  H[3] = 0xa54ff53a;
H[4] = 0x510e527f;  H[5] = 0x9b05688c;
H[6] = 0x1f83d9ab;  H[7] = 0x5be0cd19;
```

Die Kollisionsresistenz beträgt 128 Bit (Birthday Bound), nicht die 256 Bit, die SHA-3 bieten würde. Es ergibt sich keine direkte Sicherheitsauswirkung, doch die abweichende Benennung könnte Sicherheitsbewertungen in die Irre führen.

### 3.3 CMAC — Authentifizierung

CMAC (Cipher-based Message Authentication Code) stellt kryptografische Authentifizierung bereit.

- **Zweck**: Authentifiziert Datenblöcke, um Manipulationen zu erkennen
- **Algorithmus**: AES-CMAC gemäß NIST SP 800-38B
- **Rolle in der Pipeline**: Je nach Befehlstyp nach der Verschlüsselung angewendet (Encrypt-then-MAC) oder als eigenständiger Authentifizierungsschritt

### 3.4 ZLIB — Kompression

ZLIB-Kompression ist als hardwarebeschleunigte Stufe in die Kryptografie-Pipeline integriert.

- **Zweck**: Verringert den Speicherbedarf vor der Verschlüsselung
- **Position in der Pipeline**: Beim Schreiben erfolgt die Kompression vor der Verschlüsselung; beim Lesen erfolgt die Dekompression nach der Entschlüsselung
- **Hardwarebeschleunigung**: Die ZCN-Engine verarbeitet die Kompression in Hardware und vermeidet so CPU-Overhead

### 3.5 Reihenfolge der Pipeline

Bei einem typischen NVMe-Schreibvorgang:

```
Klartext → ZLIB-Kompression → AES-XTS-Verschlüsselung → SHA-256-Hash → CMAC-Authentifizierung → Flash
```

Bei einem typischen NVMe-Lesevorgang:

```
Flash → CMAC-Prüfung → SHA-256-Prüfung → AES-XTS-Entschlüsselung → ZLIB-Dekompression → Klartext
```

---

<a id="4-key-management"></a>
## 4. Schlüsselverwaltung

### 4.1 Key Material Blocks (KMBs)

KMBs sind der zentrale Schlüssel-Speichermechanismus der ZCN-Engine. Es handelt sich um dedizierte Hardware-Register bzw. SRAM innerhalb des ZCN-Siliziums — nicht um Speicher, der in den DRAM-Adressraum der A53 eingeblendet wird.

**Eigenschaften (Umfang der Belege):**
- **Hardware-Slot-Schnittstelle für Schlüssel**: Dekompilierter Code und Symbole legen befehls- und registerorientierte KMB-Schnittstellen offen. Das stützt die Annahme hardwareverwalteter Slots; die geprüften Artefakte beweisen jedoch weder, dass jeder Ladepfad nur Schreibzugriff erlaubt, noch dass es keinen indirekten Rücklesepfad gibt.
- **Lebenszyklus**: Das Verhalten bei Slot-Zuweisung und Nullsetzen erfordert Belege auf Befehls- oder Hardwareebene; es darf nicht allein aus Schnittstellennamen abgeleitet werden.
- **Indexiert über Slotnummer**: Befehle verweisen über den KMB-Slotindex auf Schlüssel, nicht über den Schlüsselwert. Die ZCN-Engine löst den Index intern zum eigentlichen Schlüsselmaterial auf.
- **Schlüsselerweiterung**: In der geprüften Firmware/Erfassung wurde weder eine Routine wie `aes_expand_key()` noch ein passender erweiterter Schlüsselplan identifiziert. Daraus folgt weder, an welchem Ort alle Erweiterungen stattfinden, noch dass vorübergehender oder unbeobachteter Zustand ausgeschlossen ist.

### 4.2 Schlüsselableitungspfade

Basierend auf der DWARF-Klassenhierarchie und der dekompilierten Firmware:

```
PSP (Platform Security Processor)
  │
  │  Schlüsselbereitstellung über sicheren Interprozessor-Kanal
  │
  ▼
A53-Firmware (EL3)
  │
  │  zcnDriverStartup() — initialisiert die ZCN-Engine
  │  Lädt Schlüsselmaterial per MMIO-Schreibzugriff in KMB-Slots
  │
  ▼
ZCN-KMB-Slots (Hardware)
  │
  │  Schlüsselindex wird in VQ-Befehlen referenziert
  │  Hardware löst Index → Schlüsselmaterial auf
  │  AES-Schlüsselerweiterung in Hardware
  │
  ▼
Kryptografie-Kern (AES-XTS-/CMAC-Engine)
```

Der Bereitstellungspfad vom PSP zur A53 und das anschließende Laden der KMBs sind ein Arbeitsmodell auf Grundlage der verfügbaren Symbole und Codepfade; die vollständige Herkunft der Schlüssel und die Frage, ob die Firmware eine Kopie behält, sind mit diesem Belegsatz nicht nachgewiesen.

### 4.3 Warum Schlüssel nicht im DRAM auftauchen

Dies wurde durch eine umfassende Analyse aller erfassten Speicherinhalte empirisch überprüft:

1. **Keine AES-Schlüsselpläne gefunden**: Der dokumentierte Scan fand in den geprüften Erfassungen keine passenden Schlüsselpläne. Das Ergebnis ist auf diese Bytes und Scan-Kriterien begrenzt.
2. **Keine Software-Schlüsselerweiterungsroutine identifiziert**: Die geprüfte Dekompilierung enthält kein identifiziertes Gegenstück zu `aes_expand_key`; dies beweist nicht, dass die Schlüsselerweiterung ausschließlich in Hardware erfolgt.
3. **DMA-Pfad belegt**: IDMA-/Kryptografie-/ODMA-Schnittstellen sind vorhanden. Sie beweisen nicht, dass jeder Vorgang CPU-sichtbare Zwischenbuffer vermeidet.
4. **Erfassungszeitpunkt**: Schnappschüsse zeigen nicht, ob während aktiver Vorgänge vorübergehend Schlüsselzustand existierte oder ob dieser gelöscht wird.
5. **Keine Wiederverwendung des Schlüsselstroms**: Bei der bereichsübergreifenden Analyse von 987.964 16-Byte-ausgerichteten Blöcken wurden zwischen Bereichen mit hoher Entropie keine Wiederholungen gefunden. Jeder verschlüsselte Block ist eindeutig.

### 4.4 KMB-Fehlerbehandlung (S-17)

Der ZCN-Fehlerhandler `handleAllZcnErrors` (DWARF 0x0602C9BC) behandelt `kZcnError_ILLEGAL_KMB_ACCESS` als behebbaren Nutzungsfehler statt als fatalen Sicherheitsverstoß:

```c
// Aus der Fehlerverteilung in handleAllZcnErrors:
case kZcnError_ILLEGAL_KMB_ACCESS:
    error_class = kIoControllerSysError_UsageError_IllegalKmbIndex;
    // Fällt weiter zu handleDeviceOpSourceErrorNotifyCommand
    // — eine Benachrichtigung, KEIN Halt
    break;
```

Nach der Fehlermeldung verarbeitet der IOC den nächsten Befehl weiter. Dies ermöglicht eine Enumeration der Schlüssel-Slots: Ein Angreifer, der ZCN-Befehle übermitteln kann, kann KMB-Indizes sondieren, ohne einen System-Halt auszulösen. Jede Abfrage verrät, ob ein Slotindex gültig ist (kein Fehler) oder ungültig (`ILLEGAL_KMB_ACCESS`).

---

<a id="5-dma-data-path"></a>
## 5. DMA-Datenpfad

### 5.1 IDMA-/ODMA-Fluss

Der Kryptografie-Datenpfad wird vollständig durch DMA gesteuert:

```
                DRAM                    ZCN Engine                    DRAM
              (Quelle)                                             (Ziel)
                 │                                                     ▲
                 │  IDMA-Abruf                                        │  ODMA-Speicherung
                 ▼                                                     │
           ┌──────────┐    ┌────────────────────────┐    ┌──────────┐
           │  IDMA    │───>│  Crypto Core            │───>│  ODMA    │
           │  Engine  │    │  (AES-XTS/SHA/CMAC/ZLIB)│    │  Engine  │
           └──────────┘    └────────────────────────┘    └──────────┘
                                       │
                                       │ Schlüsselmaterial aus KMB
                                       │ (interner Hardwarepfad)
                                       ▼
                                 ┌──────────┐
                                 │  KMB     │
                                 │  Slots   │
                                 └──────────┘
```

Während Kryptografieoperationen befindet sich die CPU vollständig außerhalb des Datenpfads. Klartext und Chiffretext erscheinen im Rahmen der Kryptografie-Pipeline weder in CPU-Registern noch in CPU-zugänglichen Buffern. Dies wird durch die Hardwarearchitektur erzwungen, nicht durch eine Firmware-Richtlinie.

### 5.2 Adressverschleierung

DMA-Adressen durchlaufen in der PTDMA-Abschlussverarbeitungsstufe eine XOR-basierte Verschleierungsoperation:

```c
// Aus IOC_ptdmaCompletionProcess (0x04C17C00):
// Adressverschleierung: Bit 19 wird XOR-verknüpft, wenn die Adresse im hohen Bereich liegt
uVar5 = (ulong)puVar6 & 0xfffff ^ 0x80000;
if (uVar2 < 0x4c7fff8) {
    uVar5 = (ulong)puVar6 & 0xfffff;  // Keine Verschleierung für niedrige Adressen
}
```

Regel für die Verschleierung:

```
if (addr[19:0] >> 19) >= 0x99:
    addr[19:0] ^= 0x80000
```

Das XOR mit `0x80000` invertiert Bit 19 der Adresse. Die Verschleierung ist **trivial umkehrbar** (XOR ist seine eigene Umkehrung) und gilt nur innerhalb der MMC-/IOC-Pipeline-Stufen-Dispatcher. Sie dient der Verschleierung, nicht als Sicherheitsgrenze (als S-02, informativ, dokumentiert).

### 5.3 PTDMA — Page Table DMA

PTDMA verarbeitet Seitentabellenoperationen für die Kryptografie-DMA-Engines. Dabei wird eine Architektur mit Befehls- und Abschlussringen verwendet:

**Befehlsübermittlung** (`IOC_ptdmaPutCommandCopy`, 0x04E281C4):

```c
void IOC_ptdmaPutCommandCopy(long param_1, uint param_2, int param_3,
                              uint param_4, uint param_5) {
    FUN_0501d5a4(0x54263cd0,          // magische Konstante (Befehls-Tag)
                 param_1 + 0x1200,     // Basis des Befehlsrings
                 param_1 + 0x11a0,     // Ring-Zustandsstruktur
                 param_2, param_3, param_4, param_5);
}
```

**Abschlussverarbeitung** (`IOC_ptdmaVqProcessCompletions`, 0x04C19028):

Der Abschluss-Handler durchläuft den PTDMA-Abschlussring und konsumiert Einträge mit den erwarteten Statusbits (`0x40` in der Maske `0x14C0`):

```c
// Aus IOC_ptdmaVqProcessCompletions (0x04C19028):
while (uVar8 < ((uint)(uVar5 >> 0x20) & 0x1ffff)) {
    func_0x04fb210c(lVar1, uVar3, &local_34);
    if ((local_34 & 0x14c0) != 0x40) break;  // Erwarteter Abschlussstatus
    uVar3 = uVar3 + (local_34 & 0x1f) + 1;   // Um Anzahl der Einträge vorrücken
    uVar8 = uVar8 + (local_34 & 0x1f) + 1;
    // ... Behandlung des Ringumlaufs ...
}
```

Der PTDMA-Abschlussring verwendet ein Producer-/Consumer-Modell mit 17-Bit-Indizes (`& 0x1FFFF`) und Synchronisierung zwischen Hardware und Firmware über die Register bei `0x022902A8` (Ringgröße) und `0x022902B4` (Producer-Index).

---

<a id="6-command-pipeline"></a>
## 6. Befehlspipeline

### 6.1 Ende-zu-Ende-Ablauf

Eine Kryptografieoperation durchläuft vom x86-Host bis zur ZCN-Hardware folgenden Pfad:

```
x86-Kernel
  │
  │  1. Befehlsbuffer im gemeinsam genutzten DMA-Speicher erstellen
  │  2. IOMMU-Adresse in ZCN-BAR2-Register schreiben
  │  3. Doorbell auslösen (BAR2 + 0xF6000)
  │
  ▼
A53-Firmware (EL3, SRAM)
  │
  │  4. IOC_commandDispatch10way() — 10-Wege-Dispatch-Tabelle
  │  5. IOC_authidGatedFlashDispatch() — AUTHID-Berechtigungsprüfung
  │  6. IOC_executePipelineLoop() — Pipeline-Ausführung mit VQ-Staging
  │
  ▼
ZCN Virtual Queue
  │
  │  7. Befehl an VQ[n] übermitteln
  │  8. IDMA ruft Quelldaten ab
  │  9. Kryptografie-Kern verarbeitet (AES-XTS/SHA-256/CMAC/ZLIB)
  │  10. ODMA schreibt Ergebnis
  │  11. Abschluss in VQ-Abschlussring eintragen
  │
  ▼
A53-Firmware
  │
  │  12. IOC_ptdmaVqProcessCompletions() — Abschlüsse verarbeiten
  │  13. NVMe-SQE-Status aktualisieren
  │
  ▼
x86-Kernel
  │
  │  14. Auf NVMe-Abschluss abfragen
```

### 6.2 Befehls-Dispatch (`IOC_commandDispatch10way`)

Der Hauptbefehls-Dispatcher bei 0x04C1ABA4 verwendet eine 10-Wege-Sprungtabelle, um eingehende Befehle weiterzuleiten:

```c
// Aus IOC_commandDispatch10way (0x04C1ABA4):
undefined8 IOC_commandDispatch10way(void) {
    IOC_hwTimerRead64();  // Zeitstempel für die Ablaufverfolgung
    if (((in_w3 < 2) || (in_w3 < 5)) && (in_w4 - 4U < 10)) {
        // 10-Wege-Dispatch über Sprungtabelle bei 0x640dbc8
        uVar1 = (*(code *)(&DAT_04c1ac4c +
            (ulong)*(byte *)((ulong)(in_w4 - 4U) + 0x640dbc8) * 4))();
        return uVar1;
    }
    return 1;  // Ungültiger Befehl
}
```

Die Sprungtabelle bei `0x640DBC8` enthält Byte-Offsets in das Dispatch-Zielarray ab `0x04C1AC4C`. Befehls-Opcodes von 4 bis 13 werden weitergeleitet; Werte außerhalb dieses Bereichs geben Fehlercode 1 zurück.

### 6.3 Pipeline-Ausführungsschleife (`IOC_executePipelineLoop`)

Die Pipeline-Ausführungsschleife bei 0x04C19254 ist die zentrale Planungsfunktion, die Befehle durch die Kryptografie-Engine leitet. Aus der Dekompilierung ergeben sich folgende Verhaltensweisen:

1. **AUTHID-Prüfung**: Vor der Befehlsausführung werden `softc+0x4B8` (Berechtigungsflags) und `softc+0x4B0` (26-Bit-Kanalbitmap) geprüft.

2. **Nachverfolgung der Pipeline-Stufe**: Für jeden Pipeline-Kanal wird ein 4-Bit-Zustandsfeld verwendet, das in einem komprimierten Array bei `softc+0x4C0` gespeichert ist:
   ```c
   uVar3 = (uint)(*(ulong *)(lVar1 + (ulong)uVar4 * 8) >> uVar13) & 0xf;
   ```
   Stufenwerte: 2 = abgeschlossen/angehalten, 5 = schreibbereit, 6 = Bypass.

3. **Prüfung der Ringkapazität**: Vor dem Einreichen wird sichergestellt, dass sowohl im Zielring als auch im Quellring Platz vorhanden ist:
   ```c
   if ((((uint)*(ushort *)(lVar11 + 0x394) - (*(uint *)(lVar11 + 0x398) & 0x1ffff)) + 1 < 5) ||
      (*(ushort *)(lVar9 + 0x348) + 1 == (*(uint *)(lVar9 + 0x34c) & 0x1ffff))) {
       return 1;  // Ringe voll, Rückdruck
   }
   ```

4. **Audit-Protokollierung**: Bei Befehlsfehler (negativer Rückgabewert) wird `IOC_authidGatedAuditTrace` mit Kanalindex, Befehls-ID und Fehlercode aufgerufen — die Audit-Protokollierung kann jedoch über AUTHID-Berechtigungsflags unterdrückt werden (Befund S-13).

5. **Bitmap aktiver Pipelines**: Eine 32-Bit-Bitmap bei `softc+0x4D0` verfolgt Kanäle mit aktiven Befehlen. Die Schleife endet, wenn das Bit des Zielkanals gelöscht ist.

### 6.4 Integration der NVMe Submission Queue

Befehle, die die Kryptografie-Pipeline abschließen, werden über `IOC_NvmSubmissionQueue_putSqe` (0x04E282C4) an die NVMe-Hardware übermittelt:

```c
void IOC_NvmSubmissionQueue_putSqe(long param_1, int param_2, int param_3) {
    FUN_04e576b4(param_1,
                 (uint)*(byte *)(param_1 + 0x308) + param_2,  // SQ-Ende + Offset
                 param_3);                                      // SQE-Daten
}
```

Das Byte bei `param_1 + 0x308` ist der Basisindex der NVMe-Submission-Queue und ermöglicht dem IOC, mehrere NVMe-Warteschlangen über einen einzigen Befehlspfad zu verwalten.

---

<a id="7-psp-communication"></a>
## 7. PSP-Kommunikation

### 7.1 Interprozessor-Architektur

Der PSP (Platform Security Processor) bildet die Vertrauenswurzel in der Sicherheitsarchitektur der PS5. Er kommuniziert mit der A53 über einen sicheren Interprozessor-Kanal:

```
PSP (AMD Platform Security Processor)
  │
  │  Sicherer Interprozessor-Ring
  │  (Schlüsselbereitstellung, Durchsetzung von Richtlinien)
  │
  ▼
A53 Secure Processor (EL3)
  │
  │  Schlüssel in ZCN-KMB-Slots laden
  │  DVM-/SDP-Steuerung konfigurieren
  │
  ▼
ZCN Crypto Engine
```

### 7.2 Kernel-zu-PSP über Secure Mail

Der x86-Kernel kommuniziert mit dem PSP über die Funktion `sceSblServiceSysMailSend` (Kernel-Offset `0x5B44A0`), den allgemeinen Secure-Mail-Transport. Bestimmte A53-bezogene Vorgänge verwenden dedizierte Wrapper:

| Funktion | Kernel-Offset | Selektor | Zweck |
|----------|---------------|----------|---------|
| `sceSblMp4SyshubSetTlbs` | `0xE42F70` | `0x16` | Syshub-G6-zu-PA-TLB-Einträge konfigurieren |
| `sceSblMp4SyshubDumpTlbs` | `0xE430E0` | `0x17` | Aktuelle TLB-Konfiguration lesen |
| `sceSblMp4SetDvmSdpControl2` | `0xE43340` | `0x19` | DVM-/SDP-Kohärenzsteuerung setzen — `f(AUTHID)` |
| WAC-Binärloader | `0xE430D0` | `0x3D` | WAC-Binärdateien (Write-Access Control) laden |

### 7.3 DVM-/SDP-Steuerung

Die DVM-Steuerregister (Distributed Virtual Memory) und SDP-Steuerregister (Secure Display Path) bestimmen das IOMMU-Kohärenzverhalten. Die zentrale Beobachtung: Der DVM-/SDP-Steuerwert ist eine **deterministische Funktion der AUTHID**. Der x86-Kernel konfiguriert ihn über den Secure-Mail-Selektor `0x19`, und die A53-Firmware verwendet die bei `softc+0x4B8` gespeicherte AUTHID als Abfrageschlüssel.

Dadurch entsteht eine Abhängigkeitskette: Die PSP-Richtlinie bestimmt, welche AUTHIDs akzeptiert werden, und die A53-Firmware setzt die Zuordnung durch. Wird die Funktion zur Zuordnung von AUTHID zu Steuerwert rekonstruiert, lässt sich der Zugriffsumfang jeder AUTHID vorhersagen.

### 7.4 Was der PSP für ZCN bereitstellt

Auf Grundlage der Architektur-Analyse:

1. **Master-Schlüsselmaterial**: Der PSP stellt der A53 Verschlüsselungsschlüssel bereit, die in ZCN-KMB-Slots geladen werden. Das Bereitstellungsprotokoll verwendet den sicheren Interprozessor-Ring.
2. **Richtlinienentscheidungen**: Welche AUTHIDs welche Berechtigungen haben (Flash-Lesen, Flash-Schreiben, Kanalberechtigungen).
3. **TMR-Schnittstelle vorhanden**: Der Kernel stellt VMMCALL-/TMR-Operationen bereit. Aktuelle Lesetests belegen nicht, dass TMR die Werte `0xFF` bei niedrigen Kandidaten mit G6-Werten verursacht oder Kandidatenbereiche mit hoher PA schützt.
4. **Initialisierung beim Booten**: Das A53-Firmware-Image selbst (`a53.elf` bei G6 `0x88100000`) wird vom PSP geladen.

---

<a id="8-authid-authorization"></a>
## 8. AUTHID-Autorisierung

### 8.1 Aufbau der Zugriffssperren

Vier AUTHID-Sperren schützen A53-Operationen: zwei für das MMC- (IOMMU-)Subsystem und zwei für das IOC- (NVMe-/Kryptografie-)Subsystem:

| Sperre | Funktion | Adresse | Subsystem | Prüfung |
|------|----------|---------|-----------|-------|
| MMC-Dispatch | `authid_gate_cmd_dispatch` | `0x04C02458` | MMC | Kanalbitmap + Berechtigung |
| MMC-Abschluss | `MMC_completionAuthidGate` | `0x04C02328` | MMC | Kanalbitmap + Berechtigung |
| IOC-Dispatch | `IOC_authidGatedFlashDispatch` | `0x04C19124` | IOC | Kanalbitmap + Berechtigung + Lese-/Schreibflag |
| IOC-Pipeline | `IOC_executePipelineLoop` | `0x04C19254` | IOC | Kanalbitmap + Berechtigung |

### 8.2 IOC-AUTHID-Sperre — dekompiliert

Die Funktion `IOC_authidGatedFlashDispatch` (0x04C19124) ist die primäre Sperre für alle Flash-Kryptografieoperationen:

```c
// Aus IOC_authidGatedFlashDispatch (0x04C19124):
uint IOC_authidGatedFlashDispatch(long obj, int param_2,
        undefined8 param_3, undefined4 param_4, ulong param_5) {
    
    uint channel = (param_5 >> 27) & 0x1F;       // 5-Bit-Kanalindex
    uint cmd_flags = (uint)param_5;
    
    // Vorgangstyp aus Bits [8:9] extrahieren
    if ((cmd_flags & 0x300) != 0x100) {
        // Erforderliche Berechtigung bestimmen: 0x1000=Lesen, 0x2000=Schreiben
        ulong required = 0x1000;
        if ((param_5 & 0x200) != 0) {
            required = 0x2000;  // Schreibvorgang
        }
        
        // AUTHID-Berechtigungsflags bei softc+0x4B8 prüfen
        if ((required & *(ulong *)(obj + 0x4b8)) != 0) {
            // 26-Bit-Kanalbitmap bei softc+0x4B0 prüfen
            if ((1 << channel) & (uint)*(undefined8 *)(obj + 0x4b0) & 0x3ffffff) != 0) {
                // AUTORISIERT — Befehl weiterleiten
                IOC_traceEventCapture(obj, ...);
            }
        }
    }
    return result;
}
```

### 8.3 Autorisierungsdaten in `softc`

| Offset | Größe | Feld | Beschreibung |
|--------|------|-------|-------------|
| `+0x4B0` | 8 | Kanalbitmap | 26-Bit-Bitmap; `(1 << channel) & bitmap & 0x3FFFFFF` muss ungleich null sein |
| `+0x4B8` | 8 | Berechtigungsflags | `0x1000` = Flash-Lesen erlaubt, `0x2000` = Flash-Schreiben erlaubt |
| `+0x4B0` bis `+0x508` | ~88 | Vollständiger Autorisierungskontext | AUTHID, Berechtigungen, Pipeline-Zustand, NVMe-Konfiguration |

### 8.4 Umgehungspfade

Alle vier AUTHID-Sperren lesen aus der ungeschützten `softc`-Struktur im DRAM. `softc` ist:
- in Kernel-gemapptem Speicher angelegt
- von der x86-Kernel-Seite über `kernel_copyout` / `kernel_copyin` les- und schreibbar
- nicht durch Integritätsmechanismen geschützt (kein MAC, keine Hardware-Sperre)

Ein Austausch der AUTHID oder Berechtigungsflags in `softc` von der Kernel-Seite würde die Autorisierungsentscheidungen der A53 für alle nachfolgenden Befehle ändern. Dies ist im Sicherheitsbericht als Befund S-10 (Hoch) dokumentiert.

---

<a id="9-firmware-class-hierarchy"></a>
## 9. Firmware-Klassenhierarchie

### 9.1 Durch DWARF bestätigte Klassen

Die DWARF-Debugsymbole aus FW 01.00 zeigen die vollständige C++-Klassenhierarchie des ZCN-Subsystems. Alle Klassen liegen im Namensraum `A53::ZCN`:

```
A53::ZCN::ZcnDriver                     — Oberster Treiber, besitzt alle VQs
  │
  ├── A53::ZCN::ZcnVq                   — Abstraktion je Warteschlange (19 Instanzen)
  │     ├── Verwaltung des Einreichungsrings
  │     ├── Verwaltung des Abschlussrings
  │     └── PASID-Extraktion (zcnGetCommandPasid)
  │
  ├── A53::ZCN::PtdmaEngine             — Page Table DMA-Engine
  │     ├── Befehlsübermittlung (IOC_ptdmaPutCommandCopy)
  │     └── Abschlussverarbeitung (IOC_ptdmaVqProcessCompletions)
  │
  ├── A53::ZCN::IdmaEngine              — Input-DMA-Engine
  │     └── Ruft Quelldaten aus dem DRAM ab und überträgt sie an den Kryptografie-Kern
  │
  ├── A53::ZCN::OdmaEngine              — Output-DMA-Engine
  │     └── Schreibt verarbeitete Daten aus dem Kryptografie-Kern zurück in den DRAM
  │
  └── A53::ZCN::MMDriverParam           — DWARF-Klassenname; Rolle/Instanz nicht verifiziert
        └── Keine verifizierte Verbindung zur 320-KB-Allokation bei PA 0x47F200000
```

### 9.2 Wichtige DWARF-Funktionen

| DWARF-Adresse | Funktionsname | Aufgabe |
|---------------|---------------|------|
| `0x0602C9BC` | `handleAllZcnErrors` | ZCN-Fehlerhandler (KMB-Zugriff, PASID-Fehler) |
| `0x0602D020` | `zcnGetCommandPasid` | Extrahiert PASID aus dem Befehl; Bit-26-Umgehung |
| `0x06033590` | `zcnDriverInitializeSramSha3Context` | Lädt SHA-256-IV (trotz Bezeichnung „SHA-3“) |
| `0x06033654` | `zcnDriverStartup` | Engine-Initialisierung, setzt ReqID-Konfiguration auf null |

### 9.3 IOC-Funktionen (13.60 SRAM)

| Adresse | SRAM-Offset | Funktion | Kategorie |
|---------|-------------|----------|----------|
| `0x04C16994` | `0x116994` | `IOC_nvmControllerEnable` | NVMe-Initialisierung |
| `0x04C17098` | `0x117098` | `IOC_ringInit` | Ringpuffer |
| `0x04C1712C` | `0x11712C` | `IOC_ringInsertFreeElement` | Ringpuffer |
| `0x04C17168` | `0x117168` | `IOC_hashTableInsert` | Hashtabelle |
| `0x04C17244` | `0x117244` | `IOC_ringRemoveFreeElement` | Ringpuffer |
| `0x04C17280` | `0x117280` | `IOC_hashTableLookup` | Hashtabelle |
| `0x04C172F4` | `0x1172F4` | `IOC_hashTableFind` | Hashtabelle |
| `0x04C173B0` | `0x1173B0` | `IOC_hashTableRemove` | Hashtabelle |
| `0x04C184AC` | `0x1184AC` | `IOC_hwTimerRead64` | Timer |
| `0x04C184D0` | `0x1184D0` | `IOC_processNvmCompletions` | NVMe-CQ |
| `0x04C185F0` | `0x1185F0` | `IOC_updateForNvmIoCompletions` | NVMe-CQ |
| `0x04C18710` | `0x118710` | `IOC_execute` | **Haupt-Tick** |
| `0x04C1882C` | `0x11882C` | `IOC_executeCommands` | **Befehlsschleife** |
| `0x04C18FFC` | `0x118FFC` | `IOC_ringReadEntry` | Ringpuffer |
| `0x04C19028` | `0x119028` | `IOC_ptdmaVqProcessCompletions` | PTDMA |
| `0x04C19124` | `0x119124` | `IOC_authidGatedFlashDispatch` | **Sicherheitssperre** |
| `0x04C19254` | `0x119254` | `IOC_executePipelineLoop` | **Pipeline** |
| `0x04C1ABA4` | `0x11ABA4` | `IOC_commandDispatch10way` | **Dispatch** |
| `0x04E281C4` | (DRAM) | `IOC_ptdmaPutCommandCopy` | PTDMA-Übermittlung |
| `0x04E282C4` | (DRAM) | `IOC_NvmSubmissionQueue_putSqe` | NVMe-SQ |
| `0x04E28264` | (DRAM) | `IOC_clearNsidPartitionBit` | Partitionsverwaltung |

---

<a id="10-security-findings"></a>
## 10. Sicherheitsbefunde

### S-15: Umgehung der ZCN-Krypto-PASID über Befehlsbit 26 (HOCH)

**Kategorie**: Zugriffskontrolle — Kryptografie-Engine

Die PASID-Extraktionsfunktion `zcnGetCommandPasid` (DWARF 0x0602D020) enthält einen Pfad zur Rechteausweitung: Ist Bit 26 des ersten Dwords des Befehls gesetzt, wird die PASID auf 0 (die eigene PASID des Kernels) gesetzt und damit die Isolation der Adressräume umgangen.

```c
// Aus zcnGetCommandPasid (DWARF 0x0602D020):
if ((cmd[0] >> 26) & 1) {
    *out_pasid = 0;  // Auf Kernel-PASID gesetzt
}
```

**Auswirkung**: Die PASID-Isolation ist die wichtigste Grenze zwischen Befehlsquellen in der ZCN-Engine. Ihre Umgehung ermöglicht DMA über Adressraumgrenzen hinweg: Ein Befehl aus einem Kontext kann Speicher eines anderen Kontexts lesen oder beschreiben. In Verbindung mit dem einheitlichen AUTHID-Modell (S-01) und der AES-XTS-Schlüsselverwaltung könnte dies die Entschlüsselung von Daten anderer Prozesse oder des Kernels ermöglichen.

**Angriffsfläche**: Ein Angreifer mit Schreibzugriff auf die SRAM-Befehlswarteschlange oder der Möglichkeit, präparierte Pipeline-Befehle einzuschleusen, kann Bit 26 eines beliebigen ZCN-Befehls setzen und ihn so auf Kernel-PASID-Berechtigung anheben.

---

### S-16: ZCN-Request-ID-Konfiguration bei Initialisierung auf null gesetzt (MITTEL)

**Kategorie**: Konfiguration — Kryptografie-Engine

Während `zcnDriverStartup` (DWARF 0x06033654) werden beide Request-ID-Konfigurationsregister auf null gesetzt:

```c
// Aus zcnDriverStartup:
*(uint32_t*)0x022E000C = 0;  // Mp4ZcnReqID_Config0
*(uint32_t*)0x022E0010 = 0;  // Mp4ZcnReqID_Config1
```

Diese Register sollen die Identität der DMA-Transaktionsquellen auf Bus-Ebene validieren. Die Nullkonfiguration deaktiviert diese Validierung vollständig.

**Auswirkung**: Ohne Request-ID-Filter prüft die Hardware die Quelle von ZCN-Befehlsübermittlungen auf PCIe-Bus-Ebene nicht. Jeder Bus-Master, der in die ZCN-Befehlswarteschlangen im SRAM schreiben kann, erhält akzeptierte Befehle. Dadurch wird Defense-in-Depth reduziert: Die AUTHID-Sperre in der Firmware ist die einzige Autorisierungsprüfung.

---

### S-17: Ungültiger KMB-Zugriff ist behebbar (MITTEL)

**Kategorie**: Kryptografische Schlüsselverwaltung

Der ZCN-Fehlerhandler `handleAllZcnErrors` (DWARF 0x0602C9BC) behandelt `kZcnError_ILLEGAL_KMB_ACCESS` als Nutzungsfehler (`kIoControllerSysError_UsageError_IllegalKmbIndex`) und fällt weiter zu `handleDeviceOpSourceErrorNotifyCommand` — einem Benachrichtigungshandler, keinem Halt.

**Auswirkung**: Ein Angreifer, der ZCN-Befehle übermitteln kann, kann KMB-Schlüssel-Slot-Indizes aufzählen, ohne einen System-Halt auszulösen. Jede Abfrage verrät:
- **Gültiger Index**: Kein Fehler, der Befehl läuft in die Kryptografieverarbeitung weiter
- **Ungültiger Index**: `ILLEGAL_KMB_ACCESS`-Fehlerbenachrichtigung; IOC verarbeitet den nächsten Befehl weiter

Die Fehlerantwort kodiert außerdem Diagnoseinformationen (fehlerhafte Adresse, Fehlerquelle), was die Enumeration weiter unterstützt. In Verbindung mit der PASID-Umgehung (S-15) ermöglicht dies eine systematische Abfrage des Schlüssel-Slot-Bereichs, um belegte und leere Slots zu erkennen.

---

### S-18: SHA-256 trotz Bezeichnung „SHA-3“ verwendet (INFORMATIV)

**Kategorie**: Kryptografisches Design

Die Funktion `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) schreibt standardmäßige SHA-256-Initialisierungsvektoren nach FIPS 180-4, keine SHA-3- (Keccak-)Werte.

**Bestätigte SHA-256-IVs**:
```
0x6a09e667  0xbb67ae85  0x3c6ef372  0xa54ff53a
0x510e527f  0x9b05688c  0x1f83d9ab  0x5be0cd19
```

**Auswirkung**: SHA-256 bleibt für Integritätsprüfungen kryptografisch sicher. Die Kollisionsresistenz beträgt jedoch 128 Bit (Birthday Bound) statt der 256 Bit, die SHA-3 bieten würde. Die abweichende Bezeichnung („SHA-3“ im Quelltext, SHA-256 in der Implementierung) könnte zu falschen Sicherheitsbewertungen führen.

---

### Wechselwirkungen der Befunde

Die ZCN-Befunde wirken zusammen und ergeben ein zusammengesetztes Angriffsszenario:

```
S-15 (PASID-Umgehung) + S-17 (KMB-Enumeration) + S-16 (keine ReqID-Prüfung)
        │                        │                          │
        │                        │                          │
        ▼                        ▼                          ▼
  Angreiferbefehle         Angreifer erkennt          Keine Prüfung der
  laufen mit               belegte KMB-Slots          Befehlsquelle auf
  Kernel-PASID                                           Bus-Ebene
        │                        │                          │
        └────────────────────────┴──────────────────────────┘
                                 │
                                 ▼
                    Angriff mit gewähltem Klartext gegen
                    identifizierte KMB-Schlüssel über
                    Kryptografieoperationen mit Kernel-PASID
```

Diese Kette weist keine Schlüsselgewinnung nach und belegt nicht, dass KMBs universell nur beschreibbar sind. Sie beschreibt ein mögliches Klartext-/Chiffretext-Orakel mit wählbaren Eingaben, falls Befehlszugriff, Slot-Auswahl und beobachtbare DMA-Ausgabe unabhängig bestätigt werden.

---

<a id="11-entropy-analysis-correlation"></a>
## 11. Korrelation mit Entropieanalyse

### 11.1 Der 67-MB-Scan

Die Entropieanalyse des DRAM-Dumps (`A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md`) durchsuchte den gesamten erfassten Speicher nach kryptografischem Schlüsselmaterial:

| Bereich | PA-Basis | Größe hoher Entropie | Scan-Ergebnis |
|--------|---------|-------------------|-------------|
| `pagetable2nd` | `0x58000000` | 60 MB | Keine AES-Schlüsselpläne |
| `mmprivate` | `0x06800000` | 2.7 MB | Keine AES-Schlüsselpläne |
| `mmdriverparam` | `0x47F200000` | 320 KB | Keine AES-Schlüsselpläne |
| A53 SRAM | — | 768 KB | Keine AES-Schlüsselpläne |

**Insgesamt gescannt**: etwa 67 MB Daten mit hoher Entropie + 768 KB SRAM. **Ergebnis: keine AES-128- oder AES-256-Schlüsselpläne gefunden, in keiner der beiden Byte-Reihenfolgen.**

### 11.2 Mögliche Erklärungen für das Scan-Ergebnis

Mögliche, durch ZCN-Code und Symbole nahegelegte Erklärungen:

1. **KMB-bezogener Speicher**: Die Firmware stellt KMB-Schnittstellen bereit, die Schlüsselmaterial möglicherweise außerhalb des gewöhnlichen DRAM halten. Der aktuelle Dump-Scan charakterisiert diese Slots nicht unabhängig.

2. **Kein passender Schlüsselplan in den Erfassungen gefunden**: Kein erweiterter Schlüsselplan entsprach den Scan-Kriterien. Das beweist nicht, dass eine vorübergehende Erweiterung oder eine Erweiterung in einem unbeobachteten Buffer ausgeschlossen ist.

3. **Bereiche mit hoher Entropie sind ZCN noch nicht zugeordnet**: Der 60-MB-Bereich in `pagetable2nd` und der Bereich hoher Entropie in `mmprivate` wurden nicht den Erzeuger-/Verbraucheradressen von ZCN zugeordnet. AES-XTS-Ausgabe ist eine Hypothese, keine festgestellte Identität.

4. **`mmdriverparam` bleibt nicht klassifiziert**: Die 320-KB-Allokation hat hohe Entropie, aber kein verifizierter Zeiger, Deskriptor oder Aufrufpfad verbindet sie mit der Klasse `A53::ZCN::MMDriverParam` oder beweist AES-XTS-Verschlüsselung.

5. **Zeitpunkt der Erfassung**: Die verfügbaren Erfassungen sind Schnappschüsse; ihr Zeitpunkt belegt weder, welcher vorübergehende Zustand außerhalb des Erfassungsfensters existierte, noch, ob dieser gelöscht wurde.

### 11.3 Bedeutung für die Schlüsselwiederherstellung

Aufgrund der ZCN-Architektur sind folgende Pfade zu Schlüsselmaterial möglich:

1. **Kryptografie-Orakel**: ZCN-Engine über die dekodierte Mailbox-Mechanik (Befehle 0x21/0x28) als Ver-/Entschlüsselungsorakel verwenden. Dadurch wird der Schlüssel nicht extrahiert, aber beliebige Ver-/Entschlüsselung mit in KMB gehaltenen Schlüsseln ermöglicht.

2. **Erfassung während der Nutzung**: SRAM während einer aktiven Kryptografieoperation dumpen, um vorübergehenden Schlüsselzustand abzufangen. Erfordert präzises Timing — das Zeitfenster entspricht der Dauer eines einzelnen DMA-Transfers.

3. **PASID-Umgehung + KMB-Enumeration** (S-15 + S-17): Schlüssel-Slots sondieren, um belegte Indizes zu erkennen, und dann über Befehle mit Kernel-PASID Angriffe mit gewähltem Klartext gegen diese Slots durchführen. Dies extrahiert keine Schlüssel, ermöglicht aber ein Berechnungsorakel.

---

<a id="12-cross-references"></a>
## 12. Querverweise

| Dokument | Relevanz für ZCN |
|----------|-------------------|
| `A53_SECURITY_FINDINGS_EN.md` | S-15 (PASID-Umgehung), S-16 (ReqID auf null gesetzt), S-17 (KMB-Enumeration), S-18 (SHA-256-Bezeichnung). Vollständige Befunde mit Schweregraden. |
| `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` | In den gescannten Bytes keine AES-Schlüsselpläne gefunden; Inhalte hoher Entropie und KMB-Beziehung bleiben unklassifiziert. |
| `A53_KERNEL_INTERFACE_MAP_EN.md` | Abschnitt 10: ZCN-BAR2-Register-Doorbell. Abschnitt 5: Syshub-/Secure-Mail-Funktionen (PSP-Kommunikation). Abschnitt 7: AUTHID-Modell. |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` | IOC-Funktionskarte, PTDMA-Funktionsadressen, softc-Layout, NVMe-Registerkatalog. |
| `A53_CAMPAIGN_STATE_20261116_EN.md` | Abschnitt 4.3: Negative Ergebnisse zu Schlüsselplänen. Abschnitt 6 (Plan B): Strategie für Schlüssel-Orakel. |
| `A53_MMU_UNLOCK_PLAN_EN.md` | Mögliche MMU-Wurzeln und DRAM-Lesezugriffe; keine verifizierte Verbindung zu ZCN-verschlüsselten Datenbereichen. |
| `X86_A53_RAM_ACCESS_MODEL_EN.md` | Gemessenes x86-dmap-Verhalten und ungeklärte G6-/Host-PA- und TMR-Erklärungen. |

### Verwendete Datenquellen

| Quelle | FW-Version | Inhalt |
|--------|------------|---------|
| A53-EL3-SRAM-Dump | 13.60 | 768 KB Live-Firmwarecode — alle IOC-Funktionen dekompiliert |
| A53-DRAM-HW-Dump | 13.60 | 238 MB: pagetable, mmprivate, mmdriverparam, Ringe, ctrl |
| DWARF-Debugsymbole | 01.00 | 1858 Funktionen, 159 C++-Klassen, über 50 ZCN-Funktionen |
| Kernel-ELF | 13.60 | 45 MB, vollständig indiziert, Offsets zur Laufzeit verifiziert |
| Ghidra-Dekompilierung | 13.60 | Über 125 Funktionen benannt, IOC-Pipeline vollständig nachvollzogen |

---

*Dieses Dokument beschreibt die Kryptografiearchitektur der ZCN-Engine des sicheren Prozessors A53 der PS5 zur Verwendung in Bug-Bounty-Berichten. Es wurden keine Exploit-Tools entwickelt. Alle Analysen beruhen auf Daten, die im Rahmen autorisierter Sicherheitsforschung rechtmäßig erlangt wurden.*



