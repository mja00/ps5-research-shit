# Sicherheitsprozessor A53 — Sicherheitsbefundbericht

**Ziel**: Firmware 13.60 des sicheren PS5-Coprozessors A53 (Aeolia/Belize)  
**Analysebasis**: EL3-Live-SRAM-Dump + DRAM-Hardware-Dump + DWARF-Symbole (FW 01.00)  
**Datum**: 2026-11-17  
**Einstufung**: Bug-Bounty-Bericht — Sicherheitsanalyse

---

## Zusammenfassung

Die Analyse der Firmware 13.60 des sicheren PS5-Coprozessors A53 anhand eines EL3-Live-SRAM-Dumps, von DRAM-Hardware-Dumps und eines Abgleichs mit DWARF-Debugsymbolen der Firmware 01.00 legt die Sicherheitsarchitektur der drei Hauptsubsysteme der A53 offen: **MMC** (Memory Management Controller / IOMMU), **IOC** (IO Controller / NVMe-Flash) und **ZCN** (Zcrypt/Compression-Engine / Kryptografie). Über 125 Funktionen wurden dekompiliert und benannt sowie mehr als 50 ZCN-DWARF-Funktionen katalogisiert. Dadurch wurden das Autorisierungsmodell, DMA-Schutzmechanismen, Adressübersetzungsverfahren, Hardware-Registerschnittstellen und die vollständige Flash-Verschlüsselungspipeline sichtbar. In den MMC- und IOC-Subsystemen wurden vier eigenständige AUTHID-Autorisierungssperren erkannt (je zwei); der PASID-basierte Isolationsmechanismus der ZCN-Kryptografie-Engine wurde vollständig analysiert.

Die A53 läuft auf ARM Exception Level 3 (EL3) — der höchsten Berechtigungsstufe — und dient als Sicherheitsinstanz zwischen der x86-Host-CPU und den GPU-Hardware-Ressourcen. Alle GPU-Speicherzuordnungen und NVMe-Flash-Vorgänge laufen über sie.

### Schweregradübersicht

| # | Befund | Schweregrad | Kategorie |
|---|---|---|---|
| S-01 | Einheitliche AUTHID-Autorisierung — eine Identität kontrolliert IOMMU + NVMe | **Hoch** | Zugriffskontrolle |
| S-04 | IOMMU-PTE-Poison — TOCTOU-Rennen zwischen Stufe 3 und Stufe 5 (Use-after-free physischer Seite) | **Hoch** | Speichersicherheit |
| S-10 | Gemeinsam genutzte softc — kein Integritätsschutz, einzelne Beschädigung gewährt Vollzugriff | **Hoch** | Architektur |
| S-03 | DMA-Schreibbereichsprüfung — Umgehungsflag in Bit 48 | **Mittel** | Eingabevalidierung |
| S-05 | IOC-Flashbereichsprüfung — Konfigurationsflag als Hauptschalter | **Mittel** | Eingabevalidierung |
| S-07 | 500-ms-Engine-Timeout — Panic-Handler im beschreibbaren DRAM (Pfad zur Codeausführung) | **Mittel** | Verfügbarkeit |
| S-02 | Firmware-DMA-Adressumwandlung — bedingtes XOR von Bit 19 | Informativ | Adressübersetzung |
| S-06 | NVMe-Hardware-Registerkarte — vollständiger MMIO-Katalog | Informativ | Hardwareschnittstelle |
| S-08 | Zwei DMA-Schreibpfade — Trennung von Metadaten- und Datenadresse | Informativ | DMA-Architektur |
| S-09 | 26-Bit-Kanalbitmap — statisch, keine Widerrufsmöglichkeit | Informativ | Designbeobachtung |
| S-11 | Nicht begrenztes Durchlaufen einer Hashtabellen-Kollisionskette (MMC + IOC) | **Mittel** | Verfügbarkeit |
| S-12 | Nicht-atomarer SRAM-Cache-Referenzzähler — Rennen beim Dekrementieren | **Mittel** | Speichersicherheit |
| S-13 | Unterdrückung des Audit-Protokolls über AUTHID-Berechtigungsflags | **Mittel** | Rechenschaftspflicht |
| S-14 | Privilegierte DMA-Zuordnung umgeht alle Adressprüfungen | Informativ | DMA-Architektur |
| S-15 | Umgehung der ZCN-Krypto-PASID über Befehlsbit 26 | **Hoch** | Zugriffskontrolle |
| S-16 | ZCN-Request-ID-Konfiguration bei Initialisierung auf null gesetzt | **Mittel** | Konfiguration |
| S-17 | Ungültiger Zugriff auf Key Management Block ist behebbar | **Mittel** | Kryptografische Schlüsselverwaltung |
| S-18 | SHA-256 für Flash-Integrität trotz Bezeichnung „SHA-3“ verwendet | Informativ | Kryptografisches Design |

**4 Hoch / 8 Mittel / 6 Informativ**

---

## Inhaltsverzeichnis

1. [Befund S-01: Einheitliches AUTHID-Autorisierungsmodell](#s-01)
2. [Befund S-02: Firmware-DMA-Adressumwandlung — Umfang und Grenzen](#s-02)
3. [Befund S-03: Umgehungsvektor bei der DMA-Schreibbereichsprüfung](#s-03)
4. [Befund S-04: IOMMU-PTE-Poisonwert — Risiko veralteter TLB-Einträge](#s-04)
5. [Befund S-05: IOC-Flashbereichsprüfung](#s-05)
6. [Befund S-06: Offenlegung der NVMe-Controller-Hardware-Register](#s-06)
7. [Befund S-07: 500-ms-Engine-Timeout — DoS-zu-Panic-Pfad](#s-07)
8. [Befund S-08: Zwei DMA-Schreibpfade — Metadaten gegenüber Daten](#s-08)
9. [Befund S-09: 26-Bit-Kanalberechtigungsbitmap — statische Autorisierung](#s-09)
10. [Befund S-10: Gemeinsames softc-Strukturlayout der Subsysteme](#s-10)
11. [Befund S-11: Nicht begrenztes Durchlaufen einer Hashtabellen-Kollisionskette](#s-11)
12. [Befund S-12: Nicht-atomarer SRAM-Cache-Referenzzähler — Rennen beim Dekrementieren](#s-12)
13. [Befund S-13: Unterdrückung des Audit-Protokolls über AUTHID-Berechtigung](#s-13)
14. [Befund S-14: Privilegierte DMA-Zuordnung ohne Adressprüfung](#s-14)
15. [Befund S-15: Umgehung der ZCN-Krypto-PASID über Befehlsbit 26](#s-15)
16. [Befund S-16: ZCN-Request-ID-Konfiguration auf null gesetzt](#s-16)
17. [Befund S-17: Ungültiger KMB-Zugriff ist behebbar](#s-17)
18. [Befund S-18: SHA-256 trotz Bezeichnung „SHA-3“ verwendet](#s-18)
19. [Architekturüberblick](#architecture)
20. [Hardware-Registerkatalog](#hw-registers)
21. [Methodik](#methodology)

---

<a id="s-01"></a>
## S-01: Einheitliches AUTHID-Autorisierungsmodell

**Schweregrad**: Hoch  
**Kategorie**: Zugriffskontrollarchitektur  
**Funktionen**: `authid_gate_cmd_dispatch` (0x04C02458), `MMC_completionAuthidGate` (0x04C02328), `IOC_authidGatedFlashDispatch` (0x04C19124), `IOC_executePipelineLoop` (0x04C19254)

### Beschreibung

Sowohl das MMC- (IOMMU-) als auch das IOC-Subsystem (NVMe-Flash) setzen Zugriffskontrolle über ein gemeinsam genutztes AUTHID-basiertes Autorisierungsmodell durch. Die AUTHID wird zum Zeitpunkt der Geräteöffnung aus `ucred+0xBC` des anfragenden Prozesses ausgelesen und in der Struktur `softc` gespeichert. Alle nachfolgenden Vorgänge werden anhand dieser Identität kontrolliert.

### Mechanismus

```
Layout der zwischen MMC und IOC gemeinsam genutzten softc-Struktur:
  +0x4B0: uint64  — 26-Bit-Kanalberechtigungsbitmap (& 0x3FFFFFF)
  +0x4B8: uint64  — AUTHID / Berechtigungsflags

MMC-Autorisierungssperre (authid_gate_cmd_dispatch, 0x04C02458):
  authid = *(softc + 0x4B8)        // bei open() erfasst
  bitmap = *(softc + 0x4B0)        // Kanalbitmap pro Prozess
  
  // DVM- (Distributed Virtual Memory) und SDP-Steuerung ist eine
  // deterministische Funktion der AUTHID:
  dvm_control = f(authid)
  sdp_control = f(authid)
  
  // Sperre pro Kanal:
  if ((1 << channel) & bitmap) == 0: Befehl VERWEIGERN

IOC-Autorisierungssperre (IOC_authidGatedFlashDispatch, 0x04C19124):
  channel   = (param >> 27) & 0x1F     // 5-Bit-Kanalindex
  bitmap    = *(obj + 0x4B0) & 0x3FFFFFF
  cap_flags = *(obj + 0x4B8)
  
  // Berechtigungsprüfung: 0x1000 = Flash-Lesen, 0x2000 = Flash-Schreiben
  required = (param & 0x200) ? 0x2000 : 0x1000
  
  if (required & cap_flags) == 0: VERWEIGERN
  if ((1 << channel) & bitmap) == 0: VERWEIGERN

MMC-Abschlusssperre (MMC_completionAuthidGate, 0x04C02328):
  // Wird als Callback von MMC_processDmaCompletions aufgerufen
  channel = (completion_word >> 27) & 0x1F
  direction = (completion_word & 0x200) ? WRITE : READ
  
  cap_required = direction ? 0x2000 : 0x1000
  if (cap_required & *(softc + 0x4B8)) == 0: VERWEIGERN
  if ((1 << channel) & *(softc + 0x4B0) & 0x3FFFFFF) == 0: VERWEIGERN
  
  // Hinweis: DIESELBE Prüfung sowohl beim Einreichen (Dispatch) als auch beim Abschluss
```

### Sicherheitsauswirkungen

1. **Einzelne Identitätsquelle**: Die beim Öffnen des Geräts erfasste AUTHID ist die einzige Identität für alle nachfolgenden Autorisierungsentscheidungen beider Subsysteme. Eine Kompromittierung der AUTHID gewährt sowohl Zugriff auf IOMMU-Zuordnungen als auch auf Flash-E/A.

2. **Statische Bitmap**: Die 26-Bit-Berechtigungsbitmap bei `softc+0x4B0` wird einmal gesetzt und während der Sitzung nicht widerrufen. Eine dynamische Neubewertung findet nicht statt.

3. **Deterministische Steuerung**: DVM-/SDP-Steuerwerte sind deterministische Funktionen der AUTHID — ist die Zuordnungsfunktion AUTHID→Steuerwert bekannt, kann der Zugriffsbereich jeder AUTHID vorhergesagt werden.

4. **Zugriff auf zwei Subsysteme**: Eine einzelne kompromittierte `softc`-Struktur würde dem Angreifer sowohl die Möglichkeit zur GPU-Speicherzuordnung als auch Lese-/Schreibzugriff auf den NVMe-Flash geben.

5. **Defense-in-Depth mit gemeinsam genutzter Schwachstelle**: AUTHID wird sowohl beim Einreichen des Befehls (`authid_gate_cmd_dispatch`) als auch im Abschluss-Callback (`MMC_completionAuthidGate`) geprüft. Beide Sperren lesen jedoch dieselben ungeschützten Felder `softc+0x4B0/0x4B8`, ohne Sperre oder Integritätsprüfung. Wird softc zwischen Dispatch und Abschluss beschädigt, können die beiden Sperren bei der Autorisierung zu widersprüchlichen Entscheidungen gelangen (TOCTOU).

### Belege

- MMC-Dispatch-Sperre bei `authid_gate_cmd_dispatch` (el3_dump 0x102458 / SRAM 0x04C02458)
- MMC-Abschlusssperre bei `MMC_completionAuthidGate` (SRAM 0x04C02328) — **NEU**
- IOC-Sperre bei `IOC_authidGatedFlashDispatch` (SRAM 0x04C19124) bestätigt
- IOC-Pipeline-Sperre bei `IOC_executePipelineLoop` (SRAM 0x04C19254) bestätigt
- Bitmapmaske `& 0x3FFFFFF` in allen Sperren identisch
- Dieselben `softc`-Offsets (+0x4B0, +0x4B8) in allen Sperren verwendet
- Insgesamt 4 AUTHID-Sperren gefunden: 2 MMC (Dispatch + Abschluss), 2 IOC (Dispatch + Pipeline)

---

<a id="s-02"></a>
## S-02: Firmware-DMA-Adressumwandlung — Umfang und Grenzen

**Schweregrad**: Informativ (Verschleierung, keine Sicherheitsgrenze)  
**Kategorie**: Adressübersetzung  
**Funktionen**: `MmControllerPipelineRwRing_issueDmaRead` (0x04C0C168), `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294)

### Beschreibung

Die analysierten DMA-Hilfspfadfunktionen der A53-Firmware XOR-verknüpfen Bit 19 bedingt im an den DMA-Pfad übermittelten Adresswert. Es handelt sich um eine firmwareseitige Adressumwandlung in diesen Aufrufpfaden; dies ist kein Beleg dafür, dass DRAM-Inhalte im Ruhezustand verschlüsselt/verschleiert sind oder dass x86-CPU-Lesezugriffe diese Umwandlung verwenden.

### Mechanismus

```
Firmware-DMA-Adressumwandlung (in 4 Funktionen beobachtet):

  if (physical_addr >> 19) >= 0x99:
      scrambled_addr = physical_addr ^ 0x80000    // Bit 19 XOR-verknüpfen
  else:
      scrambled_addr = physical_addr               // unverändert

Schwellenwert: 0x99 << 19 = 0x04C80000
  → Adresswerte ab etwa 0x04C80000 gelangen in den umgewandelten Pfad
  → Das XOR von Bit 19 gehört zum analysierten DMA-Hilfscode
  → Diese Bedingung klassifiziert nicht die von x86-`kernel_copyout()` zurückgegebenen Bytes
```

### Sicherheitsauswirkungen

1. **Trivial umkehrbar**: XOR mit einer festen Konstante bietet einem Angreifer, der die Firmware ausgelesen hat, keine nennenswerte Sicherheit.

2. **Schwellenwertabhängig**: Der Schwellenwert 0x99 bildet eine vorhersagbare Grenze — Adressen darunter werden nicht verändert, Adressen darüber XOR-verknüpft.

3. **Nur Datenverschleierung**: Der direkte DMA-Schreibpfad (`dma_write_direct`, 0x04C0C348) überspringt die Verschleierung für Seitentabellen-Metadatenschreibzugriffe vollständig, wodurch für diese Firmware-DMA-Vorgänge zwei Adressverarbeitungspfade bestehen.

### Belege

- Verschleierung bestätigt in `dma_read_scrambled`, `dma_write_scrambled`, `dma_read_error_track`, `page_range_dma_init`
- Direkter Pfad in `dma_write_direct` (0x04C0C348) bestätigt — ruft DRAM 0x0051BE34 anstelle von 0x0051B000 auf
- Diese Analyse zeigt keinen Beleg dafür, dass die Umwandlung auf x86-Direct-Map-Lesezugriffe oder auf Inhalte von `a53-ctrl-*`/`mmdriverparam`-Dumps angewendet wird.

---

<a id="s-03"></a>
## S-03: Umgehungsvektor bei der DMA-Schreibbereichsprüfung

**Schweregrad**: Mittel  
**Kategorie**: Eingabevalidierung  
**Funktionen**: `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294), `MmControllerPipelineRwRing_issueDmaWriteDirect` (0x04C0C348)

### Beschreibung

DMA-Schreibvorgänge erzwingen eine Prüfung des physischen Adressbereichs, die Schreibvorgänge auf [0x04000000, 0xFC000000] beschränkt. Ein spezielles Flagbit (Bit 48) umgeht die Bereichsprüfung jedoch vollständig.

### Mechanismus

```
DMA-Schreibbereichsprüfung:

  if (addr & 0xFFFF000000000000) == 0x1000000000000:
      // BIT 48 GESETZT → Bereichsprüfung umgehen, Schreiben erlauben
      proceed_with_dma_write()
      
  else if (addr + size < 0xFC000001) AND (addr >> 0x1A != 0):
      // Normaler Bereich: [0x04000000, 0xFC000000]
      proceed_with_dma_write()
      
  else:
      return 0xFFFFFFFF   // ABGELEHNT
```

### Sicherheitsauswirkungen

1. **Umgehung durch Bit 48**: Das Setzen von Bit 48 der Adresse (`0x0001XXXXXXXXXXXX`) umgeht die Bereichsbeschränkung [0x04000000, 0xFC000000]. Ursprung und beabsichtigter Zweck dieses Flags müssen noch untersucht werden — es könnte ein privilegierter DMA-Modus für interne Vorgänge sein.

2. **SRAM ausgeschlossen**: Adressen unter 0x04000000 (einschließlich des A53-SRAM bei 0x04C00000 im Host-PA-Adressraum ... siehe Hinweis) werden durch die Prüfung `addr >> 0x1A != 0` ausgeschlossen. Der SRAM-Bereich, wie er im eigenen Adressraum der A53 sichtbar ist, beginnt jedoch bei 0x04C00000 und liegt damit IM erlaubten Bereich. Die Prüfung arbeitet mit der Zieladresse des physischen Speichers, nicht mit der A53-VA.

3. **Obergrenze**: Die Grenze 0xFC000000 schließt das obere Ende des 4-GB-Adressraums (0xFC000000–0xFFFFFFFF) aus, in dem wahrscheinlich MMIO-Register liegen.

### Belege

- Bereichsprüfung in `dma_write_scrambled` (0x10C294) und `dma_write_direct` (0x10C348) identisch bestätigt
- DMA-Lesezugriffe haben KEINE Bereichsbeschränkung — nur Schreibzugriffe werden geprüft
- Durchsetzung des Referenzzählers bei descriptor+0x2E (Schreibzugriffe) und descriptor+0x0E (Lesezugriffe) verhindert Use-after-free bei DMA-Deskriptoren

---

<a id="s-04"></a>
## S-04: IOMMU-PTE-Poisonwert — Risiko veralteter TLB-Einträge

**Schweregrad**: Hoch (TOCTOU-Rennen in der IOMMU — Use-after-free einer physischen Seite)  
**Kategorie**: Speichersicherheit  
**Funktionen**: `MmPipelineApp_updateUnmap` (0x04C15AD8), `iommu_2ndlvl_pt_mapper` (0x04C06640)

### Beschreibung

Wenn IOMMU-Seitentabelleneinträge (PTEs) bei Unmap-Vorgängen freigegeben werden, werden sie mit dem **Poisonwert** `0xC8000000000486` überschrieben. Nachfolgende Vorgänge erkennen diesen Poisonwert, um Double-Free zu verhindern; er verhindert jedoch NICHT, dass veraltete TLB-Einträge verwendet werden, falls die TLB-Invalidierung fehlschlägt oder verzögert wird.

### Mechanismus

```
Lebenszyklus des PTE:
  1. MAP:   PTE = physical_addr | flags        (z. B. 0x200000000000003)
  2. UNMAP: PTE = 0xC8000000000486              (Poison-Sentinel)
  3. FREE:  PA-Bereich wird dem Allokator zurückgegeben

Poison-Erkennung im Unmap-Pfad:
  if (pte & 0xC8000000000007) == 0xC8000000000006:
      → FEHLER 0xA7 (Double-Free erkannt)

Beobachtete gültige PTE-Formate:
  0x200000000000003  — gültiges Leaf (Lesen/Schreiben, nicht gecacht)
  0x200000000000103  — gecachtes Leaf (Lesen/Schreiben, gecacht)
  0x200000000002003  — Zeiger auf Tabelle der zweiten Ebene
  0xC8000000000486   — POISON (freigegebener Eintrag)
```

### Sicherheitsauswirkungen

1. **TLB-Rennen**: Zwischen dem Setzen des PTE auf Poison und dem Abschluss der TLB-Invalidierung (über `MmPipelineApp_submitDvmTlbi`) könnte ein veralteter TLB-Eintrag Zugriff auf die freigegebene physische Seite erlauben. Die TLB-Invalidierung ist Stufe 5 der fünfstufigen Pipeline; zuvor finden vier Stufen statt.

2. **Poisonwert als gültiger PTE**: Würde der Poisonwert `0xC8000000000486` (unter Umgehung der Sentinel-Prüfung) als gültiger PTE interpretiert, würde er Folgendes abbilden:
   - PA = 0 (Bits der physischen Adresse sind null)
   - Flags = 0x486 (spezifische Attributbits)
   Dadurch könnte eine Zuordnung zur physischen Adresse 0 mit spezifischen Berechtigungen entstehen.

3. **Latenz in der fünfstufigen Pipeline**: Der Unmap-Vorgang durchläuft:
   Stufe 1 (PDE) → Stufe 2 (PtPresent) → Stufe 3 (PTE-Schreibzugriff) →
   Stufe 4 (abschließende Arbeit) → Stufe 5 (DVM TLBI)
   
   Das PTE wird in Stufe 3 auf Poison gesetzt, die TLB-Invalidierung erfolgt aber erst in Stufe 5. Während Stufe 4–5 könnte der alte TLB-Eintrag noch aktiv sein.

### Belege

- Poisonwert in der Dekompilierung von `MmPipelineApp_updateUnmap` bestätigt
- Fünfstufige Pipeline durch DWARF-Methodennamen und Dekompilierung bestätigt
- Double-Free-Erkennung (Fehler 0xA7) im Unmap-Handler bestätigt
- TLB-Invalidierung in Stufe 5 über `MmPipelineApp_submitDvmTlbi` (0x04C113F8)

---
<a id="s-05"></a>
## S-05: IOC-Flashbereichsprüfung

**Schweregrad**: Mittel  
**Kategorie**: Eingabevalidierung  
**Funktion**: `IOC_validateFlashRange` (0x04E28398)

### Beschreibung

Das IOC-Subsystem prüft Flash-Zugriffsbereiche vor NVMe-Befehlen. Die Prüfung erzwingt Seitenausrichtung und eine Maximalgröße, hängt aber von einem manipulierbaren Konfigurationsflag ab.

### Mechanismus

```
IOC-Flashbereichsprüfung (IOC_validateFlashRange, 0x04E28398):
  config_byte = *(obj + 0x3EDC)
  if (config_byte & 0x4) == 0:
      return DENY                // Flash-Zugriff deaktiviert
  if (offset & 0x3FFF) != 0:
      return DENY                // muss an 0x3FFF ausgerichtet sein (16-KiB-Seiten)
  if (0x3FFFF + size) >= 0x40000:
      return DENY                // größer als Maximalbereich (256 KiB)
  return ALLOW
```

### Sicherheitsauswirkungen

1. **Konfigurationsflag**: Bit 2 von `obj+0x3EDC` ist der Hauptschalter für Flash-Zugriffe. Kann das Byte beschädigt werden (z. B. durch eine DRAM-Schreibprimitive), lässt sich die gesamte Bereichsprüfung umgehen.
2. **16-KiB-Ausrichtung**: Flash-Zugriffe müssen an der 0x3FFF-Seitengrenze ausgerichtet sein; so werden unterseitige Muster verhindert, die Daten über Seitengrenzen hinweg offenlegen könnten.
3. **256-KiB-Maximum**: Einzelvorgänge sind auf 256 KiB (0x40000 Byte) begrenzt und damit ist die Auswirkung eines einzelnen unautorisierten Lese-/Schreibzugriffs beschränkt.

### Belege

- Prüfung in der Dekompilierung von `IOC_validateFlashRange` (0x04E28398) bestätigt
- 16-KiB-Seitengröße entspricht der IOMMU-Seitengranularität
- NSID-Partitionsverwaltung verwendet getrennte 17-Bit-Bitmaps bei obj+0x11E0

---

<a id="s-06"></a>
## S-06: Offenlegung der NVMe-Controller-Hardware-Register

**Schweregrad**: Informativ  
**Kategorie**: Hardwareschnittstelle  
**Funktionen**: `IOC_nvmControllerEnable` (0x04C16994), `IOC_execute` (0x04C18710), `IOC_processNvmCompletions` (0x04C184D0), `IOC_updateForNvmIoCompletions` (0x04C185F0)

### Beschreibung

Die A53-Firmware greift über memory-mapped I/O direkt auf NVMe-Controller-Register zu. Die vollständige Registerkarte wurde aus der Dekompilierung ermittelt.

### NVMe-Hardware-Registerkarte

| Registeradresse | Breite | Funktion | Zugriff |
|-----------------|-------|----------|--------|
| 0x04468800 | 32 Bit | NVMe-Controllerkonfiguration 1 | R/W |
| 0x04468804 | 32 Bit | NVMe-Controllerkonfiguration 2 | R/W |
| 0x04468808 | 32 Bit | NVMe-Controllerkonfiguration 3 | R/W |
| 0x0446880C | 32 Bit | NVMe-Controllerkonfiguration 4 | R/W |
| 0x04468810 | 32 Bit | NVMe-Controllerstatus | Lesen |
| 0x04468814 | 32 Bit | NVMe-Controllerkonfiguration 5 | R/W |
| 0x02060018 | 32 Bit | Kopfindex der NVMe-Abschlusswarteschlange | Lesen |
| 0x020C7000 | 32 Bit | NVMe-E/A-Abschlusszähler 1 | Lesen |
| 0x02060010 | 32 Bit | NVMe-E/A-Abschlusszähler 2 | Lesen |
| 0x02290298 | 32 Bit | NVMe-E/A-Abschlusszähler 3 | Lesen |

### Sequenz zum Aktivieren des NVMe-Controllers

```
IOC_nvmControllerEnable (0x04C16994):
  if (enable_flag & 1):
      *(0x04468800) = config_value
      *(0x04468808) = status_value
      *(0x0446880C) = flags
      *(0x04468810) = control
      *(0x04468814) = ext_config
  else:
      *(0x04468804) = disable_config
```

### Sicherheitsauswirkungen

Diese Register werden direkt durch A53-SRAM-Code (EL3) angesprochen. Die Adressen liegen im durch Syshub-TLB abgebildeten Bereich und sind damit nur von der A53 zugänglich. Jede primitive Codeausführung auf der A53 bei EL3 hätte jedoch direkten Zugriff, um den NVMe-Controller ein- oder auszuschalten und Abschlusswarteschlangen zu manipulieren.

---

<a id="s-07"></a>
## S-07: 500-ms-Engine-Timeout — DoS-zu-Panic-Pfad

**Schweregrad**: Mittel (Panic-Handler im beschreibbaren DRAM — Eskalation zur Codeausführung)  
**Kategorie**: Verfügbarkeit  
**Funktion**: `engine_polling_loop` (0x04C0C9B8)

### Beschreibung

Die Hauptabfrageschleife der Engine implementiert einen 500-ms-Hardware-Watchdog. Schreiten die Abschlusszähler nicht innerhalb von 500 ms fort, fällt die Firmware auf einen Panic-Handler im DRAM zurück.

### Mechanismus

```
engine_polling_loop (0x04C0C9B8):
  while (true):
      timer = read_hw_timer_64()         // 0x02010058/5C
      status = *(0x02002000)             // Engine-Status
      dma_status = *(0x02001000)         // DMA-Status
      // Abschlüsse verarbeiten ...
      completion_count = min(
          *(0x020C7000),                 // CQ 1
          *(0x02060010),                 // CQ 2
          *(0x02290298)                  // CQ 3
      )
      *(0x02060018) = new_head           // Doorbell aktualisieren
      if *(0x022902F8) & 0x800C0000:
          handle_error()
      if (current_time - start_time) > 500ms:
          → DRAM-Panic-Handler (0xFB622C68)
```

### Sicherheitsauswirkungen

1. **Denial of Service**: Kann ein Angreifer das Fortschreiten der Abschlusszähler verhindern (etwa durch Blockieren von NVMe-Abschlüssen oder Beschädigung der Abschlusswarteschlange), gerät die Engine innerhalb von 500 ms in einen Panic-Zustand.
2. **Panic-Handler im DRAM**: Der Rückfallhandler liegt an DRAM-Adresse 0xFB622C68. Ist DRAM über die DMA-Schreibprimitive beschreibbar, könnte der Handler ersetzt und ein DoS in Codeausführung verwandelt werden.
3. **Dreifachsynchronisierung**: Es wird das Minimum dreier Abschlusszähler verwendet; alle drei müssen fortschreiten. Das Blockieren eines einzigen Zählers löst den Timeout aus.

---

<a id="s-08"></a>
## S-08: Zwei DMA-Schreibpfade — Trennung von Metadaten und Daten

**Schweregrad**: Informativ (Architekturbeobachtung)  
**Kategorie**: DMA-Architektur  
**Funktionen**: `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294), `MmControllerPipelineRwRing_issueDmaWriteDirect` (0x04C0C348)

### Beschreibung

Die Firmware verwaltet zwei unterschiedliche DMA-Schreibpfade mit verschiedenem Verhalten bei der Adressumwandlung:

| Pfad | Funktion | Adressumwandlung | DRAM-Handler | Zweck |
|------|----------|------------------|-------------|-------|
| Verschleiert | 0x04C0C294 | XOR Bit 19, wenn addr>>19 >= 0x99 | 0x0051B000 | Datenschreibzugriffe |
| Direkt | 0x04C0C348 | Keine (Durchreichung) | 0x0051BE34 | Seitentabellen-Metadaten |

### Sicherheitsauswirkungen

1. **Getrennte DRAM-Handler**: Die Pfade rufen unterschiedliche DRAM-Funktionen auf (0x0051B000 bzw. 0x0051BE34), die möglicherweise verschiedene Berechtigungsprüfungen oder Protokollierung verwenden.
2. **Metadatenschreibzugriffe umgehen Verschleierung**: Seitentabellenaktualisierungen verwenden den direkten Pfad; IOMMU-PTEs werden daher ohne XOR an ihre tatsächlichen physischen Adressen geschrieben.
3. **Mögliche Verwechslung**: Könnte ein Angreifer Metadatenschreibzugriffe auf den verschleierten Pfad (oder umgekehrt) umleiten, würde die Adresse nicht stimmen. Das könnte Seitentabellen beschädigen oder Daten an unbeabsichtigte Stellen schreiben.

---

<a id="s-09"></a>
## S-09: 26-Bit-Kanalberechtigungsbitmap — statische Autorisierung

**Schweregrad**: Informativ (Designentscheidung, keine Schwachstelle)  
**Kategorie**: Ressourcenverwaltung  
**Funktionen**: `authid_gate_cmd_dispatch` (0x04C02458), `IOC_authidGatedFlashDispatch` (0x04C19124)

### Beschreibung

MMC und IOC verwenden beide bei `softc+0x4B0` eine 26-Bit-Kanalberechtigungsbitmap. Sie unterstützt bis zu 26 unabhängige Kanäle; jedes Bit kontrolliert den Zugriff auf einen Kanal.

### Mechanismus

```
Kanalautorisierung:
  bitmap = *(softc + 0x4B0) & 0x3FFFFFF    // 26-Bit-Maske
  if ((1 << channel_id) & bitmap) == 0:
      Vorgang VERWEIGERN
```

### Sicherheitsauswirkungen

1. **Maximal 26 Kanäle**: Die Maske begrenzt das System auf 26 Kanäle. Das bei MMC beobachtete Muster mit sechs Kanälen pro Pipeline-Stufe verwendet nur 6 der 26 verfügbaren Kanäle.
2. **Bitmap nicht widerrufbar**: Einmal gesetzt, wird die Bitmap nicht dynamisch widerrufen. Berechtigungen lassen sich nur durch Schließen und erneutes Öffnen des Geräts ändern.
3. **Alles-oder-nichts je Kanal**: Ein Kanal ist vollständig zugänglich oder vollständig gesperrt; innerhalb eines Kanals gibt es keine Abstufung nach Vorgang.
4. **IOC ergänzt Berechtigungsprüfung**: Das IOC fügt bei `obj+0x4B8` Berechtigungsflags hinzu (0x1000 Lesen, 0x2000 Schreiben) und bietet damit eine Vorgangsgranularität, die MMC fehlt.

---

<a id="s-10"></a>
## S-10: Gemeinsames softc-Strukturlayout der Subsysteme

**Schweregrad**: Hoch  
**Kategorie**: Architektur  
**Funktionen**: Alle Autorisierungssperren

### Beschreibung

MMC und IOC verwenden für sicherheitskritische Felder dasselbe `softc`-Strukturlayout. Eine einzige Speicherbeschädigung der `softc`-Struktur kann deshalb die Autorisierung BEIDER Subsysteme gleichzeitig kompromittieren.

### Gemeinsames Layout

```
softc (bestätigte gemeinsame Offsets):
  +0x4A8: Bitmap ausgeführter Befehle (11-Bit, Maske 0x7FF)
  +0x4B0: Kanalberechtigungsbitmap (26-Bit, Maske 0x3FFFFFF)
  +0x4B8: AUTHID / Berechtigungsflags
  +0x4D0: Bitmap aktiver Kanäle
  +0x4D8: Zustand des NVMe-Abschlussrings
  +0x4EC: Basisadresse des NVMe-Abschlussrings
  +0x4FC: Konfigurationsparameter
  +0x504: Konfigurationsparameter 2
  +0x508: Fehler-/Audit-Kontext
```

### Sicherheitsauswirkungen

1. **Einzelnes Beschädigungsziel**: Das Ändern von 8 Byte bei `softc+0x4B0` (alle 26 Bits setzen) würde Zugriff auf alle Kanäle in MMC und IOC gewähren.
2. **Berechtigungsausweitung**: Eine Änderung von `softc+0x4B8`, die sowohl 0x1000 als auch 0x2000 setzt, gewährt Lese- und Schreibzugriff auf den NVMe-Flash.
3. **Kein beobachteter Integritätsschutz**: `softc` liegt in beschreibbarem Speicher; im dekompilierten Code wurde kein HMAC, keine Prüfsumme und keine sonstige Integritätsprüfung festgestellt.

---

<a id="s-11"></a>
## S-11: Nicht begrenztes Durchlaufen einer Hashtabellen-Kollisionskette

**Schweregrad**: Mittel  
**Kategorie**: Verfügbarkeit / Denial of Service  
**Funktionen**: `MMC_hashTableLookup` (0x04C00280), `IOC_hashTableLookup` (0x04C17280), `IOC_hashTableRemove` (0x04C173B0), `IOC_hashTableFind` (0x04C172F4)

### Beschreibung

MMC und IOC implementieren Hashtabellen zur Zuordnung von Ringeintragsschlüsseln zu Werten. Das Durchlaufen der Kollisionskette in Such-, Find- und Remove-Vorgängen erfolgt über nicht begrenzte Schleifen ohne Iterationslimit oder Zykluserkennung. Eine zirkuläre Kette — etwa durch Speicherbeschädigung, Fault Injection oder feindliche Einfügemuster verursacht — würde den A53-EL3-Prozessor unbegrenzt aufhängen.

### Mechanismus

```c
// MMC_hashTableLookup (0x04C00280) — IDENTISCHES Muster in IOC_hashTableLookup
do {
    entry = *(table_base + index * 8);
    index = bucket_count + (entry >> 48);    // Verkettungszeiger folgen
} while ((int)entry != search_key && entry >> 48 != 0xFFFF);

// IOC_hashTableRemove (0x04C173B0) — noch problematischer:
do {
    // ... Kette durchlaufen ...
} while (true);   // nur return-Anweisungen beenden die Schleife
```

### Angriffsszenario

1. Speicherbeschädigung (z. B. über S-04-PTE-TOCTOU oder S-10-softc-Beschädigung) ändert einen Hashtabellen-Verkettungszeiger so, dass er auf einen früheren Eintrag zeigt und einen Zyklus bildet.
2. Die nächste Suche nach einem Schlüssel, der nicht im Zyklus liegt, gerät in die `do-while`-Schleife.
3. Die Schleife findet weder 0xFFFF (Kettenende) noch den Zielschlüssel.
4. Die A53 hängt bei EL3 und blockiert ALLE IOMMU- und NVMe-Vorgänge.
5. GPU und Host-CPU verlieren den Zugriff auf Speicherzuordnung und Flash-E/A.

### Belege

- `MMC_hashTableLookup` bei 0x04C00280: `do { ... } while (key != match && next != 0xFFFF)`
- `IOC_hashTableLookup` bei 0x04C17280: identisches Muster
- `IOC_hashTableRemove` bei 0x04C173B0: `do { ... } while (true)`; nur `return` beendet die Schleife
- Verkettungszeiger liegen in den oberen 16 Bits der 64-Bit-Einträge (`entry >> 48`)
- Hashfunktion wird über Funktionszeiger aufgerufen (`*(code *)*param_1`) — Zeigerbeschädigung könnte alle Schlüssel in denselben Bucket hashen und so die Kettenlänge maximieren

---

<a id="s-12"></a>
## S-12: Nicht-atomarer SRAM-Cache-Referenzzähler — Rennen beim Dekrementieren

**Schweregrad**: Mittel  
**Kategorie**: Speichersicherheit / Race Condition  
**Funktionen**: `IOC_sramCacheRefDecrement` (0x04E284C8), Bereinigung `FUN_04e55928` (0x04E55928)

### Beschreibung

Der SRAM-Cache des IOC-Subsystems verwendet für die Lebensdauerverwaltung von Cache-Einträgen einen 7-Bit-Referenzzähler (Bits 0–6 eines Bytes; Bit 7 ist ein Flag). Die Dekrementoperation (`IOC_sramCacheRefDecrement`) führt eine nicht atomare Read-Modify-Write-Sequenz aus. Tritt zwischen Lese- und Schreibzugriff ein Interrupt auf, kann der Zähler beschädigt werden und zu Use-after-free oder Double-Free von Cache-Einträgen führen.

### Mechanismus

```c
// IOC_sramCacheRefDecrement (0x04E284C8)
byte *pbVar2 = (byte *)(param_1 + param_2 + 4);
byte bVar1 = *pbVar2;                    // REFERENZZÄHLER LESEN
if ((bVar1 & 0x7F) != 0) {
    if (bVar1 == 0x81) {                 // Flag + letzte Referenz
        FUN_04e55928(param_1, param_2);  // bereinigen / freigeben
    } else {
        *pbVar2 = bVar1 - 1;            // dekrementiert SCHREIBEN — NICHT ATOMAR
    }
}
```

### Rennszenarien

1. **Double-Free**: Zwei gleichzeitige Pfade lesen `bVar1 = 0x81`. Beide rufen `FUN_04e55928` auf und geben den Eintrag doppelt frei. Die Bereinigungsfunktion setzt den Eintrag auf null und aktualisiert ohne Reentranzschutz eine Verwaltungsbitmap.
2. **Referenzzähler-Leck**: Zwei gleichzeitige Dekremente bei Zählerstand 2 lesen beide den Wert 2 und schreiben beide 1. Ergebnis: Der Zähler steht bei 1 statt bei 0; der Eintrag wird nie freigegeben.
3. **7-Bit-Überlauf**: Der maximale Referenzzählerstand ist 127 (0x7F). Werden durch schnelle Allokation mehr als 127 Referenzen angelegt, läuft der Zähler auf 0 über und gibt einen noch verwendeten Eintrag frei.

### Belege

- Referenzzähler ist ein einfaches Byte bei `param_1 + param_2 + 4`
- Keine LDREX/STREX-Operation (exklusives Laden/Speichern) oder andere atomare Operation beobachtet
- Keine Spinlock- oder Interrupt-Deaktivierungsumhüllung um das Dekrementieren
- `FUN_04e55928` manipuliert `param_1 + 2` (Verwaltungsbyte) ebenfalls nicht atomar

---

<a id="s-13"></a>
## S-13: Unterdrückung des Audit-Protokolls über AUTHID-Berechtigungsflags

**Schweregrad**: Mittel  
**Kategorie**: Rechenschaftspflicht / Protokollierung  
**Funktion**: `authid_gated_audit_log` (0x04C03464)

### Beschreibung

Der Audit-Mechanismus der A53-Firmware wird selbst durch AUTHID-Berechtigungsflags kontrolliert. Dadurch können privilegierte Prozesse ohne Auditspur arbeiten. Außerdem erzeugen fehlgeschlagene Autorisierungsversuche (Nichtübereinstimmung der Kanalbitmap) keinen Audit-Eintrag; ein Flag in der softc-Struktur kann die protokollierten Befehlsdetails zusätzlich kürzen.

### Mechanismus

```c
// authid_gated_audit_log (0x04C03464)

// Sperre 1: Berechtigungsbit 5 — deaktiviert Protokollierung vollständig
if (((uint)*(softc + 0x4B8) >> 5 & 1) == 0) {
    return;   // KEIN PROTOKOLLEINTRAG
}

// Sperre 2: Kanalbitmap — nicht autorisierte Kanäle werden nicht protokolliert
if (((1 << channel) & *(softc + 0x4B0) & 0x3FFFFFF) == 0) {
    return;   // NICHT AUTORISIERTER ZUGRIFF NICHT PROTOKOLLIERT
}

// Sperre 3: Sitzungs-ID-Prüfung bei softc+0x4B4
if (*(softc + 0x4B4) != -1 && local_session_id != *(softc + 0x4B4)) {
    return;   // ABWEICHENDE SITZUNG NICHT PROTOKOLLIERT
}

// Sperre 4: Flag zur Unterdrückung von Details
if ((*(byte *)(softc + 0x4A3) >> 2 & 1) != 0) {
    command_param &= 0xFFF;    // auf 12 Bit kürzen
    sub_cmd_count = 0;         // Details zu Unterbefehlen unterdrücken
}
```

### Sicherheitsauswirkungen

1. **Unsichtbare Rechteausweitung**: Beschädigt ein Angreifer `softc+0x4B8` so, dass Bit 5 gelöscht wird, kann er nachfolgende Vorgänge ohne Audit-Eintrag ausführen.
2. **Unbemerkter unautorisierter Zugriff**: Versucht ein Prozess, auf einen nicht autorisierten Kanal zuzugreifen, wird der Versuch bei fehlgeschlagener Bitmap-Prüfung nicht protokolliert. Brute-Force-Abfragen von Kanälen bleiben dadurch unentdeckt.
3. **Detailunterdrückung**: Wird Bit 2 bei `softc+0x4A3` durch Beschädigung gesetzt, werden Befehlsparameter auf 12 Bit gekürzt und die Anzahl der Unterbefehle auf null gesetzt. Protokolleinträge werden so forensisch nutzlos.
4. **Mehrstufige Unterdrückung**: Ein Angreifer mit Schreibzugriff auf softc kann Bit 5 bei +0x4B8 löschen, Bit 2 bei +0x4A3 setzen und +0x4B4 manipulieren, um nahezu alle Audit-Belege zu beseitigen.

---

<a id="s-14"></a>
## S-14: Privilegierte DMA-Zuordnung ohne Adressprüfung

**Schweregrad**: Informativ (beabsichtigt für privilegierten Pfad)  
**Kategorie**: DMA-Architektur  
**Funktion**: `dma_map_privileged` (0x04C05EC4)

### Beschreibung

Die Firmware enthält eine privilegierte DMA-Zuordnungsfunktion, die Bit 48 sowohl in Quell- als auch Zieladressen absichtlich setzt und damit die normale DMA-Schreibbereichsprüfung ([0x04000000, 0xFC000000]) umgeht. Die Funktion führt selbst keine Adressprüfung durch und vertraut dem Aufrufer vollständig.

### Mechanismus

```c
// dma_map_privileged (0x04C05EC4)
MMC_commandAllocate(
    0x10271880,                            // Basisregister
    *(param_1 + 0x10),                     // Deskriptor-Ring
    param_3 | 0x1000000000000,             // Quelle: Bit 48 GESETZT
    param_4 + param_3 | 0x1000000000000,   // Ziel: Bit 48 GESETZT (src + Basis)
    0xE0010001,                            // Befehlsflags
    0x180000,                              // Größenflags
    computed_perms,                        // aus Feld param_5
    param_2 & 0x7FFF | 0xD6000000         // 15-Bit-Parameter + Befehlspräfix
);
```

### Sicherheitsauswirkungen

1. **Umgehung durch Bit 48 dokumentiert**: Dies bestätigt den S-03-Befund, dass Bit 48 die DMA-Schreibbereichsprüfung umgeht. `dma_map_privileged` ist der vorgesehene Nutzer dieser Umgehung und benötigt für seine Vorgänge uneingeschränkten Zugriff.
2. **Keine Adressbereinigung**: Weder `param_3` (Quelladresse) noch `param_4` (Basisadresse) wird geprüft. Ein Angreifer, der diese Funktion über den Befehlsring erreichen kann, könnte beliebigen physischen Speicher zuordnen.
3. **Potenzial für Integer-Überlauf**: Das Ziel wird als `param_4 + param_3` berechnet. Sind beide große 64-Bit-Werte, kann die Summe überlaufen und auf eine unbeabsichtigte physische Adresse zeigen (das nachfolgende OR mit Bit 48 mildert manche Fälle).
4. **Erreichbarkeit**: Die Funktion wird über den MMC-Befehlsverarbeitungspfad aufgerufen, der AUTHID-geschützt ist. Eine direkte Ausnutzung erfordert entweder eine gültige privilegierte AUTHID oder die Beschädigung der AUTHID-Sperren (S-01, S-10).

---

<a id="s-15"></a>
## S-15: ZCN-Kryptografie-Engine — Umgehung der PASID über Befehlsbit 26

**Schweregrad**: Hoch  
**Kategorie**: Zugriffskontrolle — Kryptografie-Engine

### Beschreibung

Die ZCN-Engine (Zcrypt/Compression) im Titania-Chip verarbeitet alle Flash-Ver- und -Entschlüsselungsvorgänge über AES-XTS, SHA-256-Hashing und CMAC-Authentifizierung. Jeder ZCN-Befehl trägt eine PASID (Process Address Space ID) zur Isolation des DMA-Adressraums. Die PASID-Extraktionsfunktion `zcnGetCommandPasid` (DWARF 0x0602D020) enthält jedoch ein Privilegienflag: **Ist Bit 26 des ersten Dwords des Befehls gesetzt, wird die PASID auf 0 gesetzt** — die eigene PASID des Kernels.

### Beleg

```c
// Aus der Dekompilierung von zcnGetCommandPasid (DWARF 0x0602D020):
if ((cmd[0] >> 26) & 1) {
    *out_pasid = 0;  // PASID wird auf Kernel-PASID gesetzt
}
```

Kann ein Angreifer ZCN-Befehle mit gesetztem Bit 26 erstellen (z. B. durch einen beschädigten Pipeline-Befehl oder Schreibzugriff auf die SRAM-Befehlswarteschlange), kann er die PASID-basierte Adressraumisolation umgehen und über die Kryptografie-Engine DMA-Vorgänge gegen Kernel-Speicherbereiche ausführen.

### Auswirkung

Die PASID-Isolation ist die primäre Grenze zwischen verschiedenen Befehlsquellen in der ZCN-Engine. Ihre Umgehung ermöglicht DMA über Adressraumgrenzen hinweg: Ein Befehl aus einem Kontext könnte Speicher eines anderen lesen oder beschreiben. In Verbindung mit S-01 (einheitliche AUTHID) und der AES-XTS-Schlüsselverwaltung könnte dies die Entschlüsselung von Daten anderer Prozesse oder des Kernels selbst ermöglichen.

---

<a id="s-16"></a>
## S-16: ZCN-Request-ID-Konfiguration bei Initialisierung auf null gesetzt

**Schweregrad**: Mittel  
**Kategorie**: Konfiguration — Kryptografie-Engine

### Beschreibung

Bei `zcnDriverStartup` (DWARF 0x06033654) werden sowohl `Mp4ZcnReqID_Config0` (0x022E000C) als auch `Mp4ZcnReqID_Config1` (0x022E0010) auf null gesetzt. Diese Register sollen die Request-ID-Filterung/-Validierung für von der ZCN-Engine ausgegebene DMA-Transaktionen steuern. Die Nullkonfiguration deaktiviert die Request-ID-Prüfung und könnte jedem Bus-Master erlauben, ZCN-Befehle auszugeben.

### Beleg

```c
// Aus der Dekompilierung von zcnDriverStartup:
_DAT_022e000c = 0;  // Mp4ZcnReqID_Config0
_DAT_022e0010 = 0;  // Mp4ZcnReqID_Config1
```

### Auswirkung

Ohne Request-ID-Filter validiert die Hardware die Quelle von ZCN-Befehlsübermittlungen auf Bus-Ebene nicht. Dies reduziert Defense-in-Depth: Erlangt ein Angreifer Schreibzugriff auf die ZCN-Befehlswarteschlangen im SRAM, lehnt die Hardware Befehle nicht anhand der Bus-Identität des Anforderers ab.

---

<a id="s-17"></a>
## S-17: Ungültiger Zugriff auf Key Management Block ist behebbar

**Schweregrad**: Mittel  
**Kategorie**: Kryptografische Schlüsselverwaltung

### Beschreibung

Der ZCN-Fehlerhandler `handleAllZcnErrors` (DWARF 0x0602C9BC) behandelt `kZcnError_ILLEGAL_KMB_ACCESS` als Nutzungsfehler (`kIoControllerSysError_UsageError_IllegalKmbIndex`), statt sofort einen Halt auszulösen. Nach der Behandlung der Fehlerbenachrichtigung verarbeitet das IOC den nächsten Befehl weiter. In einem sicheren Kryptografiedesign sollte ein unzulässiger Zugriff auf den Key Management Block als fataler Sicherheitsverstoß mit vollständigem Halt behandelt werden, um das Offenlegen von Schlüsselmaterial oder Brute-Force-Abfragen zu verhindern.

### Beleg

Im Switch von `handleAllZcnErrors` wird der Fall ILLEGAL_KMB_ACCESS auf `kIoControllerSysError_UsageError_IllegalKmbIndex` abgebildet und fällt weiter zu `handleDeviceOpSourceErrorNotifyCommand` — einer Benachrichtigung, keinem Halt. Nur wenn der Benachrichtigungshandler selbst fehlschlägt, gelangt die Funktion zu `ioControllerHaltAndError`.

### Auswirkung

Ein Angreifer, der ZCN-Befehle übermitteln kann, könnte KMB-Schlüssel-Slot-Indizes prüfen, ohne einen System-Halt auszulösen. Jede Abfrage verrät, ob ein Schlüsselindex gültig ist (kein Fehler) oder ungültig (`ILLEGAL_KMB_ACCESS`) und ermöglicht damit eine Enumeration der Schlüssel-Slots. Der Fehlercode enthält außerdem die fehlerhafte Adresse und weitere Diagnoseinformationen.

---

<a id="s-18"></a>
## S-18: SHA-256 für Flash-Integrität trotz Bezeichnung „SHA-3“ verwendet

**Schweregrad**: Informativ  
**Kategorie**: Kryptografisches Design

### Beschreibung

Die Funktion `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) schreibt standardmäßige SHA-256-Start-Hashwerte in den SRAM-Hashkontext der ZCN-Engine, keine SHA-3- (Keccak-)Werte. Die IV-Konstanten (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19) sind die SHA-256-Initialisierungsvektoren nach FIPS 180-4.

### Beleg

„Sha3“ im Funktionsnamen ist irreführend. Der tatsächlich verwendete Hashalgorithmus ist SHA-256, kryptografisch solide, aber älter als SHA-3. Die abweichende Bezeichnung könnte entweder auf eine interne Versionskonvention („v3“) hindeuten oder darauf, dass die Hardware SHA-3 unterstützt, in der Produktion aber für SHA-256 konfiguriert ist.

### Auswirkung

Keine direkte Sicherheitsauswirkung — SHA-256 bleibt kryptografisch sicher. Die abweichende Bezeichnung könnte jedoch zu falschen Sicherheitsbewertungen und Dokumentationen führen.

---

<a id="architecture"></a>
## Architekturüberblick

### Architektur der A53-Subsysteme

```
                        PS5 A53 Secure Processor (ARM Cortex-A53, EL3)
                        ═══════════════════════════════════════════════
                                           │
                    ┌──────────────────────┴──────────────────────┐
                    │                                              │
            ┌───────▼────────┐                          ┌──────────▼─────────┐
            │  MMC Subsystem │                          │  IOC Subsystem     │
            │  (IOMMU)       │                          │  (NVMe Flash)      │
            └───────┬────────┘                          └──────────┬─────────┘
                    │                                              │
        ┌───────────┼───────────┐               ┌─────────────────┼──────────┐
        │           │           │               │                 │          │
   ┌────▼───┐  ┌───▼───┐  ┌───▼────┐    ┌─────▼─────┐  ┌───────▼──┐  ┌───▼───┐
   │5-Stage │  │DMA    │  │TLB     │    │NVMe       │  │ZCN      │  │PTDMA │
   │Pipeline│  │Engine │  │Mgmt    │    │Driver     │  │Crypto   │  │VQ    │
   └────┬───┘  └───┬───┘  └───┬────┘    └─────┬─────┘  └───┬─────┘  └───┬──┘
        │          │           │               │            │            │
        └──────────┴───────────┘               └────────────┴────────────┘
                    │                                        │
            ┌───────▼────────┐                    ┌──────────▼─────────┐
            │ AUTHID Gate    │                    │ AUTHID Gate        │
            │ softc+0x4B0   │                    │ softc+0x4B0       │
            │ softc+0x4B8   │                    │ softc+0x4B8       │
            │ 26-bit bitmap │                    │ 26-bit bitmap     │
            └───────┬────────┘                    │ + 0x1000/0x2000  │
                    │                             └──────────┬────────┘
                    │                                        │
            ┌───────▼────────────────────────────────────────▼───────┐
            │                  softc structure                       │
            │          Single point of authorization                 │
            └───────────────────────────────────────────────────────┘
```

### Modell der Adressbereiche

Die A53 arbeitet über fünf Adressbereiche:

| Bereich | Range | Beschreibung |
|--------|-------|-------------|
| A53 CPU VA | 0x00100000+ | Von A53-Code verwendete virtuelle Adressen |
| A53 G6 | 0x80000000+ | Syshub-G6-Busadressen |
| Host PA | 0x000000000-0xFFFFFFFFF | Physische Adressen des x86-Hosts |
| IOMA | je Zuordnung | IOMMU-übersetzte virtuelle GPU-Adressen |
| NVMe LBA | je Namespace | Logische Flash-Blockadressen |

### Syshub-TLB-Übersetzung (G6 → Host-PA)

29 TLB-Einträge ordnen die Systemspeicheransicht der A53 zu:

| TLB | G6-Adresse | Host-PA | Größe | Zweck |
|-----|-----------|---------|------|---------|
| 0x30 | 0x80000000 | 0x080000000 | 64M | SRAM-Hauptbereich |
| 0x34-0x3B | — | 0x880000000+ | 8×64M | DRAM (insgesamt 512M) |
| 0x08 | — | 0x053A00000 | 2M | IOMMU-Register |
| 0x0D | — | 0x0C4000000 | 64M | Core-Bereich 1 |

**Grenze der Übersetzung (2026-11-17):** Diese Tabelle ist ein unvollständiges Inventar, keine dekodierte G6-zu-Host-PA-Karte. Ein separates Querverweisskript enthält einen Stub für `map_g6_to_host_pa()` und kann keine allgemeine ×16-Regel validieren. Eine Hardware-Abfrage bei der Kandidaten-Host-PA `0x800000000` lieferte gemischte Bytes, belegte aber nicht, dass diese G6/LMA `0x80000000` hinterlegt. Die niedrigen Kandidatenadressen `0x88100000` und `0x88400000` waren im gemessenen x86-dmap vorhanden, lieferten jedoch ausschließlich `0xFF`; diese Adressbeobachtungen sind getrennt zu halten.

---

<a id="hw-registers"></a>
## Hardware-Registerkatalog

### MMC-Register (IOMMU-Engine)

| Adresse | Register | Funktion | Zugriff |
|---------|----------|----------|--------|
| 0x02002000 | Engine Status | Bit 1 = Wartung erforderlich | Lesen |
| 0x02001000 | DMA Status | Bit 1 = Abschluss bereit | Lesen |
| 0x02060018 | Doorbell | Kopfzeiger des Befehlsrings | R/W |
| 0x020C1000 | Config | Konfiguration (Bit-31-Extraktion) | R/W |
| 0x020C7000 | Completion 1 | Abschlusszähler (Dreifachsynchronisierung) | Lesen |
| 0x02060010 | Completion 2 | Abschlusszähler (Dreifachsynchronisierung) | Lesen |
| 0x02290298 | Completion 3 | Abschlusszähler (Dreifachsynchronisierung) | Lesen |
| 0x022902F8 | Error Flags | Fehler/Status (Muster 0x800C0000) | Lesen |
| 0x10271880 | Base Reg | Basisregister für Adressberechnung | R/W |

### IOC-Register (NVMe-Controller)

| Adresse | Register | Funktion | Zugriff |
|---------|----------|----------|--------|
| 0x04468800 | NVMe Config 1 | Controllerkonfiguration | R/W |
| 0x04468804 | NVMe Config 2 | Konfiguration zum Deaktivieren des Controllers | Schreiben |
| 0x04468808 | NVMe Config 3 | Statuswert | Schreiben |
| 0x0446880C | NVMe Config 4 | Flags | Schreiben |
| 0x04468810 | NVMe Status | Controllerstatus (von IOC_execute gelesen) | Lesen |
| 0x04468814 | NVMe Config 5 | Erweiterte Konfiguration | Schreiben |

### Systemregister

| Adresse | Register | Funktion | Zugriff |
|---------|----------|----------|--------|
| 0x02010058 | Timer LO | 64-Bit-Hardwaretimer (unteres Wort) | Lesen |
| 0x0201005C | Timer HI | 64-Bit-Hardwaretimer (oberes Wort) | Lesen |

---

<a id="methodology"></a>
## Methodik

### Datenquellen

1. **EL3-Live-SRAM-Dump**: 128 KiB ab 0x04C00000, zur Laufzeit aus Firmware 13.60 über die DMA-Leseprimitive der A53-Kernelbibliothek erfasst.
2. **DRAM-HW-Dump**: 238-MB-Dump, der 0x04E28000+ (IOC-Funktionsbereich) und 0x06000000+ (Controller-Entwicklungstext) abdeckt.
3. **DWARF-Debugsymbole**: Vollständige Debuginformationen der Firmware 01.00 (`a53_dwarf` / `a53_0100.elf`) mit 1858 benannten Funktionen und 159 A53-namensraumqualifizierten C++-Klassen.

### Querverweismethode

Da eine direkte Adresszuordnung zwischen FW 01.00 und FW 13.60 unmöglich ist, wurde funktionale Gleichwertigkeit wie folgt ermittelt:

1. **Abgleich von Verhaltensmustern**: Parameteranzahl, Aufrufkonventionen und Registerverwendung
2. **Strukturanalyse**: Klassenhierarchie, VTable-Layout und Reihenfolge der Pipeline-Stufen innerhalb der Architektur mit 6 Kanälen
3. **Ähnlichkeit des Aufrufgraphen**: Aufrufer-/Aufgerufen-Beziehungen, Dispatch-Tabellenmuster und Funktionszeigerketten
4. **Abgleich von Konstanten**: Hardware-Registeradressen, magische Werte (z. B. 0x10271880, 0x54263CD0), Bitmapgrößen und Stride-Werte

### Werkzeuge

- **Ghidra 11.x** mit MCP-Server zur Fernanalyse
- **Benutzerdefiniertes `a53_crossref.py`** für automatischen Symbolabgleich
- **`a53_kernel_lib`** zur Erfassung von Live-Dumps über DMA-Primitive

### Analyseumfang

| Kennzahl | Wert |
|--------|-------|
| Gesamtfunktionen im EL3-SRAM | ~225 |
| Dekompilierte Funktionen | 125+ |
| In Ghidra benannte Funktionen | 125+ |
| Sony-Klassennamen mit Qualifizierer | 27 (MMC) |
| Identifizierte IOC-Funktionen | 40 |
| Katalogisierte ZCN-DWARF-Funktionen | 50+ |
| Entdeckte DWARF-Klassen | 159 |
| Katalogisierte Hardware-Register | 26 (19 NVMe + 7 ZCN) |
| Sicherheitsbefunde | 18 (4 Hoch / 8 Mittel / 6 informativ) |

---

*Dieser Bericht dokumentiert sicherheitsrelevante Befunde aus statischer und dynamischer Analyse vorhandener Firmware-Dumpdaten. Es wurden keine Exploit-Tools entwickelt. Alle Analysen beruhen auf Daten, die im Rahmen von Bug-Bounty-Forschung rechtmäßig erlangt wurden.*



