# DMAP-Befunde — Hardwarelauf 2026-11-16 (a53_dmaptry.elf v2)

**Konsole:** Retail 13.60, Image-Delta `0x5e420000`, Payload-PID 98.
**Payload:** `a53_dmaptry.elf` (Basismessung + PML4-Dump + 4-Level-Walks + Lesezugriffe ohne Gate).
**Begleitdokument:** `X86_A53_RAM_ACCESS_MODEL_EN.md` (dieser Bericht aktualisiert §4/§5 des Modells).

---

## 1. Die Direct-Map-Basis ist pro Boot randomisiert — gemessen

```
pm_pml4 = 0xffffc8e522fad000      (page-table-root-VA unseres Prozesses)
pm_cr3  = 0x0000000022fad000      (seine physische Adresse)
dmap base = pm_pml4 − pm_cr3 = 0xffffc8e500000000
static constant 0xfffff80000000000 → MATCH: NO
```

- Der Kernel platziert seine Direct Map in einem **pro Boot randomisierten VA-Fenster**
  (`0xffffc8e5_00000000` bei diesem Boot; die hohen Bits des Kernel-Heap-Zeigers
  lauten `0xffffc8e9…`).
- **Dieser einzelne Umstand erklärt alle früheren dmap-Fehler** — einschließlich
  der Witness-Lesezugriffe auf normalen Host-RAM. Die im Image gefundene statische
  Konstante `0xfffff80000000000` dient einem anderen Zweck (Fixed-Map-/Prüfcode),
  nicht der Laufzeit-dmap.
- Die Laufzeitformel `pm_pml4 − pm_cr3` (aus unserem eigenen vmspace über allproc)
  ist nun die maßgebliche Methode zur Ermittlung der Basis. Alle verwendeten Offsets
  wurden zur Laufzeit verifiziert (`allproc` +0x3599E80 image-relativ, p_pid +0xBC,
  p_vmspace +0x200, vm_pml4 +0x308, vm_cr3 +0x310).

## 2. Das Kernel-PML4 — nur 4 Einträge (ausgelesen und gespeichert)

```
PML4[  0] = 0x00f00000234a4067   user space low mappings
PML4[309] = 0x8000000022fad063   page-table self-map region (VA 0x9a8…)
PML4[401] = 0x80f0000022470023   THE DIRECT MAP (VA 0xc88… = 0xffffc8e5…)
PML4[511] = 0x00f0000022485023   kernel image high region (0xffffffff…)
```

Gespeichert unter `/data/a53-pml4.txt` (4096 B, rohe Einträge).

## 3. Seitentabellen-Walks — was die x86-Seitentabellen tatsächlich abbilden

Alle Kandidaten-VA wurden über die funktionierende Basis durch 4 Ebenen verfolgt.

| Ziel-PA | PML4E | PDPE | PDE | Ergebnis |
|---|---|---|---|---|
| 0x04000000 (Witness 64M) | 401 P | 404 P | `0x040001e3` 2 MB | **abgebildet**, Identity |
| 0x1c000000 (privdram) | 401 P | 404 P | `0x1c0001e3` 2 MB | **abgebildet**, Identity |
| 0x15e40000 (IOMMU-Befehlsbuffer) | 401 P | 404 P | `0x15e001e3` 2 MB | **abgebildet**, Identity |
| 0x60000000 (Controller-Device) | 401 P | 405 P | `0x0` | **NICHT vorhanden** |
| 0x64000000 (Controller-VA) | 401 P | 405 P | `0x0` | **NICHT vorhanden** |
| 0x88100000 (a53.elf G6) | 401 P | 406 P | `0x880001e3` 2 MB | **abgebildet**, Identity |
| 0x88400000 (Controller-G6) | 401 P | 406 P | `0x884001e3` 2 MB | **abgebildet**, Identity |

- Alle abgebildeten Einträge sind **2-MB-Identity-Seiten** (`P|RW|US|A|D|PS`) — die dmap
  deckt diese Bereiche 1:1 ab.
- **Korrektur des vorherigen Modells:** Die A53-PA-Bereiche sind NICHT aus den
  Seitentabellen des Kernels ausgeschlossen. Der frühere Befund „fehlt in raw physmap“
  gilt für die **Speicherzuordnungslisten** (physmap/phys_avail), nicht für die dmap-
  Abbildungen. Die dmap deckt `0x88000000+` ab.
- Hinweis zu einem Druckfehler: Die Zeile `phys=0x…` des Walks verwendete für 2-MB-Seiten
  eine 1-GB-Maske — nur kosmetisch; die Einträge oben sind korrekt (z. B. `0x880001e3`
  → phys `0x88000000`).

## 4. Die Lesezugriffe — drei unterschiedliche Ergebnisse

| PA | Lesen | Inhalt |
|---|---|---|
| 0x0 / 0x1000 / 0x04000000 | **LESEN OK** | Nullwerte / Zufallsdaten / Zufallsdaten — gewöhnlicher Host-RAM |
| 0x1c000000 (privdram) | **LESEN OK** | `3c bc 85 ca 36 34 2f 1e 79 6b 7f e3 c4 53 c8 4f` — **echte Daten** |
| 0x15e40000 (IOMMU-Befehlsbuffer) | **LESEN OK** | `40 00 06 00 00 00 00 00 fb 00 …` — **Live-Ringzustand** |
| 0x60000000 / 0x64000000 | Lesen FEHLGESCHLAGEN | entspricht den PDEs NICHT VORHANDEN |
| 0x88100000 / 0x88400000 / 0x88420000 | **LESEN OK** | `ff ff ff …` — **nur 0xFF, drei Tests** |

## 5. Interpretation

1. **Das G6-Fenster liefert über die x86-dmap 0xFF.** Das EL3-Boot-Log sagt,
   `a53.elf` sei bei G6 `0x88100000` geladen — die x86-PA `0x88000000` gibt jedoch
   ein nicht belegtes Muster zurück. Daher erfolgt die **G6→PA-Übersetzung innerhalb
   des A53-Fabric (Syshub), nicht auf der x86-Seite**. Die x86-Identity-Abbildung
   bei PA `0x88000000` zeigt auf ein Fenster, das schlicht nicht mit dem DRAM des A53
   belegt ist (oder auf einen vollständig anderen Aperture-Bereich).
2. **Der private DRAM bei PA `0x1c000000` enthält echte, nicht-nullwertige Daten** —
   und das EL3-Log verankert ihn (`m_offSyshubIfDramPriv4K = 0x18000
   (PA:0x1c000000)`, 4 MB). Das Abbild `a53.elf` ist 1,5 MB groß. **Der wahrscheinlichste
   physische Speicherort der A53-Firmware liegt innerhalb dieses reservierten Bereichs** —
   möglicherweise wird das G6-Fenster über die Syshub-TLB dorthin aliasiert.
3. Der IOMMU-Befehlsbuffer liefert den Live-Ringzustand (`0x00060040…`, `fb…`) —
   den Host-seitigen Ring, den die IOMMU des A53 konsumiert. Dies kann direkt für die
   spätere Mapper-Arbeit verwendet werden.
4. `0x60000000`/`0x64000000` (Controller-*VA*-Werte aus dem EL3-Log) sind für x86
   keine physischen Adressen — es sind die virtuellen Adressen auf der A53-Seite
   (wie aufgrund der EL3-`MAP:`-Zeilen zu erwarten).

## 6. Aktualisierte Antworten auf die offenen Fragen des Modells

| Modellfrage | Antwort (gemessen) |
|---|---|
| Ist die dmap-Basis fest? | Nein — pro Boot randomisiert; über `pm_pml4 − pm_cr3` gemessen |
| Schließt der Kernel die A53-PA-Bereiche aus seinen Seitentabellen aus? | **Nein** — sie sind als 2-MB-Identity-Seiten abgebildet |
| Blockiert L1 (x86-Seitentabellen)? | **Nein** — Lesezugriffe auf die abgebildeten PAs sind erfolgreich |
| Wo liegen die A53-Firmwarebytes? | **Wahrscheinlich bei PA `0x1c000000+` (privdram)** — entscheidender Dump steht noch aus |
| Was befindet sich für x86 bei PA `0x88000000`? | Ein abgebildetes, aber nicht belegtes Fenster (0xFF) — G6-Aliasing erfolgt auf Syshub-Seite |
| Blockiert HV/EPT (L2) etwas? | **Keine Belege für eine EPT-Blockierung** — abgebildet + lesbar = Lesezugriffe liefern Daten |

## 7. Nächster Schritt (Payload erstellt: `a53_dramdump.elf`)

1. PA `0x1c000000..0x1c800000` (8 MB) mit Live-ELF-Magic-Scan dumpen →
   `/data/a53-privdram-dump.bin`.
2. G6-Fenster untersuchen (Schritte zu 64 K) — gibt es Bereiche, die nicht 0xFF sind?
3. Den Bereich jenseits des reservierten Bereichs prüfen (Schritte zu 1 MB) — wie weit reichen die Live-Daten?

Wenn die ELF-Magic im privdram-Dump erscheint → kann x86 die A53-Firmware direkt
lesen. Der DRAM-Unlock ist dann auf dem vom Benutzer gewählten Weg erreicht.
