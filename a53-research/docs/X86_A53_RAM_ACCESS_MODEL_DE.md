# Das x86→A53-RAM-Zugriffsmodell — vollständiges Übersichts­dokument

**Datum:** 2026-11-17 (aktualisiert mit gemessener dmap- und Kandidaten-PA-Beleglage)
**Frage:** Was hindert x86 auf Retail 13.60 GENAU daran, den DRAM des A53 zu lesen, und lässt sich diese Sperre deaktivieren?
**Status:** Modell + gemessene Fakten + priorisierte entscheidende Experimente. Nichts ist Spekulation, außer mit `[H]` (Hypothese) gekennzeichnet.

---

## 1. Ausgangsannahme des Benutzers (unser Axiom)

- Die eigene MMU des A53 steuert Zugriffe **A53 → RAM**. Sie kann keine Zugriffe **x86 → RAM** steuern.
- Daher liegt die x86→A53-DRAM-Sperre auf der **x86-Seite** (oder in einer Schicht zwischen x86-Kernen und DRAM, die die x86-Firmware konfiguriert).
- Wenn die x86-Seite sie konfiguriert, **können wir sie rückgängig machen** — wir haben Kernel-R/W.
- Warum wurde sie bisher nicht rückgängig gemacht? Weil der **Hypervisor** im Weg war (Kernel-Änderungen waren nicht möglich). Die Sperre könnte **im Hypervisor selbst** liegen.
- Ziel: ein vollständiges Bild dieses Pfads. Keine Arbeit an anderen Fronten, bevor es vorliegt (außer es gibt eine nachweislich sichere Alternative).

## 2. Die vier Ebenen des Pfads (x86-Kerne → A53-DRAM-Bytes)

```
x86-Kern
  └─ L1: x86-MMU-Seitentabellen (Kernel-dmap + kernel_copyout)
       └─ L2: Sony-Hypervisor / EPT (VMMCALL-Grenze)          [Existenz: unten belegt]
            └─ L3: SoC-Fabric / Syshub-Routing (x86-DRAM-Controller-Seite)
                 └─ L4: physischer DRAM — mit dem A53 geteilt oder getrennt?
```

### L1 — x86-MMU-Seitentabellen (nachgewiesen, teilweise)

- Der Kernel hat eine Direct Map. Die Konstante `MOV RAX, -0x80000000000`
  (= `0xfffff80000000000`) liegt bei `0xffffffff80c4450a`, `0xc46fe7`, `0xc4747a`
  (statisch, verifiziert) — in Codeclustern, die auch `caddr1`/Fixed-Map-Logik verwenden.
- Die Laufzeit-dmap-Basis **wurde** beim aufgezeichneten Boot mit
  `pm_pml4_VA − pm_cr3` gemessen (`DMAP_FINDINGS_REPORT_EN.md`). Sie ist pro
  Boot randomisiert; `0xfffff80000000000` war bei diesem Lauf nicht die gemessene Basis.
- Bisher gemessen:
  - PA `0x1c000000` ist abgebildet und `kernel_copyout()` gab beim gemessenen Lauf
    nicht-nullwertige Daten zurück.
  - Für niedrige Kandidaten-PAs `0x88100000` und `0x88400000` sind Identity-Map-Einträge
    vorhanden, aber Lesezugriffe lieferten ausschließlich `0xFF`.
  - Die Roh-Arrays `physmap`/`phys_avail` geben die Abdeckung der Allokator-/Speicherlisten
    an, nicht den x86-Seitentabellendump: `0x88100000` kann in diesen Listen fehlen,
    obwohl dafür eine dmap-PTE existiert.
  - Kandidaten-PA `0x800000000` lieferte einen gemischten Leseinhalt über 64 KiB. Damit
    ist die Host-PA lesbar; ein Alias zu A53 G6/LMA `0x80000000` ist nicht belegt.
- **Was L1 erklären kann:** ob für eine Host-PA eine dmap-PTE existiert. Eine vorhandene
  PTE und ein erfolgreicher Lesezugriff mit ausschließlich `0xFF` identifizieren weder
  das dahinterliegende Gerät noch beweisen sie einen A53-Alias.
- Lesezugriffe mit ausschließlich `0xFF` **beweisen für sich genommen keine EPT-Sperre**;
  anhand der aktuellen Daten lässt sich dieser Wert nicht der x86-MMU, dem Hypervisor,
  der Fabric oder einem unbelegten Aperture-Bereich zuordnen.

### L2 — Sony-Hypervisor / EPT (Existenz: durch statische Belege nachgewiesen)

- Der Kernel 13.60 **kommuniziert über VMMCALLs mit einem Hypervisor**: dem hv_*-Cluster —
  `hv_iommu_restore_pt_tmr`, `hv_iommu_unmap_pt_tmr` (Selektoren 0x1e/0x1f),
  `hv_iommu_nptxo_load_area_map/unmap` (aus dem Vergleich 11.60↔13.60↔14.10).
  VMMCALL = der Guest-Kernel ruft eine höher privilegierte Schicht auf. **Auf Retail
  EXISTIERT ein Hypervisor** (Sonys Supervisor).
- VMMCALLs belegen eine Schnittstelle zu einer höher privilegierten Ebene; die aktuellen
  Speicherproben liefern jedoch keinen Beleg dafür, dass die Ergebnisse `0xFF` speziell
  durch EPT verursacht werden. Behandle EPT-Beschränkung als eine Hypothese neben
  Fabric-/Aperture- oder Backing-Region-Erklärungen.
- Der Einstiegspfad zum HV ist vorhanden: **Byepervisor-Reborn** (der 13.60-HV-Exploit,
  auf dem Datenträger, von uns bereits zu `byepervisor_a53dumper.elf` angepasst).
  „HV-Zugriff erhalten“ = den Payload auf HV-Ebene ausführen — der Benutzer sagte,
  er könne darum bitten.

### L3 — SoC-Fabric / Syshub (x86-DRAM-Controller-Seite)

- Der Syshub-TLB übersetzt **G6 ↔ physisch** für Zugriffe des A53 (dessen eigene Sicht).
  Nach dem Axiom des Benutzers steuert dies A53→Host-DRAM, nicht x86→A53.
- Kernel-seitige Programmierpfade dafür (dekodiert, 13.60):
  - Secure-Mail-Dienst 2: Selektor **0x16** = SetTlbs (0x20-Byte-Datensätze),
    **0x17** = DumpTlbs (0x18-Byte-Datensätze), **0x19** = DVM-/SDP-Steuerung.
  - Boot-Vorlage: Der WAC-Binärloader (`FUN_80e430d0(1, 0x3d, …)`) programmiert
    einen Eintrag **id=0x15** aus Binärfeldern `{+0x18, +0x20, 0, +0x28}`.
  - IOMMU-Befehlsbuffer bei **Host-PA 0x15e40000** (0x2000) — Host-RAM, den der
    Kernel verwaltet; PTE-Befehlsformat dekodiert (`0x1d1 | phys(14-bit granule)`).
- EL3-Log-Anker: `m_offSyshubIfDramPriv4K = 0x18000 (PA:0x1c000000)` — der
  „private DRAM“ des A53 hat eine **physische Host-Adresse** → L4 besagt, dass der
  Speicher (zumindest teilweise) gemeinsam genutzter Host-DRAM ist.

### L4 — Physische Topologie

- Belege dafür, dass der A53-DRAM Host-DRAM ist: der DramPriv-PA-Anker (oben), die
  x86-artige MSI-Adresse (`0xfee00000`) in den mm4p-Parametern sowie der IOMMU-
  Befehlsbuffer im gewöhnlichen Host-RAM.
- `0x88100000` / `0x88400000` fehlen in den rohen Allokatorlisten, haben beim
  gemessenen Boot aber vorhandene Identity-dmap-Einträge. Der hohe Kandidatenbereich
  um `0x800000000` liegt im hohen `physmap`-Intervall; seine Beziehung zu A53 G6 ist
  durch die Listenzugehörigkeit nicht belegt.
- **Wahrscheinlichste Topologie `[H]`:** Das G6-DRAM-Fenster des A53 bildet sich über
  den Syshub-TLB auf physische Host-Bereiche ab; der x86-Boot (Kernel oder HV) entfernt
  diese Host-Bereiche aus den sichtbaren Speicherlisten des Kernels. Die Bytes sind
  physischer RAM, den die CPU erreichen kann, **wenn** Seitentabelleneintrag und EPT
  den Zugriff erlauben.

## 3. Firmwaregeschichte (vom Benutzer bereitgestellt + Dokumente)

- **Vor FW 5.00:** x86 konnte den A53-RAM lesen (funktionierte).
- **FW 5.00 = erster Patch:** DVM-/SDP-Import (Pfad Secure-Mail-Selektor 0x19 taucht auf) —
  die Dokumente nennen dies „The 5.00 DVM/SDP import“.
- **FW 11.60 = zweiter Patch:** Seitentabellen-/IOMMU-Helper erscheinen
  (`mp4_map_iommu_full_discont`, `mp4_system_page_table_ktr_on/off`).
- **13.60 ergänzt:** das gesamte WAC-System (`mp4_map_system_page_table_wac`,
  `mp4_wac_index/info`, `a53mm_mem_mapped_init`, die `MM_CODE_WAC`-Querverbindung
  bei VA 0x04C80000) und `mm4p_flags` 0→1 („QAF“).
- Die Kernel um beide Patches liegen vor (`oldkernel/`: 4.50, 4.51, 5.00, 10.60,
  11.00–11.60, 14.10) → **die Diffs sind konkrete ausführbare Arbeit**, keine
  Spekulation. Sie würden genau zeigen, welchen Mechanismus jeder Patch eingeführt hat.

## 4. Erklärung der einzelnen beobachteten Fehler (aktueller Stand)

| Beobachtung | Erklärung durch | Sicherheit |
|---|---|---|
| SDBGP verweigert DRAM-Adressen (keine Antwort) | A53-seitiges/Fabric-Routing für den Debug-Port (L3) — die Routing-Tabelle bei SRAM 0x6f200 routet nur Register | hoch |
| `0x88100000` / `0x88400000` fehlen in rohen Allokatorlisten, sind aber in dmap vorhanden | Abdeckung der Speicherlisten unterscheidet sich von der x86-Seitentabellenabdeckung; dmap-Lesezugriffe lieferten ausschließlich `0xFF` | gemessen; Backing-Quelle ungeklärt |
| privdram-PA `0x1c000000` abgebildet und lesbar | gemessener dmap-Lesezugriff lieferte nicht-nullwertige Daten | hoch für diesen Boot |
| Kandidaten-PA `0x800000000` liefert gemischte Bytes | Host-PA ist lesbar; Beziehung zu A53 LMA/G6 nicht belegt | gemessener Lesezugriff; Alias-Hypothese |
| Werden Lesezugriffe mit ausschließlich `0xFF` durch EPT verursacht? | Aktuelle Beobachtungen lokalisieren die Ursache nicht | offen |
| `/dev/a53mm` EBUSY bei Ruhezustand + leerer Kontextliste + aktiviertem Devkit | Prüfung im Open-Handler noch nicht dekodiert | offen |
| Indirekter Mailbox-Kick-Aufruf durch Devkit-Selektor gesperrt | statischer + zur Laufzeit durchgeführter Bytevergleich des Gate-Aufrufs | hoch (statisch), Ende-zu-Ende ungetestet |
| SDBGP-SRAM-Schreiben: nicht bestätigt (rc=-1, kein Fehler in diesem Lauf) | gespiegelte Schreibcodierung könnte falsch sein oder Schreibzugriffe sind A53-seitig gesperrt | offen |

## 5. Entscheidende Experimente, priorisiert (sie ergeben das vollständige Bild)

1. **Für den aufgezeichneten Boot abgeschlossen:** Laufzeit-dmap-Basis messen und ausgewählte Kandidaten-PAs ablaufen; die exakten bootabhängigen Werte in `DMAP_FINDINGS_REPORT_EN.md` festhalten.
2. **Als Nächstes offline:** hohe Kandidaten-Lesezugriffe mit Capture-Manifest, A53-Log, Syshub-Eintragsformat und Firmware-Datenfluss abgleichen. Vorhandene x86-PTE oder Leseergebnisse ungleich FF nicht mit einer A53-Abbildung gleichsetzen.
3. Ursache der Lesezugriffe mit ausschließlich `0xFF` offenlassen, bis Belege x86-Abbildung, Hypervisor, Fabric/Aperture und Backing-Speicher unterscheiden.
4. **Kernel-Diffs 4.50↔5.00 und 11.40↔11.60** — was jeder Patch an Speicherlisten-/dmap-Aufbau und mp4-/A53MM-Pfad einführte. So wird aus „Firmware hat es gepatcht“ eine konkrete Funktion und ein Offset, die rückgängig gemacht werden könnten.
5. **Open-Handler von `/dev/a53mm` dekodieren** — EBUSY-Bedingung (Mapper-Pfad ist weiterhin dahinter blockiert).

## 6. Aktuelle Position (ein Absatz)

Die Laufzeit-dmap-Basis und ausgewählte PTE-Walks wurden bei einem Boot gemessen.
Die niedrigen Kandidaten-PAs mit G6-Werten waren abgebildet, lieferten aber
ausschließlich `0xFF`; eine hohe Kandidaten-PA `0x800000000` lieferte gemischte Daten.
Diese Lesezugriffe belegen weder die G6→Host-PA-Beziehung noch die für den beobachteten
Inhalt verantwortliche Schicht. Nächster Schritt ist der Offline-Abgleich der
Aufzeichnungsherkunft und der Syshub-Mapping-Felder — nicht die Annahme, dass eine
PTE-Präsenz einen A53-Alias beweist.

## 7. Vereinbarung für das weitere Vorgehen (mit dem Benutzer)

Keine weitere Front wird begonnen, bis der x86→A53-RAM-Pfad vollständig verstanden ist
(Liste in §5 dieses Dokuments). Devkit-Modus- und Mapper-Tests ruhen, außer sie dienen
§5. Das Dokument wird nach jedem entscheidenden Lauf aktualisiert.
