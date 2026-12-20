# EXTRAKTION DER A53-FIRMWARE — MMU-UNLOCK-PLAN
**Datum:** 2026-11-17 · **FW:** 13.60 Retail · **Verantwortlich:** Senior · **Status:** vorgeschlagen, an Bedingungen geknüpft; Übersetzungsbelege noch unvollständig

---

## 0. ERKENNTNISSE, DIE DIESEN PLAN BESTIMMEN (an der symbolisierten Referenz 1.00 verifiziert)

### 0.1 Die SRAM-Aufzeichnung ist NICHT die vollständige Firmware
`a53-sram-full.bin` = das SDBGP-`PA_TO_EL3`-Fenster `[0, 0xC0000)` (768 KB).
Die Disassemblierung findet darin nur **2 MSR/MRS** (gegenüber **489** in der echten Firmware) und einen Datenheader (Magic `0xfedcba98` bei +0x28). Es handelt sich um den **Reset-Stub + residente Daten + Befehls-Spezifikationstabelle** (`[0,0x28000)`), NICHT um die ausführbare Hauptfirmware.

### 0.2 Speicherort der echten Firmware (Abschnittsübersicht von a53_0100.elf)
| Abschnitt | VMA (Ausführung) | LMA (Laden/physisch) |
|---|---|---|
| `.reset.text` | 0x0 | 0x100000 |
| `.text.el3.loader` | 0x100000 | **0x80000000** |
| `.text.controller.dev` | 0x6000000 | **0x80200000** |
| `.text.mm` / `.text.io` | 0x4c00000 / 0x4e0c000 | (Controller-Code) |

Die Hauptfirmware wird aus **G6-DRAM `0x80000000` / `0x80200000`** geladen.

### 0.3 Kandidat für die Ausführungs-MMU der Firmware 01.00 — für 13.60 nicht bestätigt
```
0x2174: bl  el3_sram_boot        (VMA 0x6069430)
0x2194: mov x1, #0x88000000      ← PAGE TABLE ROOT PA
0x2198: msr ttbr0_el3, x1        ← TTBR0_EL3 = 0x88000000
0x21a0: msr mair_el3, x0
0x21a8: msr tcr_el3, x0          (value loaded from literal @0x22c0)
0x21c4: msr sctlr_el3, x0        ← 0x100F: MMU + I/D caches ON
```
Nur für die **Referenz 01.00** setzt die Reset-Sequenz TTBR0_EL3 auf
`0x88000000`. Die SRAM-Sonde `a53_mmu0` für 13.60 fand an diesen Offsets nicht
dieselbe Reset-Codierung; der aktive Root von 13.60 ist daher unbekannt.

### 0.4 DIE SPERRE, genau beschrieben
Die Referenzkandidaten `0x88000000`, `0x80000000` und `0x80200000` lieferten bei direkten x86-Lesezugriffen auf niedrige PAs ausschließlich `0xFF`. Ein numerischer ×16-Kandidat bei der hohen Host-PA `0x800000000` lieferte gemischte Bytes; seine Beziehung zum A53-Speicher von 13.60 ist unbekannt. Diese Beobachtungen dürfen nicht als ein einziges bestätigtes G6-Fenster oder als identifizierter Root bezeichnet werden.

### 0.5 Zwei VERSCHIEDENE Tabellensätze — nicht verwechseln
- **Mapper-/Bridge-Tabellen** bei PA `0x54000000` (der beschreibbare `pagetable`-Pool mit 356 echten PT-Seiten): bilden HOST-Speicher im A53 ab (`give_dmem`), vorherrschendes Ziel `0x80100000000`. Sie sind HEUTE von x86 les- und beschreibbar.
- **Ausführungs-MMU-Root des A53** bei PA `0x88000000`: VA→PA des A53 selbst. Im blockierten G6.

**Der Unlock-Hebel = Syshub-/IOMMU-Routing**, das G6 von x86 abschirmt — entweder die beschreibbaren Mapper-Tabellen oder die Syshub-TLB-Register bei `0x03230000` (62 Einträge, aus `syshub_tlb_get` dekodiert), beschreibbar über Secure-Mail SetTlbs (Selektor 0x16).

---

## 1. ZIEL

Die vollständige A53-Firmware extrahieren = den G6-DRAM-Code bei `0x80000000` (el3.loader) und `0x80200000` (controller.dev) sowie den Ausführungs-MMU-Root `0x88000000`. Diese Bereiche liefern x86 derzeit `0xFF`. Unlock = G6 lesbar machen (Syshub-/IOMMU-Routing) und anschließend dumpen. Der SRAM-Reset-Stub wurde bereits aufgezeichnet.

---

## 2. PHASEN (jeweils mit Go/No-Go-Schranke)

### PHASE 0 — Offline-Dekodierung des Boot-/MMU-Pfads (KEIN Konsolenrisiko)
Mit `a53_0100.elf` (symbolisiert) + `a53-sram-full.bin`:
- `el3_sram_boot` dekodieren (VMA 0x6069430): Was wird wohin kopiert und wie wird G6 eingerichtet?
- Das TCR_EL3-Literal (@0x22c0) lesen → Granularität + VA-Breite → wie Root 0x88000000 durchlaufen wird.
- Syshub-/IOMMU-Routing dekodieren: Welches Register/welche Tabelle sperrt G6 von x86 ab und welcher vorgesehene Schreibpfad existiert (SetTlbs-Selektor 0x16 / Mapper-PTE-Ring)?
- **SCHRANKE 0:** Wir können (a) das genaue G6-Sperrregister/die Tabelle, (b) seinen Schreibpfad und (c) die zu dumpenden Firmware-PA-Umfänge benennen. Falls kein beschreibbarer Hebel existiert → anhalten und berichten.

### PHASE 1 — Offline: bestätigen, dass das Ziel tatsächlich gesperrt ist, und den Hebel lokalisieren
- G6-Lesezugriffe bei `0x88000000`/`0x80000000` von x86 aus erneut bestätigen: Ergebnis 0xFF (vorhandene Messungen).
- Im beschreibbaren Mapper-Pool und im Syshub-TLB-Layout den Eintrag/das Register identifizieren, das G6 zu einem von Host lesbaren Alias routen würde.
- **SCHRANKE 1:** Konkretes Tripel {Hebel, zu schreibender Wert, erwartete Wirkung}. Ist der einzige Hebel ein nicht beschreibbares Register → Plan muss den Secure-Mail-Pfad verwenden (Plan C).

### PHASE 2 — Canary (Konsole, REVERSIBEL, ein Eintrag/ein Register)
Payload `a53_mmu1`:
1. Den ursprünglichen Syshub-TLB-Eintrag / Mapper-PTE / Registerwert sichern (Sicherungsdatei).
2. EINE Änderung vornehmen, die einen kleinen bekannten G6-Teilbereich auf einen vom Host lesbaren Alias routet.
3. Diesen Teilbereich von x86 über dmap lesen: Wurde aus 0xFF echter Inhalt?
4. Den ursprünglichen Zustand sofort wiederherstellen und die Rücknahme verifizieren.
- **SCHRANKE 2:** x86 liest echte G6-Bytes über das geänderte Routing. Bleibt es bei 0xFF → die Sperre liegt anderswo (erneut dekodieren, NICHT eskalieren). Zeitpunkt des TLB-Flushes wird hier bestätigt.
- **Sicherheit:** ein Eintrag, gesichert und wiederhergestellt; Neustart verfügbar; keine Flash-Schreibzugriffe.

### PHASE 3 — Unlock + Firmware-Dump (Konsole, nur wenn SCHRANKE 2 bestanden wurde)
Payload `a53_mmu2`:
- Routing auf die vollständigen Firmware-Umfänge erweitern (0x80000000 el3.loader Größe 0x14c60;
  0x80200000 controller.dev Größe 0x699c0; Root 0x88000000).
- Chunkweise, mit Walk-Gate und exakten Größen dmap-Lesezugriffe ausführen (MCE-sicher); jede Region einzeln speichern.
- Alle geänderten Einträge/Register wiederherstellen; Rücknahme verifizieren.
- **SCHRANKE 3:** sauberer Firmware-Dump + vollständig wiederhergestelltes Routing.

---

## 3. FESTE REGELN

1. **Offline vor Konsole.** Die Phasen 0–1 kosten nichts und machen Phase 2–3 möglicherweise unnötig.
2. **Eine Änderung auf einmal.** Canary = ein einzelner PTE, gesichert und wiederhergestellt.
3. **Überall Reversibilität.** Ursprungswerte sichern; Rücknahme verifizieren; Neustart ist der Reset.
4. **MCE-Sicherheit.** Jeden Chunk mit Walk-Gate prüfen; exakte Größen verwenden; niemals unbestätigte PA-Lücken lesen.
5. **Keine Eskalation bei gescheiterter Schranke.** Schlägt der Canary fehl, erneut dekodieren — nicht weiterdrücken.
6. Ein Payload pro Zyklus, nummeriert, als ZIP MIT Quellen bereitstellen.

---

## 4. EHRLICH BENANNTE UNBEKANNTE

- Welches genaue Syshub-Register/welcher Mapper-Eintrag sperrt G6 von x86 ab? (Phase 0–1.)
- Ist dieser Hebel mit unseren aktuellen Primitiven beschreibbar oder nur über Secure-Mail? (Schranke 1.)
- Validiert der A53 seine Routing-Tabellen? (Der Canary soll dies unmittelbar zeigen.)
- TLB-/Routing-Flush-Zeitpunkt — wann wird eine Änderung wirksam? (Wird durch den Canary bestätigt.)
- FW 13.60 kann von der Referenz 1.00 abweichen: Root-PA/Firmware-LMA müssen für 13.60 erneut bestätigt werden (Reset-Code ist byteweise vergleichbar; vor dem Schreiben verifizieren).

**Falls Phase 0–1 keinen beschreibbaren Hebel für die G6-Sperre ergibt, wird NICHT auf Verdacht geschrieben. Stattdessen wird berichtet und über Secure-Mail / give_dmem (Plan C) vorgegangen.**

---

## 5. ERGEBNISSE STRIKE 4 (a53_mmu0, 2026-11-17, Tester Axelv) — Statusaktualisierung

**Auf Hardware bestätigt (13.60):**
- G6-Sperre: Root `0x88000000` (direkt UND ×16) = ausschließlich ALL-FF; el3.loader direkt `0x80000000` = ausschließlich ALL-FF; ctrl.dev direkt `0x80200000` = ausschließlich ALL-FF → **alle direkten G6-Ansichten sind gesperrt.**
- **Kandidaten-Host-PA `0x800000000` lieferte gemischte Daten** (64 KiB: 4 KiB Nullen + 60 KiB hochentropisch; keine `STP x29,x30`-Treffer). Damit ist die Lesbarkeit der Kandidaten-PA bestätigt, nicht aber ein Alias zur A53-LMA oder Ciphertext als Inhalt. `0x802000000` lieferte ausschließlich Nullen; der Kandidaten-Mapping bleibt unverifiziert.
- **Syshub-TLB-Register `0x03230000`: bei ALLEN drei getesteten mem_types verweigert** (Status 0xffffffff) → die getesteten Debug-Fenster erreichen A53-MMIO NICHT. Der Hebel lässt sich mit dem aktuellen mem_type-Satz nicht auslesen.
- SRAM `0x2180..0x21e0` von 13.60 = Laufzeitcode, NICHT die Reset-MMU-Codierung von 1.00 → **Offsets von 1.00 lassen sich nicht auf das SRAM-Fenster von 13.60 übertragen**; den MMU-Einrichtungscode in 13.60 erneut lokalisieren, bevor man sich darauf stützt.

**Neue strukturelle Erkenntnis (offline, Referenz 1.00):** Der Abschnittskopf von `.text.el3.loader` ist das Stage-1-Tabellenabbild des Loaders selbst: Tabellen-Deskriptoren → `0x88001000..0x88005000`, Blockeinträge → `0x80000000` (Firmwareabbild) und `0xc0000000`. Root, Untertabellen und Firmware-Image-Block sind in einer ausgelieferten Struktur verknüpft.

**Auswirkungen auf den Plan:**
1. **Arbeit am Hebel in Phase 0/1 wird auf das mem_type-Enum ausgerichtet:** Der Debug-Transport hat MEHR mem_types als die drei getesteten — die gültige Typenliste steht in den Handlern von `deci5s_sdbgp_context` der symbolisierten Referenz 1.00 (dekodieren → vollständiges Fenstermenü → Typ finden, der `0x03230000` und den G6-DRAM erreicht). Das ist der konkrete Schritt zur Identifizierung des Hebels.
2. **Phase 2/3 neu definiert:** Zum Lesen des Routing-Zustands wird der richtige mem_type benötigt; die Änderung (Canary) zielt anschließend über den vorgesehenen Schreibpfad (Secure-Mail SetTlbs-Selektor 0x16 / Mapper-PTE-Ring) auf den Syshub-TLB — NICHT per dmap-Schreibzugriff auf den Root (Root = ALL-FF, von x86 aus nicht beschreibbar).
3. **Der Klartextpfad der Firmware bleibt ungeklärt:** Weder der Lesezugriff auf die Kandidaten-Host-PA noch die derzeitigen Fehler der Debug-API identifizieren die Bytes oder beweisen eine Verschlüsselung. Wenn eine später vollständig begründete Routing-Änderung einen Lesezugriff ermöglicht, das Ergebnis mit unabhängig identifizierten Firmware-Bytes vergleichen, bevor es als Klartext oder Ciphertext bezeichnet wird. Die Basis aus mmu0 Teil 5 ist die schreibgeschützte Baseline.
4. **Sitzungen koordinieren:** Die SRAM-Baseline änderte sich zwischen den Aufzeichnungen (3386×64-B-Blocks, ~217 KB, 9 Seitenbereiche 0x016000..0x0c0000 — Datenbereiche live; Codebereiche stabil). Wenn eine parallele Sitzung (Claude) den Konsolenzustand ändert, müssen Tests nacheinander stattfinden — eine verunreinigte Baseline macht die Delta-Messung ungültig.

**Nächster Offline-Schritt:** mem_type-Enum aus den Handlern `deci5s_sdbgp_context_*` in 1.00 dekodieren und Verhalten mit 13.60 vergleichen, bevor ein weiteres Lesefenster vorgeschlagen wird. Die drei getesteten Typen wurden bei `0x03230000` verweigert; dies beweist nicht, dass ein anderer Typ dorthin gelangt. Keinen Schreib-/Canary-Payload erstellen oder ausführen, bis Zieltabelle, Adressübersetzung, unterstützter Schreibpfad und reversible Wiederherstellung unabhängig nachgewiesen sind. Der ×16-Kandidat bleibt eine Hypothese, kein Schreibziel.
