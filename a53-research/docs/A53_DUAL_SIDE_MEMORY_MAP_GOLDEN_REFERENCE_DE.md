# A53 / x86 Dual-Side-Speicherkarte — maßgebliche Referenz

**Erstellt:** 2026-11-16 · **Aktualisiert:** 2026-11-17 (Prüfung der Speicherbelege, mmu0-Leseergebnisse, IOC-Subsystemnotizen)  
**Umfang:** Offline-Referenz für die in den bereitgestellten x86-seitigen Dumps und im A53-EL3/EL0-Boot-Log sichtbaren Speicheradressen. Dieses Dokument unterscheidet Adressräume und kennzeichnet die Belegstärke; gleiche Zahlenwerte in verschiedenen Adressräumen werden nicht automatisch als derselbe Speicher interpretiert.

## 1. Zusammenfassung

In diesem Belegsatz gibt es mindestens vier Adressbereiche:

1. **x86-Host-PA (physische Host-Adresse):** Adressen in `physmap` und im Zuordnungsmanifest, das der x86-Kernel-Capture-Code verwendet.
2. **x86-Kernel-VA (Kernel-VA / dmap):** Abbildung des physischen Host-Speichers durch den Host-Kernel. Laufzeitbasis und ausgewählte Seitentabellen-Walks wurden beim erfassten Boot von 13.60 gemessen; die Basis ändert sich zwischen Boots.
3. **A53-G6-Adresse:** Adressbezeichnungen des A53-Loaders-/Syshub-Layouts für Firmware- und Controllerbereiche.
4. **A53-CPU-VA (A53-VA):** Stage-1-VA, die der A53-Code verwendet. Das EL3-Log meldet ausdrücklich ausgewählte VA-zu-G6-Abbildungen.

Der Mapper/die IOMMU führt einen weiteren Adressbereich ein: **IOMA** (die an den Mapper übergebene Adresse). Das Log meldet die IOMA-Basis der Mapper-Seitentabellen, aber die hier zusammengestellten Belege weisen keine allgemeine IOMA-zu-Host-PA-Übersetzung für jede Zuordnung nach.

**Nachgewiesen:** Die x86-seitige Speicherkarte liegt hier vor: rohe `physmap`/`physavail`, benannte Zuordnungs-PA-Bereiche, gemessene Laufzeit-dmap-Basis und ausgewählte dmap-Walks. Außerdem liegen ausgewählte A53-VA→G6-Zuordnungen für Controllersegmente vor.

**Nicht nachgewiesen:** eine vollständige Kette `x86 host PA → mapper IOMA → A53 VA`, eine allgemeine bestätigte Umrechnung `G6 → host PA` oder der aktive A53-CPU-Seitentabellen-Root. Ein nur lesender Hardwarelauf lieferte an einer hohen Kandidaten-Host-PA (`0x800000000`) nicht einheitliche Daten; das beweist nur, dass die Host-PA lesbar ist, nicht, dass die Bytes auf die A53-LMA bei `0x80000000` aliasieren.

## 2. Modell der Adressräume

```text
x86 kernel VA (dmap) ──measured x86 page tables──> x86 host PA ──host/fabric routing──> DRAM bytes
                                                               ▲
                                                               │ mapping not fully recovered
A53 CPU VA ──A53 stage-1 MMU──> A53 G6 address ──Syshub/IOMMU───┘
                                      ▲
                                      │ distinct mapper input domain
                                  mapper IOMA
```

Die Pfeile stehen für getrennte Übersetzungen. Leite eine Übersetzung nicht allein daraus ab, dass zwei ausgegebene Werte zufällig übereinstimmen. Insbesondere ist eine G6-Adresse nicht automatisch eine x86-PA, und ein Mapper-Seitentabellen-Pool ist nicht automatisch die aktive Stage-1-Tabelle der A53-CPU.

## 3. Physische Karte auf der x86-Seite

Die bereitgestellten `a53-physmap.txt` und `a53-physavail.txt` sind Binärarrays aus little-endian 64-Bit-Paaren `(base, end)`. Die folgenden Intervalle sind halboffen: `[base, end)`.

### 3.1 `physmap` — in der x86-Map dargestellte Bereiche

| Host-PA-Intervall | Größe | Hinweise |
|---|---:|---|
| `[0x00040000, 0x0006c000)` | 0x2c000 | niedriger Speicher |
| `[0x00100000, 0x60800000)` | 0x60700000 | enthält die aufgezeichneten Seitentabellen-Pools und MMPrivate |
| `[0x60c00000, 0x64000000)` | 0x03400000 | |
| `[0x64829000, 0x7a200000)` | 0x159d7000 | |
| `[0x7f800000, 0x7f9d0000)` | 0x1d0000 | enthält die rings-Zuordnung |
| `[0x474600000, 0x47f300000)` | 0x0ad00000 | enthält MMDriverParam |
| `[0x880000000, 0x894380000)` | 0x14380000 | hoher physischer Bereich |
| `[0x895040000, 0x8e0000000)` | 0x4afc0000 | hoher physischer Bereich |
| `[0x8e2000000, 0x8e3200000)` | 0x01200000 | hoher physischer Bereich |
| `[0x8f4000000, 0x900000000)` | 0x0c000000 | hoher physischer Bereich |

Dies erfasst die rohe physische Host-Karte. `physmap` ist weder dasselbe wie `physavail`, noch garantiert eines davon für sich genommen, dass gelesene Bytes an einer Adresse die erwarteten A53-Daten enthalten.

### 3.1.1 Gemessene x86-dmap beim aufgezeichneten Boot

Der Hardwarebericht `DMAP_FINDINGS_REPORT_EN.md` maß für diesen Boot die randomisierte dmap-Basis:

```text
dmap_base = 0xffffc8e500000000
x86 dmap VA = dmap_base + host PA
```

Die Basis gilt nur für diesen Boot; nach einem Neustart darf sie nicht wiederverwendet werden. Die aufgezeichneten Seitentabellen-Walks fanden 2-MiB-Identity-Abbildungen für folgende PAs:

| Host-PA | dmap-VA bei diesem Boot | x86-Seitentabellen-Walk | Leseergebnis |
|---:|---:|---|---|
| `0x04000000` | `0xffffc8e504000000` | vorhanden, 2-MB-Identity-Seite | Lesen erfolgreich |
| `0x15e40000` | `0xffffc8e515e40000` | vorhanden, 2-MB-Identity-Seite | Lesen erfolgreich; Live-Bytes des IOMMU-Befehlsbuffers |
| `0x1c000000` | `0xffffc8e51c000000` | vorhanden, 2-MB-Identity-Seite | Lesen erfolgreich; nicht-nullwertige Bytes aus privatem DRAM |
| `0x88100000` | `0xffffc8e588100000` | vorhanden, 2-MB-Identity-Seite | Lesen erfolgreich, aber ausschließlich `0xff`-Bytes |
| `0x88400000` | `0xffffc8e588400000` | vorhanden, 2-MB-Identity-Seite | Lesen erfolgreich, aber ausschließlich `0xff`-Bytes |
| `0x88420000` | `0xffffc8e588420000` | von der abgebildeten 2-MB-Seite abgedeckt | Lesen erfolgreich, aber ausschließlich `0xff`-Bytes |
| `0x60000000`, `0x64000000` | `0xffffc8e560000000`, `0xffffc8e564000000` | PDEs nicht vorhanden | Lesen fehlgeschlagen |

Dies weist die x86-CPU-seitige dmap für diese Proben nach. Es trennt auch **erfolgreiche Übersetzung** von **nützlichen Daten**: Die niedrige G6-Aperture liefert `0xff`; eine vorhandene x86-PTE bedeutet daher nicht, dass diese Aperture die Firmwarebytes des A53 enthält.

### 3.2 `physavail` — laut Capture verfügbare Bereiche

| Host-PA-Intervall | Größe |
|---|---:|
| `[0x00040000, 0x0006c000)` | 0x2c000 |
| `[0x00100000, 0x34c00000)` | 0x34b00000 |
| `[0x60c00000, 0x64000000)` | 0x03400000 |
| `[0x6482c000, 0x7a200000)` | 0x159d4000 |
| `[0x7f800000, 0x7f9d0000)` | 0x1d0000 |
| `[0x47f200000, 0x47f2e8000)` | 0x0e8000 |

`physavail` und `physmap` beantworten unterschiedliche Fragen: Ein Bereich kann in `physmap` dargestellt sein, aber nicht als verfügbar aufgeführt werden. Zum Beispiel liegt der Seitentabellen-Pool bei `0x54000000` in `physmap`, jedoch außerhalb der aufgeführten `physavail`-Intervalle.

## 4. x86-Dumpdateien → Host-PA

Das Capture-Manifest in `a53_kernel_lib/main_pt1.c` definiert Basis und Größe jeder Zuordnung. Ein Chunk-Dateiname `a53-pt-<name>-<offset>.bin` enthält einen Offset innerhalb dieser Zuordnung; folglich gilt:

```text
host PA of chunk = allocation base PA + filename offset
```

| Zuordnung / Dateifamilie | Host-PA-Basis | Zugeordnete Größe | Capture-Hinweise |
|---|---:|---:|---|
| `pagetable` | `0x54000000` | 0x04000000 (64 MiB) | 31 × 2-MB-Chunks vorhanden; letzter Chunk bei Offset `0x03e00000` fehlt (62 MiB erfasst) |
| `pagetable2nd` | `0x58000000` | 0x0c000000 (192 MiB) | 85 × 2-MB-Chunks vorhanden; erste 20 MiB und interner Chunk bei Offset `0x03200000` fehlen (170 MiB erfasst) |
| `rings` | `0x7f800000` | 0x10000 (64 KiB) | erfasst |
| `mmprivate` | `0x06800000` | 0x850000 | ab Offset `0x00200000` erfasst; Präfix der Zuordnung fehlt |
| `mmdriverparam` | `0x47f200000` | 0x50000 (320 KiB) | erfasst; hohe Entropie, Interpretation ungeklärt |
| `iommummio` | `0xfdd88000` | 0x4000 (16 KiB) | erfasst |
| `iommurb` | `0x8a3420000` | 0x2000 (8 KiB) | im Manifest vorhanden; in diesem Dump-Inventar ist keine passende Datei aufgeführt |
| `sdma0mmio` | `0x027f8000` | 0x4000 (16 KiB) | im Manifest vorhanden; in diesem Dump-Inventar ist keine passende Datei aufgeführt |
| `sdma0rb` | `0x64844000` | 0x1000 (4 KiB) | im Manifest vorhanden; in diesem Dump-Inventar ist keine passende Datei aufgeführt |
| `admincmdbuf` | `0x0a200000` | 0x4000 (16 KiB) | im Manifest vorhanden; in diesem Dump-Inventar ist keine passende Datei aufgeführt |
| `mmtrctail` | `0x0ba00000` | 0x4000 (16 KiB) | erfasst |

**Beispiel:** `a53-pt-pagetable2nd-03400000.bin` beginnt bei Host-PA `0x58000000 + 0x03400000 = 0x5b400000`. Der 2-MB-Chunk belegt `[0x5b400000, 0x5b600000)`, innerhalb des aufgeführten x86-`physmap`-Intervalls `[0x00100000, 0x60800000)`.

### 4.1 Mapper-/IOMA-Anker

Das EL3-Log meldet:

| Parameter | Wert | Beleg / Einschränkung |
|---|---:|---|
| `mm4p_mapper_page_table_ioma` | `0x54000000` | derselbe Zahlenwert wie die Host-PA-Basis der `pagetable`-Zuordnung; ein auffälliger Anker, aber Zahlengleichheit allein beweist nicht die vollständige IOMA-zu-Host-PA-Abbildung |
| `mm4p_mm_rings_ioma` | `0x50c00000` | vom EL3 gemeldete Mapper-/Ring-Adresse; ohne Bridge-Abbildung nicht mit einer x86-PA gleichsetzen |
| Host-PA des IOMMU-Befehlsbuffers | `0x15e40000` | laut Kampagnenotizen als Host-Speicher protokolliert, Größe 0x2000 |

Poolnamen und der übereinstimmende Wert `0x54000000` stützen eine Beziehung zwischen dem erfassten Pool und der Mapper-Einrichtung. Aktiver Root, Eintragsformat und jedes übersetzte Ziel müssen jedoch noch miteinander verknüpft werden, bevor eine vollständige Mapper-Karte behauptet werden kann.

## 5. A53-seitige Segmentkarte aus dem EL3-Log

Die Layout-Einträge des EL3-Logs paaren ausdrücklich **A53-VA-Bereiche** mit **G6-Basen**. Folgende Controllersegmente wurden protokolliert. Die Größen entsprechen den reservierten/abgebildeten Bereichen aus dem Log; die Binär-Payloads können kleiner sein.

| Segment | A53-VA-Bereich | G6-Bereich | Rechte in Stage-1-Map |
|---|---|---|---|
| Controller-dev-Text | `[0x06000000, 0x06010000)` | `[0x88400000, 0x88410000)` | R-X |
| Controller-dev-Daten | `[0x06010000, 0x06020000)` | `[0x88410000, 0x88420000)` | RW- |
| MM-Controller-DRAM-Text | `[0x06400000, 0x06419000)` | `[0x88420000, 0x88439000)` | R-X |
| IO-Controller-DRAM-Text | `[0x06419000, 0x06460000)` | `[0x88440000, 0x88487000)` | R-X |
| Controller-DRAM-Text | `[0x06460000, 0x06483000)` | `[0x88490000, 0x884b3000)` | R-X |
| MM-Controller-DRAM-Daten | `[0x06483000, 0x06484000)` | `[0x884c0000, 0x884c1000)` | RW- |
| IO-Controller-DRAM-Daten | `[0x06484000, 0x06485000)` | `[0x884d0000, 0x884d1000)` | RW- |
| Controller-DRAM-Daten | `[0x06485000, 0x06495000)` | `[0x884e0000, 0x884f0000)` | RW- |

Für diese Einträge ist die A53-VA-zu-G6-Beziehung innerhalb jedes Bereichs linear: `G6 = protokollierte G6-Basis + (A53 VA - protokollierte A53-VA-Basis)`. Diese Beziehung gilt **innerhalb des A53-Adressmodells**. Sie liefert keine Host-PA.

Weitere Anker im Log:

| Bereich | A53-VA / Quelladresse | G6-Ziel | Hinweise |
|---|---:|---:|---|
| MM-Fixed-Code | `0x04c00000` | `0x00000000` | protokollierte Segmentabbildung; keine Aussage über eine x86-PA |
| IO-Code-Querverbindung | `0x04e28000` | `0x885b7000` | als `IO_CODE CROSS MAPPING` protokolliert |
| Shared-Code | `0x0501b000` | `0x885aa000` | protokolliertes Shared-Code-Segment |
| EL3-Syshub-Seite | — | `0x88000000 + 0x00400000` | Layout-Fenster |
| EL0-Syshub-Seite | — | `0x88400000 + 0x00400000` | Layout-Fenster mit obigen Controllersegmenten |
| Anker privater A53-DRAM | — | Host-PA `0x1c000000` | `m_offSyshubIfDramPriv4K = 0x18000`; ein expliziter Host-PA-Anker, keine allgemeine G6-Übersetzungsregel |

## 6. Aussagekraft der Dateien `a53-ctrl-*`

Die Entropieanalyse identifiziert die drei `a53-ctrl-*`-Payloads als wiederholte Live-Speicherzuordnungsdatensätze des Spielprozesses (Datensatz-Stride `0x178`) mit Namen und Adressfeldern, darunter Kernel-VA- und PA-ähnliche Werte. Damit sind sie als **Prozess-Zuordnungsindex** nützlich: Namen wie Heaps/Module lassen sich mit aufgezeichneten Adressen verknüpfen.

Sie sind für sich genommen weder Stage-1-Seitentabellen der A53-CPU, noch beweisen ihre Dateinamen, dass die Bytes aus dem entsprechend benannten G6-Segment gelesen wurden. Der separate Lauf `a53-dump-1360.txt` protokolliert direkte Lesezugriffe von G6 `0x88100000` und `0x88400000+` als fehlgeschlagen (`st=0x20`). Bis die Herkunft der drei Dateien einem erfolgreichen Leseweg zugeordnet ist, müssen ihr Inhalt und das protokollierte G6-Layout als getrennte Belege behandelt werden.

Behandle Spielprozessnamen und Adressdatensätze als sensible Capture-Inhalte; diese Referenz gibt die vollständige Datensatzliste absichtlich nicht wieder.

## 7. Inhaltsübersicht des bereitgestellten Dumps

| Datenfamilie | Beobachteter Inhalt | Kartenstatus |
|---|---|---|
| `pagetable` | verstreute mapper-/seitentabellenähnliche Seiten, Nullen und Poison-Bereiche `0x12` | Host-PA bekannt; aktiver CPU-Root nicht belegt |
| `pagetable2nd` | gemischte verstreute Seiten plus großer hochentropischer Bereich | Host-PA bekannt; hochentropischer Bereich ist nicht als komprimierter Klartext identifiziert |
| `mmprivate` | Null-/Sparse-Bereiche, veränderliche Controllerzähler und hochentropische Daten | Host-PA bekannt; innere Strukturen nur teilweise klassifiziert |
| `mmdriverparam` | 320 KiB, durchgehend hohe Entropie; kein Standard-Kompressionsheader gefunden | Host-PA bekannt; Inhaltsidentität und Transformation ungeklärt; Kompression/Verschlüsselung/Scrubbing nicht belegt |
| `rings`, `iommummio`, `mmtrctail` | bei der Aufzeichnung weitgehend im Leerlauf/nahezu leer | Host-PA dort bekannt, wo erfasst |
| `a53-el3-region.bin` | 160 KiB stimmen größtenteils byteweise mit dem Anfang der SRAM-Aufzeichnung überein, mit kleinen Laufzeitdatenunterschieden | Überschneidung SRAM/EL3-Abbild; kein Ergebnis einer DRAM-zu-SRAM-Dekomprimierung |
| `a53-ctrl-*` | laut Entropieanalyse wiederholte Zuordnungsdatensätze | Prozess-Zuordnungsindex; kein A53-MMU-Root |

Die gemessene Entropie unterscheidet Verschlüsselung nicht von einem entropiecodierten komprimierten Datenstrom. Es wurde kein Standard-Container/Header gefunden, und eine Zuordnungsgröße von 320 KiB beweist weder ein Kompressionsverhältnis noch eine Ausgab Größe. Ohne verifiziertes Format oder unabhängig validierte Dekodierung muss der Kandidat **unklassifiziert** bleiben.

## 8. In Ghidra gefundene Referenzen von SRAM zu DRAM in 13.60

Die SRAM-Rekonstruktion 13.60 `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf` wurde getrennt von der symbolisierten Referenz 1.00 analysiert. Ghidra meldet **508 Referenzen** aus dem geladenen SRAM-Code in den A53-VA-Bereich `[0x06400000, 0x06495000)`, den das EL3-Log von 13.60 über die Controller-DRAM-Segmente abbildet:

| A53-VA-Zielbereich | Protokollierter Bereich | Ghidra-Referenzen aus SRAM |
|---|---|---:|
| `[0x06400000, 0x06419000)` | MM-Controller-DRAM-Text | 71 (53 Aufrufe, 6 Sprünge, 11 Datenreferenzen, 1 berechneter Aufruf) |
| `[0x06419000, 0x06460000)` | IO-Controller-DRAM-Text | 118 (107 Aufrufe, 7 Sprünge, 4 Lesezugriffe) |
| `[0x06460000, 0x06483000)` | Controller-DRAM-Text | 310 (307 Aufrufe, 3 Sprünge) |
| `[0x06483000, 0x06484000)` | MM-Controller-DRAM-Daten | 0 |
| `[0x06484000, 0x06485000)` | IO-Controller-DRAM-Daten | 9 Lesezugriffe |
| `[0x06485000, 0x06495000)` | Controller-DRAM-Daten | 0 |

Dies sind direkte Code-/Referenzkanten zu den **A53-VA**-Abbildungen, die beim Boot protokolliert wurden. `FUN_04c010f0` im SRAM enthält zum Beispiel direkte Aufrufe nach `0x0647xxxx` und `0x06402xxx`; diese Ziele liegen in den protokollierten VA-Bereichen für Controller-Text und MM-Controller-Text. Dies ist eine konkrete SRAM-zu-DRAM-*Adress*verknüpfung, unabhängig von der x16-Host-PA-Hypothese.

### 8.1 Kandidaten-DRAM-Dateien in einem getrennten Ghidra-Analyseprojekt geladen

Die drei Dateien `a53-ctrl-mm_ctrl_dram_text.bin`, `a53-ctrl-io_ctrl_dram_text.bin` und `a53-ctrl-ctrl_dram_text.bin` haben genau die Größen der protokollierten Bereiche (`0x19000`, `0x47000` und `0x23000`). `main_firmware6.c` protokolliert ihre Kandidaten-x86-Leseadressen als `0x884200000`, `0x884400000` und `0x884900000`. Ein separates Ghidra-Projekt wurde unter `C:\tmp\ghidra_projects\A53_LINK_GHIDRA.gpr` erstellt; es enthält getrennte Speicherblöcke bei diesen Kandidaten-Host-PAs und diagnostische Kopien bei den A53-VA-Werten. Die A53-VA-Blöcke heißen `A53VA_X16_CAND_*` und sind ausdrücklich als **unverifizierte x16-Aliase** markiert.

Es gibt einen erheblichen Konsistenzwarnhinweis: Die drei Kandidatendateien enthalten Zuordnungsdatensatz-/Tabellendaten, keinen erkennbaren AArch64-Controllertext (die vorhandene Bestandsaufnahme fand keine `STP x29,x30`-Prologues). Zum Beispiel zielen SRAM-Branches auf `0x06471f58` und `0x0647bd48`, die innerhalb des protokollierten VA-Bereichs für Controllertext liegen. Letzteres entspricht Datei-Offset `0x1bd48`; die Bytes beginnen mit `28 00 00 4c 40 00 00 00 48 bb 94 00 f0 ee bf 00` und sehen wie ein Datensatz aus, nicht wie der Rumpf einer AArch64-Funktion. Die Dateilängen und Zahlenbereiche stimmen also überein, aber die Bytes **bestätigen noch nicht**, dass diese Dateien die Backing-Bytes sind, die an diesen A53-VA ausgeführt werden. Die VA-Alias-Abbildung bleibt diagnostisch; sie ist nicht als echte CPU-Abbildung behauptet.

### 8.2 Beitrag der Symbole von 1.00

Das symbolisierte ELF 1.00 benennt die entsprechende Codefamilie (`mm_controller_dram_entry`, `io_controller_dram_entry`, `controller_dram`, `mmu_el0_common_phase2` und Seitentabellen-/Syshub-Helper). Diese Namen helfen, das SRAM-Aufrufmuster von 13.60 zu interpretieren, aber ihre 1.00-Adressen dürfen nicht per festem Offset auf 13.60 übertragen werden. Der SRAM-Snapshot 13.60 hat andere Funktionsadressen und ein anderes Layout; beim ersten bildübergreifenden Scan stimmten nur drei Funktionen byteweise vollständig überein. Eine allgemeine Symbolübertragung ist damit nicht belegt.

## 9. Aktuelle Cross-Map und ungeklärte Verknüpfungen

| Verknüpfung | Status | Warum |
|---|---|---|
| Dump-Dateiname + Offset → x86-Host-PA | **Für im Manifest aufgeführte Zuordnungen belegt** | Basis-/Größenmanifest in `main_pt1.c` und Dateinamenskonvention |
| Host-PA → Abdeckung durch rohe x86-`physmap` | **Für aufgeführte Intervalle belegt** | Binäre Intervallarrays im Entropiebericht dekodiert |
| Host-PA → x86-dmap-VA / PTE | **Für gemessene Proben beim aufgezeichneten Boot belegt** | Laufzeitbasis und ausgewählte Walks in `DMAP_FINDINGS_REPORT_EN.md`; Basis pro Boot randomisiert |
| x86-dmap-Lesezugriff → erwartete A53-Bytes | **Nicht aus vorhandener PTE ableitbar** | Mehrere abgebildete Proben des niedrigen G6-Fensters lieferten ausschließlich `0xff` |
| A53-VA → G6 für aufgeführte Controllersegmente | **Durch EL3-Log belegt** | Explizites Segmentlayout und Stage-1-Map-Einträge |
| Code des SRAM 13.60 → A53-Controller-DRAM-VA-Bereiche | **Als statische Referenzen belegt** | 508 Ghidra-Referenzen in protokollierte Controllerbereiche; Zielbytes liegen nicht im SRAM-ELF vor |
| G6 → Host-PA, allgemein | **Unbekannt** | Keine vollständige Syshub-Übersetzungstabelle in diesem Belegsatz; `GET_SYSHUB_TLB` war im protokollierten Produktionslauf leer |
| Kandidaten-Host-PA `0x800000000` für A53-LMA `0x80000000` | **Lesen bestätigt; Alias ungeklärt** | Die x86-dmap lieferte 64 KiB gemischte Bytes (4 KiB Null, Rest hohe Entropie); dies beweist weder, dass sie die A53-LMA belegt, noch dass es Ciphertext ist. Kandidaten-Geschwisterzugriffe ergaben ALL-FF bei `0x880000000` und ALL-00 bei `0x802000000` |
| Mapper-IOMA → Host-PA für jede Zuordnung | **Unbekannt / nur partielle Anker** | IOMA-Anker vorhanden, aber kein validierter vollständiger Live-Walk der Mapper-Seitentabellen enthalten |
| erfasste `pagetable`-Seiten → aktive A53-CPU-Übersetzungswurzel | **Unbekannt** | Aktives TTBR/Root und Tabellenbesitz sind nicht belegt |
| x86-Zuordnungsdatensatz → A53-VA-Alias | **Pro Datensatz unbekannt** | Zuordnungsdatensätze des Spielprozesses und Controller-VA-Maps sind unterschiedliche Strukturen |

Die ×16-Arithmetik ergibt folgende Kandidaten-Host-PAs (diagnostische Hypothesen, keine akzeptierten Übersetzungen):

| A53-VA | Protokolliertes G6 | Kandidaten-Host-PA (numerisch `G6 × 16`) | Status |
|---:|---:|---:|---|
| `0x06400000` | `0x88420000` | `0x884200000` | numerisch innerhalb hoher x86-`physmap`; Alias nicht verifiziert |
| `0x06000000` | `0x88400000` | `0x884000000` | numerisch innerhalb hoher x86-`physmap`; Alias nicht verifiziert |
| — | `0x88100000` (Ladeadresse der A53-ELF) | `0x881000000` | numerisch innerhalb hoher x86-`physmap`; Alias nicht verifiziert |

Diese Abbildung bleibt ungeklärt. Die unskalierten x86-Proben bei `0x88100000`/`0x88400000` lieferten `0xff`; ein numerischer ×16-Kandidat lieferte Daten, aber sein Inhalt und seine Backing-Beziehung zum A53 sind nicht identifiziert. Die Aufzeichnungen `a53-ctrl-*` enthalten strukturierte Zuordnungsdatensätze und keine erkennbaren Controller-Instruktionen; weder diese Tatsache noch das Fehlen eines gemeinsamen `STP x29,x30`-Prologue-Musters beweisen Hardware-Scrambling oder Verschlüsselung.

**Hardware-Update (STRIKE 4 / `a53_mmu0`, 2026-11-17, Tester Axelv):** Die dmap-Probe von sechs Kandidaten-PAs ergab:
- `0x800000000` (numerischer ×16-Kandidat für LMA `0x80000000`): **lesbar** — 64 KiB erfasst (`a53-mmu0-el3loader_x16.bin`): 4 KiB Nullen, anschließend 60 KiB Daten mit hoher Entropie, keine `STP x29,x30`-Treffer. Dies ist der erste Zugriff auf Bytes ungleich FF an dieser Kandidaten-PA. Die Bytes wurden nicht als Firmware, Ciphertext oder A53-Alias identifiziert; eine Prologue-Mustersuche allein kann sie nicht klassifizieren.
- `0x88000000` und `0x880000000` (TTBR0_EL3-Root aus dem Reset-Code von 1.00, beide Ansichten): abgebildet, aber ALL-FF — der Root bleibt von x86 aus unlesbar.
- `0x80000000` (direkt): ALL-FF; `0x802000000` (×16 von ctrl.dev LMA): ALL-00 (abgebildet, leer); `0x80200000` (direkt): ALL-FF.
- Syshub-TLB-Register `0x03230000` über Debugtransport: bei allen drei getesteten mem_types verweigert (0x020000/0x020200/0x020100, Status 0xffffffff) — die getesteten Debugfenster erreichen A53-MMIO nicht.
- SRAM `0x2180..0x21e0` in 13.60: Laufzeitcode, NICHT die MMU-Einrichtungscodierung des Resets von 1.00 (`mov x1,#0x88000000` fehlt) — das Abschnittslayout von 1.00 lässt sich nicht auf die SRAM-Fenster-Offsets von 13.60 übertragen.

Außerdem: Der Kopf des Abschnitts `.text.el3.loader` der Referenz 1.00 (Datei-Offset 0x40000) ist selbst **Seitentabellendaten** — Deskriptoren `0x88001003…0x88005003` (Tabellen → `0x88001000..0x88005000`) plus Blockeinträge `0x80000001` (→ PA `0x80000000`) und `0xc0000001` — der Loader liefert also sein eigenes Stage-1-Tabellenabbild zur Installation bei TTBR0-Root `0x88000000` mit. Dadurch sind Root, Untertabellen und Firmware-Image-Block `0x80000000` in einer Struktur verknüpft.

**Prüfvermerk zu den Claude-Cross-Reference-Artefakten (2026-11-17):** `workbench/a53_crossref.py::map_g6_to_host_pa()` gibt nun ausdrücklich `None` zurück, bis die Live-Syshub-Felder und die Granularität dekodiert sind. Ein früherer generierter Bericht hatte eine G6-zu-Host-PA-Beziehung fälschlich als „CONFIRMED“ bezeichnet; Bericht und Generator wurden korrigiert, sodass die Kette nun als ungeklärt markiert ist. Die ×16-Werte in `main_firmware6.c` bleiben Capture-Annahmen; `a53_mmu0` belegt Leseergebnisse an Kandidaten-Host-PAs, keine allgemeine Übersetzung. Die Bit-19-Adress-Transformation des Firmware-DMA-Helpers ist ebenfalls kein Beleg dafür, dass die Ausgabe von x86-`kernel_copyout()` hardwaregescrambled ist.

## 10. Claude-Übergabe: Offline-Untersuchungsplan (2026-11-17)

**Übergabestatus (2026-11-17):** Claude erstellte `workbench/A53_CROSSREF_EVIDENCE.md`
und ergänzte IOC-/ZCN-Analysen. Diese Prüfung übernahm die nützliche Klassifizierung der Zuordnungsdatensätze und Funktionslabels, stufte jedoch die unbelegten allgemeinen G6→Host-PA-/×16- und Hardware-Scrambling-Aussagen herab. Eine Kandidaten-Host-PA wurde erfolgreich gelesen, aber der Alias ist nicht verifiziert.

### Ziel

Klären, welche der aufgezeichneten x86-seitigen Dateien gegebenenfalls die vom SRAM-Abbild referenzierten A53-Controller-DRAM-VA-Bereiche hinterlegen. Das symbolreiche ELF `a53_dwarf` nutzen, um Loader und relevante Codepfade zu verstehen; anschließend jede vorgeschlagene Adresskorrespondenz von 13.60 anhand der tatsächlichen Bytes und Capture-Herkunft validieren. Eine Nebenfrage ist, ob der 320-KiB-Blob `mmdriverparam` ein komprimiertes Abbild, verschlüsselte Daten oder eine andere Zuordnung ist; Größe und Entropie allein entscheiden dies nicht.

### Ausgangsbelege in diesem Workspace

| Artefakt | Speicherort | Rolle / Einschränkung |
|---|---|---|
| Symbolreiche A53-Referenz | `a53_dwarf` | ELF64-Little-Endian-AArch64-Referenzabbild; Zeichenfolgen umfassen `Install Image from SRAM to G6`, `boot_config_dram_entry`, `mm_controller_dram_entry`, `io_controller_dram_entry` und `controller_dram`. Als Referenz für Symbole/Namen und Verhalten behandeln, nicht als Abbild von 13.60 und nicht als Beleg dafür, dass Adressen übertragen werden können. |
| SRAM-Rekonstruktion 13.60 | `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf` (auch Snapshot B) | SRAM-Abbild der Zielversion; statische Analyse fand 508 Referenzen in die protokollierten A53-Controller-DRAM-VA-Bereiche. |
| Erfasste x86-Zuordnungen | `E:\Download\Nouveau dossier\dump\` | Enthält `a53-ctrl-{mm,io,ctrl}_dram_text.bin`, `a53-el3-region.bin` und `a53-pt-mmdriverparam-00000000.bin`; vor der Annahme, dass die Inhalte Firmware sind, Größen, Hashes, Capture-Metadaten und Vollständigkeit der Dateien prüfen. |
| Capture-Quelle und Adressannahmen | `a53_kernel_lib/main_firmware6.c`, `a53_kernel_lib/main_firmware3.c` | Zeigt, dass die `a53-ctrl-*`-Bereiche an Kandidaten-Host-PAs gelesen wurden, die sich durch Multiplikation protokollierter G6-Adressen mit 16 ergeben. Dies ist die zu untersuchende Hypothese, keine validierte Übersetzung. |
| Boot-Log und Segmentlayout 13.60 | `workbench/hw-capture/a53-el3-log.txt` | Quelle der A53-VA-/G6-Segmentbereiche und Bootzeit-Abbildungen. |
| Ghidra-Querverweis-Ausgaben | `C:\tmp\a53_1360_refs.csv`, `C:\tmp\a53_1360_functions.jsonl`; Projekt `C:\tmp\ghidra_projects\A53_LINK_GHIDRA.gpr` | Frühere Analyseartefakte, falls noch vorhanden. Das Projekt enthält diagnostische Kandidatenblöcke; `A53VA_X16_CAND_*` sind ausdrücklich unverifiziert und dürfen nicht als reale Abbildungen zitiert werden. |

### Empfohlene Analyseschritte

1. **Inventar und Herkunft sichern.** Größe und SHA-256 für jeden relevanten Dump und jedes ELF erfassen. Manifest/Capture-Code erneut lesen, um Quell-PA, angeforderte Länge, tatsächlich übertragene Länge und mem_type jeder Datei abzuleiten. Erfolgreiche Aufzeichnungen von nullgefüllten oder fehlgeschlagenen Leseausgaben unterscheiden.
2. **Lade-/Dekodierungspfad in `a53_dwarf` untersuchen.** ELF-Abschnitte, Symbole, Relokationen und Querverweise in Ghidra prüfen. Bei der Zeichenfolge `Install Image from SRAM to G6` und den obigen Loader-/Bootsymbolen beginnen; referenzierende Funktionen finden und Buffer-Zeiger, Quell-/Zielbereiche, Längen sowie Aufrufe von Kopier-, Relokations-, Krypto- oder Dekomprimierungsroutinen verfolgen. Festhalten, was der Code für dieses Referenzabbild beweist und was für 13.60 noch bestätigt werden muss. Kraken/ZDE/A53IO-Pfade nur dort untersuchen, wo Aufrufer und Argumente diese Deutung stützen.
3. **Referenzsymbole zum Benennen von Verhalten verwenden, nicht zum Übertragen von Adressen.** Funktionen von 1.00 mit 13.60-SRAM anhand von Instruktions-/Funktionsähnlichkeit, Kontrollflussform, Konstanten und Aufrufbeziehungen abgleichen. Kein globales oder festes Adressdelta anwenden. Exakte Treffer getrennt von vorläufigen semantischen Treffern melden.
4. **Die 508 ausgehenden Referenzen auflösen.** SRAM-Aufruf-/Sprung-/Datenreferenzen nach Ziel und Aufrufer gruppieren. Für direkte Branch-Ziele in `[0x06400000, 0x06495000)` erwartete zielrelative Offsets extrahieren und feststellen, ob jedes Ziel Einstiegspunkt, internes Aufrufziel oder Daten ist. Kandidatenbytes am passenden Segmentoffset als AArch64-Instruktionen prüfen und Kontrollfluss verfolgen. Das aktuelle Beispiel `0x0647bd48` → Datei-Offset `0x1bd48` trifft derzeit auf datensatzähnliche Bytes; klären, ob dies den Kandidaten-Dump widerlegt, auf ein falsches Segment/eine falsche Datei/einen falschen Offset oder auf Capture-Beschädigung/-Veraltung hindeutet.
5. **Datenaufzeichnungen mit Adressbereichen abgleichen.** Zuordnungsdatensätze und aufgezeichnete Seitentabellen-/Mapperdaten anhand der aus dem Code rekonstruierten Strukturen parsen. Host-PA, x86-dmap-VA, A53-VA, G6 und Mapper-IOMA getrennt halten. Einen Host-PA↔G6-Alias nur nach validierter Übersetzung oder bytegenauem/semantischem Nachweis aus demselben Boot und Capture akzeptieren.
6. **Den 320-KiB-Blob unabhängig bewerten.** Mit bekannten SRAM-/ELF-Bereichen und Quell-/Zielspannen des Loaders vergleichen. Kandidatendekoder nur testen, wenn Codebelege ein Format oder einen Hardwarepfad identifizieren; hohe Entropie, exakte Zuordnungsgröße und ungefähre 2:1-Verhältnisse sind kein Kompressionsbeweis. Rohkompression, Kompression mit anschließender Verschlüsselung und nicht zugehörige Daten unterscheiden.

### Erforderliches Ergebnis

Eine knappe Belegtabelle liefern mit: Aussage, Quelldatei und Offset/Adresse, Methode, Ergebnis, Sicherheit und nächster Abhängigkeit. Ausdrücklich angeben, ob eine Kandidatendatei als Backing-Bytes an ihrer protokollierten A53-VA von 13.60 in Ghidra geladen werden kann. Falls nicht, den ersten Widerspruch und den wahrscheinlichsten fehlenden Capture- oder Übersetzungsschritt nennen. Hypothesen kennzeichnen und im Rahmen dieser Offline-Aufgabe weder Firmwareabbilder ändern noch einen Hardware-Payload erstellen/ausführen.

### Einfügefertige Aufgabe für Claude

> Führe die Offline-Untersuchung der A53-13.60-SRAM-zu-DRAM-Speicherkarte in `E:\Projects\github\secret` fort. Lies zuerst `docs/A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md`. Nutze `a53_dwarf` als symbolreiche AArch64-Referenz, um den Loaderpfad „Install Image from SRAM to G6“ und die relevante DRAM-Controller-Einrichtung zu verfolgen; vergleiche anschließend das Verhalten mit `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf`. Untersuche die 508 SRAM-Referenzen in den A53-VA-Bereich `[0x06400000,0x06495000)` und die Kandidaten-Captures unter `E:\Download\Nouveau dossier\dump\`. Kläre insbesondere, warum der Kandidatendatei-Offset x16 `0x1bd48` datensatzähnliche Bytes enthält, obwohl ein direkter SRAM-Aufruf zu VA `0x0647bd48` Code zu erfordern scheint. Capture-Herkunft und tatsächliche Übersetzungen verifizieren; G6×16 nicht voraussetzen, Symbole von 1.00 nicht mit festem Delta übertragen und `mmdriverparam` nicht allein aufgrund von Entropie/Größe als komprimiert klassifizieren. Liefere eine Evidenztabelle mit Quell- und Offsetangaben, Konfidenzstufen und dem nützlichsten nächsten Schritt. Bleibe offline; ändere keine Firmwareabbilder und führe keinen Konsolen-Payload aus. Aktualisiere das Dokument und belasse ungeklärte Aussagen als ungeklärt.

## 11. IOC-Subsystem: Speicherkarte und Hardwareregister (2026-11-17)

### 11.1 IOC-DRAM-Textsegment — Funktionsidentifikation bestätigt

Das IOC-Subsystem (IO Controller / NVMe-Flash) belegt das zweite DRAM-Textsegment:

| Segment | A53-VA-Bereich | G6-Bereich | Größe | Funktionsanzahl |
|---|---|---|---|---|
| IO-Controller-DRAM-Text | `[0x06419000, 0x06460000)` | `[0x88440000, 0x88487000)` | 0x47000 (284 KiB) | 118 Referenzen aus SRAM |

SRAM-Funktionen in `[0x04C16000, 0x04C1BFFF]` enthalten den IOC-Controllercode. Der HW-Dump bei `[0x04E28000, 0x04E28FFF]` enthält IOC-Helperfunktionen, die über `IO_CODE CROSS MAPPING` bei G6 `0x885B7000` geladen werden.

### 11.2 Hardwareregister des NVMe-Controllers

Durch Decompilierung von IOC-Funktionen im SRAM 13.60 identifiziert:

| Registeradresse | Breite | Funktion | Identifiziert in |
|---|---|---|---|
| `0x04468800` | 32 Bit | NVMe-Controller-Konfiguration 1 | `IOC_nvmControllerEnable` (0x04C16994) |
| `0x04468804` | 32 Bit | NVMe-Controller-Konfiguration 2 (Deaktivierung) | `IOC_nvmControllerEnable` |
| `0x04468808` | 32 Bit | NVMe-Controller-Konfiguration 3 | `IOC_nvmControllerEnable` |
| `0x0446880C` | 32 Bit | NVMe-Controller-Konfiguration 4 | `IOC_nvmControllerEnable` |
| `0x04468810` | 32 Bit | NVMe-Controller-Status | `IOC_execute` (0x04C18710) |
| `0x04468814` | 32 Bit | NVMe-Controller-Konfiguration 5 | `IOC_nvmControllerEnable` |

Diese Register liegen im Syshub-abgebildeten MMIO-Bereich. Basis `0x04468800` erscheint nicht in der vorhandenen Syshub-TLB-Tabelle (Abschnitt 1 des Cross-Reference-Berichts), was darauf hindeutet, dass sie über einen in der `syshub_init_all`-Decompilierung nicht erfassten TLB-Eintrag oder über eine feste Hardware-Aperture abgebildet ist.

### 11.3 Hardwareregister der MMC-/IOMMU-Engine (aktualisiert)

Zuvor identifizierte Register, jetzt mit bestätigter Funktionszuordnung:

| Registeradresse | Breite | Funktion | Identifiziert in |
|---|---|---|---|
| `0x02010058` | 32 Bit | 64-Bit-Timer (unteres Wort) | `hw_timer_read_64` (0x04C014AC), `IOC_hwTimerRead64` (0x04C184AC) |
| `0x0201005C` | 32 Bit | 64-Bit-Timer (oberes Wort) | Dasselbe |
| `0x02001000` | 32 Bit | DMA-Status (Bit 1 = Abschluss) | `engine_polling_loop` (0x04C0C9B8) |
| `0x02002000` | 32 Bit | Engine-Status (Bit 1 = Service benötigt) | `engine_polling_loop` |
| `0x02060010` | 32 Bit | Abschlusszähler 2 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x02060018` | 32 Bit | Doorbell / CQ-Head-Index | `engine_polling_loop`, `IOC_processNvmCompletions` |
| `0x020C1000` | 32 Bit | Konfigurationsregister (Bit 31) | `hw_register_setup` (0x04C02044) |
| `0x020C7000` | 32 Bit | Abschlusszähler 1 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x02290298` | 32 Bit | Abschlusszähler 3 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x022902F8` | 32 Bit | Fehlerflags (Muster 0x800C0000) | `engine_polling_loop` |
| `0x10271880` | 32 Bit | Basisregister | `hw_register_setup`, `IOC_execute`, `IOC_executeCommands` |

**Hinweis:** Drei Abschlusszähler (`0x020C7000`, `0x02060010`, `0x02290298`) werden sowohl von der MMC-Engine-Pollingschleife als auch von der IOC-NVMe-I/O-Abschlussverarbeitung gemeinsam verwendet. Das `min()` aller drei bestimmt den tatsächlichen Abschlussindex. Damit ist bestätigt, dass die beiden Subsysteme denselben Hardware-Abschlussmechanismus verwenden.

### 11.4 AUTHID-Autorisierung — Speicherlayout der softc-Struktur

Die `softc`-Struktur wird von MMC- und IOC-Subsystemen gemeinsam verwendet und enthält den prozessbezogenen Sicherheits-Autorisierungszustand:

| Offset | Größe | Feld | Verwendung |
|---|---|---|---|
| `+0x4A8` | 4 | Bitmap ausgeführter Befehle | 11-Bit-Feld (Maske 0x7FF) |
| `+0x4B0` | 8 | Bitmap der Kanalberechtigungen | 26-Bit-Maske (& 0x3FFFFFF) — Zugriffssperre pro Kanal |
| `+0x4B8` | 8 | AUTHID-/Capability-Flags | MMC: AUTHID aus ucred+0xBC bei open(); IOC: 0x1000=Lesen, 0x2000=Schreiben |
| `+0x4D0` | 8 | Bitmap aktiver Kanäle | Verfolgt Kanäle mit ausstehender Arbeit |
| `+0x4D8` | 8 | Zustand des NVMe-Abschlussrings | Verwendet von IOC_processNvmCompletions |
| `+0x4EC` | 4 | Basisadresse des NVMe-Abschlussrings | Physische Basis der NVMe-CQ |
| `+0x4FC` | 8 | Konfigurationsparameter | An IOC-Ausführungskontext übergeben |
| `+0x504` | 4 | Konfigurationsparameter 2 | An IOC-Ausführungskontext übergeben |

Die Autorisierungssperre bei `softc+0x4B0`/`+0x4B8` wird von **4 AUTHID-Sperren** geprüft (am 2026-11-17 bestätigt):
- MMC-Dispatch: `authid_gate_cmd_dispatch` (0x04C02458) — sperrt IOMMU map/unmap/remap
- MMC-Abschluss: `MMC_completionAuthidGate` (0x04C02328) — sperrt Abschlusspfad (TOCTOU-Risiko: dieselbe ungeschützte softc, keine Sperre zwischen Dispatch und Abschluss)
- IOC-Dispatch: `IOC_authidGatedFlashDispatch` (0x04C19124) — sperrt NVMe-Flash-Lese-/Schreibzugriffe
- IOC-Pipeline: `IOC_executePipelineLoop` (0x04C19254) — Sperre auf Pipeline-Ebene

Diese Struktur befindet sich in Speicher, auf den der A53 bei EL3 zugreifen kann. Im dekompilierten Code wurde kein Integritätsschutz (HMAC, Prüfsumme) beobachtet.

### 11.5 Speicherlayout des IOC-Controllerobjekts (aus Decompilierung des DRAM-HW-Dumps)

Das IoController-Objekt ist mindestens 0x3EDC+ Bytes groß:

| Offsetbereich | Inhalt |
|---|---|
| `+0x0140 — +0x02C0` | von IOC_execute referenzierte Kontextfelder |
| `+0x02C0 — +0x02E4` | Eingabe des NVMe-Controllerzustands |
| `+0x0300 — +0x03B0` | Ringsteuerstrukturen, Befehlsringe, Pipeline-Zustandsarrays |
| `+0x03B0 — +0x0410` | Ringkontexte (A, B, C) |
| `+0x0410 — +0x0480` | DMA-Transfer, Abschlussring, Steuerflags, Hilfsring |
| `+0x0480 — +0x0508` | Autorisierungskontext, AUTHID-Bitmap, Capability-Flags, Pipelinezustand |
| `+0x0508 — +0x076C` | Fehler-/Auditkontext |
| `+0x076C` | Pipeline-Haltezustand (& 7, Wert 5 stoppt Schleife) |
| `+0x11BF — +0x11E0` | NVMe-Queue-Konfiguration, NSID-Partitionsbitmap |
| `+0x1304 — +0x1556` | Bandbreitenzählerdaten (Stride 0xC) und Indizes (Stride 2) |
| `+0x3C8C — +0x3C96` | Kapazitätspaare der NVMe-Queues |
| `+0x3EDC` | Flags zur Flash-Bereichsprüfung (Bit 2 = aktiviert) |

### 11.6 SRAM-Funktionskarte — IOC-Subsystem (36 Funktionen)

| SRAM-Adresse | el3_dump-Overlay | Benanntes Symbol | Subsystem |
|---|---|---|---|
| `0x04C16994` | `0x116994` | IOC_nvmControllerEnable | NVMe-Init |
| `0x04C169F0` | `0x1169F0` | io_controller_dram_entry | Boot |
| `0x04C17098` | `0x117098` | IOC_ringInit | Ringbuffer |
| `0x04C1712C` | `0x11712C` | IOC_ringInsertFreeElement | Ringbuffer |
| `0x04C17168` | `0x117168` | IOC_hashTableInsert | Hash-Tabelle |
| `0x04C17244` | `0x117244` | IOC_ringRemoveFreeElement | Ringbuffer |
| `0x04C17280` | `0x117280` | IOC_hashTableLookup | Hash-Tabelle |
| `0x04C172F4` | `0x1172F4` | IOC_hashTableFind | Hash-Tabelle |
| `0x04C173B0` | `0x1173B0` | IOC_hashTableRemove | Hash-Tabelle |
| `0x04C184AC` | `0x1184AC` | IOC_hwTimerRead64 | Timer |
| `0x04C184D0` | `0x1184D0` | IOC_processNvmCompletions | NVMe-CQ |
| `0x04C185F0` | `0x1185F0` | IOC_updateForNvmIoCompletions | NVMe-CQ |
| `0x04C18710` | `0x118710` | IOC_execute | **Haupt-Tick** |
| `0x04C1882C` | `0x11882C` | IOC_executeCommands | **Befehlsschleife** |
| `0x04C18FFC` | `0x118FFC` | IOC_ringReadEntry | Ringbuffer |
| `0x04C19028` | `0x119028` | IOC_ptdmaVqProcessCompletions | PTDMA |
| `0x04C19124` | `0x119124` | IOC_authidGatedFlashDispatch | **Sicherheit** |
| `0x04C19254` | `0x119254` | IOC_executePipelineLoop | Pipeline |
| `0x04C1ABA4` | `0x11ABA4` | IOC_commandDispatch10way | Dispatch |
| `0x04E28110` | (HW-Dump) | IOC_nvmDriverIsSqSpaceAvailable | NVMe-SQ |
| `0x04E281C4` | (HW-Dump) | IOC_ptdmaPutCommandCopy | PTDMA |
| `0x04E28264` | (HW-Dump) | IOC_clearNsidPartitionBit | Partition |
| `0x04E2829C` | (HW-Dump) | IOC_dmaReadCmdDiscard | DMA |
| `0x04E282C4` | (HW-Dump) | IOC_NvmSubmissionQueue_putSqe | NVMe-SQ |
| `0x04E282D0` | (HW-Dump) | IOC_setCommandRingExecutingCommandCompleted | Befehl |
| `0x04E28334` | (HW-Dump) | IOC_setPipelineCommandDataHeaderState | Pipeline |
| `0x04E28398` | (HW-Dump) | IOC_validateFlashRange | **Sicherheit** |
| `0x04E28444` | (HW-Dump) | IOC_setIoDeviceOpBitmap | Geräteoperationen |
| `0x04E284C8` | (HW-Dump) | IOC_sramCacheRefDecrement | Cache |
| `0x04E28510` | (HW-Dump) | IOC_ringElementAddress | Ringbuffer |
| `0x04E28540` | (HW-Dump) | IOC_flashBlockSizeDecode | Flash |
| `0x04E285B8` | (HW-Dump) | IOC_isNvmQueueSpaceAvailable | NVMe-Queue |
| `0x04E28618` | (HW-Dump) | IOC_isDeviceChannelReady | Gerät |
| `0x04E28658` | (HW-Dump) | IOC_getCommandRingEntryPipelineId | Pipeline |
| `0x04E28688` | (HW-Dump) | IOC_allocateFlashCommand | Flash |
| `0x04E286CC` | (HW-Dump) | IOC_bandwidthCounterUpdate | Bandbreite |

## 12. Empfohlene Offline-Fortsetzung

1. Tatsächliche Datei-Offsets und fehlende Chunks mit dem Zuordnungsmanifest abgleichen; anschließend jede Datei mit ihrem Host-PA-Intervall annotieren.
2. Erfasste Mapper-Tabellen mit einem Format parsen, das aus dem passenden Firmwarecode bestätigt wurde; aktiven Root/Kontext identifizieren, bevor Einträge als Abbildungen interpretiert werden.
3. Jeden dekodierten Mapper-Eintrag mit Controller-Zuordnungsdatensätzen und x86-Intervallen physischer Adressen korrelieren.
4. A53-CPU-Stage-1-Walks separat halten; den relevanten TTBR/Root und Kontext identifizieren, statt anzunehmen, der Mapper-Pool sei dieser Root.
5. Den Widerspruch zwischen direkten SRAM-Aufrufen in Controller-VA-Bereiche und tabellenähnlichen Bytes in Kandidatendateien mit x16 auflösen, bevor diese Bytes den A53-VA-Segmenten als Backing-Inhalt zugewiesen werden.

Für diese Referenz ist keine Hardwareaktion erforderlich. Das aktuelle Dokument ist eine Offline-Synthese bestehender Aufzeichnungen und Logs.

## 13. Quellbelege

- `E:\Download\Nouveau dossier\dump\a53-physmap.txt` und `a53-physavail.txt` — x86-Paare physischer Bereiche.
- `E:\Download\Nouveau dossier\dump\a53-pt-*.bin` — erfasste Zuordnungs-Chunks.
- `a53_kernel_lib/main_pt1.c` — Zuordnungsbasen, Größen und Chunk-Namenskonvention.
- `a53_kernel_lib/main_firmware6.c` — Kandidaten-High-PA-Umfänge mit ×16, die für die drei `a53-ctrl-*`-Aufzeichnungen verwendet wurden.
- `a53_dwarf` — symbolreiches AArch64-Referenz-ELF zum Verfolgen von Loader-/Installationsverhalten; nicht das Zielabbild 13.60.
- `workbench/hw-capture/a53-el3-log.txt` — EL3-Parameter, Segmentlayout und ausgewählte MMU-Abbildungen.
- `workbench/hw-capture/a53-dump-1360.txt` — bei diesem Lauf beobachtete fehlgeschlagene direkte G6-Lesezugriffe.
- `docs/DMAP_FINDINGS_REPORT_EN.md` — gemessene x86-dmap-Basis pro Boot, ausgewählte PTE-Walks und Ergebnisse der Proben-Lesezugriffe.
- `A53_RECONSTRUCTED/README.md` und `workbench/entropy_keyhunt/report.txt` — Grenzen der SRAM-Rekonstruktion 13.60 und Inhaltsbestandsaufnahme von `a53-ctrl-*`.
- `docs/A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` — Dump-Inventar und Inhaltsklassifizierung.
- `docs/TEST_LOG_13.60_EN.md` und `docs/X86_A53_RAM_ACCESS_MODEL_EN.md` — Beobachtungen zu Host-/A53-Zugriffen und ungeklärte Übersetzungsgrenzen.
- `E:\Download\Nouveau dossier\Nueva carpeta\a53-mmu0-el3loader_x16.bin` und `docs/TEST_LOG_13.60_EN.md` §S6 — protokollierter 64-KiB-Lesezugriff auf Kandidaten-Host-PA `0x800000000`; Lesbarkeit belegt, Alias-Identität nicht.

**Belegkennzeichnungen:** „belegt“ bedeutet, dass es ausdrücklich in einer Aufzeichnung/Quelle kodiert oder im zitierten Log direkt gemessen wurde; „unbekannt“ bedeutet, dass die vorliegenden Belege die Übersetzung nicht auflösen; Hypothesen werden in diesem Dokument nicht zu Abbildungen hochgestuft.
