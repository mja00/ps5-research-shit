# Kritischer Pfad für PS5-FPKG — Firmware 13.60 (Retail)

**Datum:** 2026-11-16 (Zusammenfassung der Nachtsitzung)
**Ziel:** Einen nativen PS5-FPKG-Titel auf Retail 13.60 installieren und ausführen.
**Umfang:** genaue Kette, heute Nacht pro Knoten auf Hardware verifizierte Daten, offene Blocker und priorisierte nächste Schritte.

---

## 1. Die Kette

```
[PKG-Datei] ──1──> [Paketvalidierung] ──2──> [Mount: DevPFS-Metadaten erstellen/übermitteln]
                                                               │
                 ┌─────────────────────────────────────────────┘
                 ▼
[Spiel-Laufzeit liest] ──3──> [PFS-Entschlüsselung: A53 XTS-Typ 0x21 / Kraken 0x28]
                                                               │
                 ┌─────────────────────────────────────────────┘
                 ▼
[TMR-/Medienrichtlinie] ──4──> [SELF laden und starten]
```

## 2. Status nach Knoten (alle Daten am 2026-11-15/16 auf Hardware verifiziert)

### Knoten 1 — Paketvalidierung
- **Verifiziert:** Kernel-RW auf Retail 13.60 (Patch-Satz mit 4 Stellen, idempotent, Schreiben/Lesen-zurück in mehr als 5 Läufen und auf 3 Geräten verifiziert). DevKit-Modus implementiert: Schreibzugriff auf Hardwaretyp-Selektor (`0xffffffff81af446c` → 3, ein Dword, reversibel).
- **Zu prüfende Hypothese:** Der DevKit-Modus-Selektor veranlasst den Kernel, Sonys eigene Installationspfade zu verwenden (ein echtes DevKit installiert unsigned Pakete konstruktionsbedingt). **Auf Hardware nicht getestet** — erste Prüfung beim nächsten Lauf.
- **Ausweichlösung:** Retail-FPKG-Prüfung für 13.60 statisch lokalisieren (Abstammung vom Offset der 11.60-Ära `0x36e971`); sowohl alter Dump als auch Dump von 13.60 liegen im Ghidra-Projekt.
- **Hinweis:** Die öffentliche Scene-Kette (Relapse → Byepervisor-Reborn → kstuff-lite 1.13 „fpkg“ → ShadowMountPlus → Debug Package Installer) hat PS4-FPKG-Titel auf 13.60 installiert und mit Trophäen ausgeführt (öffentlicher Videobeleg). PS4-FPKG = durch die Scene gelöst. **Natives PS5-FPKG = offen** — das ist die tatsächliche Forschungsgrenze.

### Knoten 2 — Mount / DevPFS-Metadaten
- **Verifiziert:** `devpfs_bind_packages` vollständig dekompiliert (`0xffffffff80855060`); Ablauf = Paket-Vnode öffnen → `APR_BUILD_G6METADATA` (`0x2048bd01`, füllt den 0x80-Deskriptor) → `DEVPFS_A53IOC_BUILDMETADATA` (`0x2080b068`, übermittelt an A53). Helper in `src/main.c` implementiert (`devpfs_build_g6metadata`, `devpfs_a53ioc_buildmetadata`, `run_devpfs_stage`).
- **Verifiziert:** Layout der Deskriptorstruktur (0x80 Byte, Feldrollen rekonstruiert) und ein zweiter Erstellungspfad (Workspace-Overlay-Wiederholung, zero+flags=1).
- **Offen:** Akzeptiert der A53 im DevKit-Modus Metadaten eines gefälschten Pakets? Test: Nach Knoten 1 `run_devpfs_stage()` mit einem Testpaket ausführen und Rückgabewert lesen.

### Knoten 3 — PFS-Entschlüsselung (A53-Pipeline)
- **Auf Hardware verifiziert:**
  - Der mp4-Gerätepfad ist durch unsere Patches entsperrt; der SDBGP-Transport ist vollständig charakterisiert (Paketformat, Codierung der Zugriffsgröße = Width-Code 1/3/4/5/6, Antwort-Framing, Lebenszyklus GET_CONF/READ/GET_MSGBUF).
  - Drei lesbare Speicher-Typ-Räume: `0x020100` (Standard), `0x020000`, `0x020200` (entdeckt — das bekannte Werkzeug hatte nur einen fest eincodiert).
  - Das SRAM-Fenster `[0, 0xC0000)` ist vollständig lesbar; das vollständige 768-KB-Abbild wurde zweimal auf zwei Geräten erfasst und gegenseitig validiert (121/192 4-KB-Blöcke byteidentisch; der Diff trennt deterministischen Firmwarecode sauber von bootabhängigem Zustand).
  - Das EL3-Boot-Log wurde auf zwei Geräten erfasst (36 KB nach Kaltstart entspricht der Referenz; 87 KB auf einem bereits verwendeten Gerät). Es enthält die eigenen Layouttabellen des A53: Segmentkarte, EL3-Seitenkarten, TMR-Schutzbereich (`0x0 + 0x5f0000`), Ladeadresse von `a53.elf` (G6 `0x88100000`, 0x171140), MM_MDSR/IO_MDSR (`0x88700000`/`0x88780000`), IOMMU-Befehlsbuffer (PA `0x1c8f0000`, 0x2000), Mapper-Seitentabellen-IOMA (`0x54000000`), privaten DRAM (PA `0x1c00000`, 4 MB).
  - Der Entschlüsselungs-Helper `a53io_decrypt_run()` ist für kernelinterne Funktionen implementiert (`0xffffffff8089ac30` u. a.) — XTS anfordern → übermitteln → warten → zweistufig freigeben; noch nicht getestet, bis Knoten 1/2 abgeschlossen sind.
- **Offen:** die Schlüssel. Das PFS eines gefälschten PS5-Pakets muss über die A53-Pipeline entschlüsselt werden können. Wo die Titelschlüssel liegen (A53-Keystore / PFS-Knotenfelder bei `+0x474`) und welche Schlüssel ein gepatchtes System für ein neu verschlüsseltes Paket akzeptiert — das ist die zentrale PS5-FPKG-spezifische Unbekannte.
- **Negative Ergebnisse (auf getestete Pfade beschränkt):** SDBGP kann in getesteten Produktionsläufen nicht über das SRAM-Fenster hinaus lesen; GET_SYSHUB_TLB lieferte eine leere Antwort und ADDRESS_TRANSLATION antwortete nicht. Die x86-dmap hat vorhandene niedrige Identity-PTEs für `0x88100000`/`0x88400000`, aber Lesezugriffe lieferten `0xFF`. Die Kandidaten-Hoch-PA `0x800000000` lieferte gemischte Bytes, ohne Beweis, dass sie auf A53 G6/LMA `0x80000000` aliasiert. Die getesteten Belege weisen daher weder einen nutzbaren A53-Alias nach noch identifizieren sie die für den gelesenen Inhalt verantwortliche Schicht.

### Knoten 4b — Mapper-Architektur (statisch am 2026-11-16 kartiert)

Der A53MM-Mapper ist eine **IOMMU, deren Befehlssatz aus PTE-Schreibvorgängen über einen Host-Speicherring besteht**:

- **Prozesszustand** (aus `a53mm_give_direct_mem_to_mapper`, `0xffffffff80a196b0`): Zuordnungs-Bitmap bei `proc+0x3130` (`FUN_ffffffff80a19a10` markiert 2-MB-Granulate als belegt), Mapper-Kontext bei `proc+0xa560` (wird beim Kontextwechsel über `FUN_ffffffff80ec6090` wiederhergestellt).
- **Host-VA→PA-Auflösung:** `FUN_ffffffff805d4c80(vmspace, 0, 0, pid, va, len, align, 0, &offset)` gibt den an 2 MB ausgerichteten **physischen Offset** der gepinnten Host-Seiten zurück — der dem A53 übergebene Mapper-Offset ist ein *physischer* Offset des Host-RAMs.
- **Befehlsformat** (in `give_direct_mem` erstellt, durch den Input-Ring-Append `FUN_ffffffff80d95a20` in den Ring bei `ir+0x20` eingefügt, Cursor `ir+0x36`, wrap-aware; Längennibble in Befehls-Dword-Bits 8–11):
  - `dword[0]` = PTE im x86-Stil: `0x1d1 | phys` — präsent, **2-MB-Seite (PS-Bit)**, accessed, global; das W-Bit hängt vom ioctl-Argument `mode` ab (mode 0 = nur lesen → der A53 sieht freigegebenen Host-Speicher schreibgeschützt, sofern nicht mode 1).
  - `dword[1]` = gepacktes `(phys >> 21 & 0x3fff) | (len fields) | (mode << 28)`.
- **Übermittlung:** Der Ring wird geleert und die IOMMU des A53 konsumiert Befehle aus dem Host-Speicher-Befehlsbuffer (PA `0x1c8f0000`, 0x2000, gemäß mm4p-Bootparametern im EL3-Log). `a53mm_restore_context_locked` verwendet denselben Übermittlungspfad (`FUN_ffffffff80d95890`) für vollständige Kontextwiederherstellung.
- **Mapper-Seitentabellen liegen im IOMA-Adressraum** (`0x54000000` laut EL3-Log) — erreichbar für die IOMMU des A53, nicht host-abgebildet.

**Bedeutung für die DRAM-Frage:** Die Befehls-ISA hat PTE-Form, d. h. die x86-Seite *programmiert Übersetzungen*. Akzeptiert die IOMMU PTEs für Granulate außerhalb freigegebener Host-Seiten — d. h. prüft nichts das physische Ziel — könnte ein manipulierter Ringbefehl ein A53-Adressfenster auf *beliebigen* physischen Speicher abbilden, einschließlich der Seiten hinter `a53.elf` (G6 `0x88100000`). Diese Validierungsfrage ist das nächste statische Ziel: Der A53-seitige IOMMU-Befehlsverbraucher liegt in `a53.elf` (nicht erreichbar), aber die x86-seitigen Einstiegspunkte (`a53mm_call_indirect_buffer`, `0xffffffff80a19aa0`, für `0xC030AC03`) akzeptieren vom Aufrufer gestaltete Befehlsbuffer — der geschlossene Test würde über das legitime ioctl eine manipulierte Abbildung übermitteln und anschließend daraus lesen.

### Knoten 4 — TMR-/DVM-SDP-Richtlinie

- **Statisch verifiziert:** `sceSblMp4SetDvmSdpControl2` (`0xffffffff80e43340`) sendet eine 16-Byte-SysMail-Anfrage (Dienst 2, Selektor `0x19`) mit einem aus MP4-Kontext abgeleiteten Steuerwert: `control = v | v<<20 | v<<40`, wobei `v = *(int*)(softc+0x4b8)*8 + 4` — d. h. ein 20-Bit-Richtlinienfeld, repliziert in drei Slots (drei Engines: MM/IO/SHARED, passend zum Fixed-Code-Layout). Zwei Aufrufstellen in MP4-Init/Reset (`0xffffffff80e3446a`, `0xffffffff80e353a2`).
- **Statisch verifiziert (Ursprung — 2026-11-16):** `softc+0x4b8` ist **die AuthID des Prozesses, der das Gerät geöffnet hat**, beim Öffnen des Geräts erfasst (`mp4_device_open`-Pfad, `FUN_ffffffff8073f8f0` → `FUN_ffffffff80e476d0`: `softc->0x4b8 = *(int*)(ucred+0xbc)`; ein Schwesteraufruf `FUN_ffffffff80e47730` kopiert sie mit den Dev-Type-Flags bei `softc+0x580`). Die DVM-/SDP-Steuerung ist folglich eine **deterministische Funktion der AuthID des Öffners**: Mit der `SYSCORE_AUTH_ID` des Payloads (`0x4800000000000007`) gilt `v = 0x7*8+4 = 0x3c`.
- **Hinweis des Testers:** *„das Problem war ausschließlich TMR“* — im Kontext der Spielinstallation. TMR ist der vermutete Blocker für Medienlesezugriffe in Knoten 3/4.
- **Der Hebel:** Die TMR-/DVM-SDP-Richtlinie folgt der AuthID des Öffners. Der Payload öffnet das Gerät bereits mit getauschter AuthID (`auth_scope`); ein Test, der das Gerät mit *einer anderen* AuthID (DevKit-AuthID-Kandidaten) öffnet und die DRAM-Lesezugriffe wiederholt, würde zeigen, ob die Richtlinie folgt. Das AuthID-Feld ist vorzeichenbehaftet — Kandidaten können einzeln in einer geschlossenen Schleife mit den vorhandenen DRAM-Probes getestet werden.
- **Offen:** Bedeutung der drei replizierten 20-Bit-Slots (Engine-Zuordnung), welche AuthID-Werte die PSP-Richtlinie akzeptiert und Antwortverarbeitung auf PSP-Seite. Die ausdrückliche Vorsicht gilt weiterhin: Werte mit derselben Berechnung herleiten, niemals raten.

### Knoten 5 — SELF laden und starten
- **Vollständig offen.** Unsignierten Spielcode als Spiel auf Retail 13.60 auszuführen, ist das bislang ungelöste Problem der gesamten Scene. DevKit-Modus ist die erste zu prüfende Hypothese (DevKits laden Dev-SELFs nativ).

## 3. PC-Zweig (separates Ziel, gleiche Grundlagen)

- **Entschlüsselter Dump in Tagen statt Jahren — zwei Wege:**
  - Weg A (Schlüssel): Titelschlüssel aus dem A53-Keystore extrahieren (erfordert die Speicherforschungskette — Mapper/Schreibzugriff).
  - **Weg B (ohne Schlüssel): Die Konsole entschlüsselt für uns.** `ppfs_a53io_decrypt_test` (`0xffffffff80da3be0`, Buffer mit durchlaufender entschlüsselter Ausgabe) mit Kernel-RW hooken; entschlüsselte Buffer über den validierten Transport abführen, während das System das Spiel normal liest. Hook + Dump-Schleife, aufgebaut auf der heute verifizierten Toolchain.
- PS5-Emulation auf dem PC existiert (Community-Emulatoren führen bereits Titel aus); ein entschlüsselter Dump liefert den benötigten Inhalt.

## 4. Priorisierte nächste Schritte

1. **DevKit-Modus testen** (Schreibzugriff auf Selektor=3 ist im aktuellen Payload) → danach eine echte Paketinstallation im DevKit-Modus versuchen. Jeder Fehlermodus ordnet sich einer Richtlinienschicht zu.
2. **Closed-Loop-Schreibtest erneut ausführen** (Parser korrigiert, sodass `status=0` akzeptiert wird; der Rücklesewert entscheidet). Ein bestätigter SRAM-Schreibzugriff eröffnet den A53-seitigen Patch-Pfad (EL3-Seitentabellen an bekannten Koordinaten).
3. **Statisch: Feld `softc+0x4b8` auflösen** (Schreiber, Semantik) → bestimmt DVM-/SDP-Steuerwerte → TMR-Hebel, entsprechend der Bestätigung des Testers, dass TMR der Blocker ist.
4. **Statisch: Retail-FPKG-Prüfung für 13.60 lokalisieren** (Entsprechung zu 11.60 `0x36e971`) als Ausweichlösung, falls DevKit-Modus die Paketvalidierung nicht abdeckt.
5. **Entwurf für Hook über Weg B** (Aufzeichnung entschlüsselter Lesevorgänge) — einsatzbereit, sobald Knoten 1–3 an einem echten Paket nachgewiesen sind.

## 5. Index der Artefakte

- `a53-sram-full.bin` (768 KB, zwei Geräte, gegenseitig validiert) — SRAM-Abbild des A53
- `a53-el3-log.txt` (×2 Geräte) — eigene Speicherkarte des A53
- `a53-el3-region.bin`, `a53-probe-*.bin` — Regionsaufzeichnungen
- `liba53kernel.a` — Bibliothek für read/msgbuf/syshub/translation/write-probe
- `a53_full_psd.elf` — kombinierter Payload (Patches + DevKit-Modus + Dumps + Probes)
- `src/patch_engine.h` — verifizierte Patch-Engine (idempotent, kontextabhängig)
- Ghidra-Projekt `secret` / `kernel_13.60.elf` — alle Labels gespeichert
