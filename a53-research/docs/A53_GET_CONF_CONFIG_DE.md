# GET_CONF DEKODIERT — die mm4p-Konfiguration des A53 durch die sanktionierte Tür
**Datum:** 2026-11-17 · **FW:** 13.60 retail · **Quelle:** a53_spec1-Run, Teil 1 (`/data/a53-spec1-conf.bin`)
**Begleitdokument:** `TEST_LOG_13.60_EN.md` §S6.4

---

## 1. WAS ES IST

`GET_CONF (0x01010010)` — die größte argsize in der Spec-Tabelle (0x38) — liefert
den **live-mm4p-Parameterblock des A53** (0x148 Bytes). Jedes dekodierte Feld
entspricht dem EL3-Boot-Log. **Die Fenster-Policy steht in dieser Konfiguration,
im Klartext.**

## 2. DIE DEKODIERTE KONFIGURATION (die ersten 0x148 Bytes)

| Offset | Wert | Identität |
|---|---|---|
| +0x18 | `0x00031000` | **Fenstergrenze 1** (Kandidat: Fixed-Code-Grenze) |
| +0x24 | `0x02010001` | das READ-Access-Encoding (das `0x01040021`-Paar) |
| +0x28 | `0x000b6000` | **Fenstergrenze 2** — genau dort, wo die Live-SRAM-Daten enden (die Diff-Map) |
| +0x30 | `0x0000a000` | Regionsgröße/-offset |
| +0x38–40 | `0xb0, 0xd0, 0xb7` | Größen/Offsets |
| +0x4c | `0xfee00000` | **die MSI-Adresse** (`mm4p_msi_address`, EL3-Log ✓) |
| +0x50–5c | `5a, 59, 58, 5b` | **die MSI-Vektoren** (mm/io/loader0/loader1, EL3-Log ✓) |
| +0x60 | 16 B | GUID `4519afca-fb949f4a-a4945822-64a14b45` |
| +0x7c | `"GNU\0"` | Build-Tag |
| +0xa8 | `"cex(1.110.2):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358"` | **der Build-String der A53-Firmware** |
| +0xe8+ | Structs mit `{0x18}`-Header | Unterblöcke (offen) |

Das Lesefenster `[0, 0xC0000)` zerlegt sich in die Segmentgrenzen der
Konfiguration: `0x31000` (Fixed Code) und `0xb6000` (Datenende) — exakt
passend zur SRAM-Diff-Map (die Live-Bereiche enden bei 0xb6000;
0xb6000–0xc0000 = die Schlussseite).

## 3. DIE ÜBRIGEN STRIKE-7-ERGEBNISSE

- **Alle 20 unbekannten sdbgp-Befehle FEHLEN** (`0x0105 40-f0`, `0x0106`,
  `0x0107`, `0x0108`): die 13.60-Tabelle = die 1.00-Befehle + NUR die
  `0x0104xxxx`-Familie. **Kein SET_REG in der Tabelle.**
- **`echo_a` = eine FILTERMASKE, kein Zähler** ({1} → 1 Record;
  {4,16,64,256} → 0 Records — die Klassen hinter diesen Bits sind leer).
- Der GET_REG-Block wächst mit der Maske (total 0x1a8 bei echo_a=16); die
  Records tragen `-1`-Werte im 0x18-Stride.

## 4. DIE HEBEL, DIE DAS ÖFFNET

1. **SET_CONF-Jagd (spec2):** die ungetesteten Klassen `0x0102xxxx`/`0x0103xxxx`
   (die Lücke zwischen GET_CONF=0x0101 und GET_REG=0x0105). Ein Config-SET = die
   Fenstergrenzen durch die sanktionierte Tür beschreibbar.
2. **Die Lage des Konfigurationsblocks:** lebt die Konfiguration im
   SRAM-Fenster, sind die Grenzen direkt patchbar (spec2 Teil 5 durchsucht die
   SRAM nach dem `0x31000`+`0xb6000`-Muster).
3. **Das direkte GET_MMU** (spec2 Teil 4): der Seitentabellen-Zustand des A53 —
   wie es G6 mappt, ohne jeden Register-Durchlauf.
4. **Die Konfigurations-Sektionen:** GET_CONF mit Selektor-Args kann
   G6-relevante Parameter jenseits der ersten 0x148 Bytes aufdecken.

## 5. DAS EINZEILEN-MODELL

> Der A53 hat uns seine eigene Konfiguration veröffentlicht — Grenzen, MSI,
> Vektoren, Build-String. Jetzt jagen wir den Stift, der sie bearbeitet.
