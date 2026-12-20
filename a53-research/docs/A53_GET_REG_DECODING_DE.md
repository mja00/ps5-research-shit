# GET_REG DEKODIERT — die sanktionierte Tür zum Debug-Zustand des A53
**Datum:** 2026-11-17 · **FW:** 13.60 retail · **Status:** Format geknackt (v6), Inventar-Durchlauf offen (v7)
**Begleitdokument:** `TEST_LOG_13.60_EN.md` §S6.2–S6.3 (die komplette Run-für-Run-Saga)

---

## 1. WARUM DIESER BEFEHL ZÄHLT

Die Debug-Sperre = eine **Adressprüfung im Read-Handler des A53** (bewiesen durch
den Memtype-Sweep: das mem_type-Feld wird ignoriert, alles ≥ `0xC0000` abgelehnt).
Der Write-Pfad = geschlossen (alle 4 Encodings abgelehnt). Wir können die Tür nicht
aufbrechen.

**GET_REG (`0x01050020`) = der sanktionierte Befehl, bei dem der A53 seinen eigenen
internen Zustand für uns verwaltet.** Keine Fensterprüfung in dieser Handler-Familie.
Und seine Antwort trägt ein Geschenk: das eigene Register-Inventar des A53 plus die
Syshub-Registeradressliste — die Karte der Register, die G6 sperren.

## 2. DIE PRODUKTIONS-SPEC-TABELLE (1.00, dekodiert)

Bei VA `0x01151b0`, Stride 0x20, Einträge `{hash, cmd, argsize, handler}` — jeder
Handler passt zu den DWARF-Symbolen:

| cmd | argsize | handler | Befehl |
|---|---|---|---|
| `0x01010010` | 0x38 | `0x10cf7c` | GET_CONF |
| `0x01050020` | 0x28 | `0x10d264` | **GET_REG** |
| `0x01050030` | 0x28 | `0x10d39c` | GET_BACKTRACE |
| `0x01200011` | 0x48 | `0x10d50c` | ADDRESS_TRANSLATION |
| `0x01200021` | 0x30 | `0x10d644` | GET_MMU |
| `0x01200031` | 0x20 | `0x10d6a8` | GET_PMU |
| `0x01200111` | 0x20 | `0x10d8b8` | GET_SYSHUB_TLB |
| `0x01ff0001` | 0x68 | `0x10d9b4` | TEST |
| `0x01ffffff` | — | — | END-Marker |

**Kein READ_MEMORY, kein WRITE in 1.00** — die `0x0104xxxx`-Familie = nach 1.00
hinzugefügt (cragsons `0x01040031`-Write = 12.40-Ära, EPROTO auf 13.60;
`0x01040021` = der Read, für jedes Access-Byte akzeptiert — das Routing erfolgt
über die Befehlsnummer).

## 3. DAS ANTWORT-FRAMING VON 13.60 (die v3-Entdeckung)

Unser angenommenes Framing war falsch. Die echte Antwort:
- **Magic = ASCII `"PD5s"`** (nicht unser `DECI5S_MAGIC = 0x7`)
- **Header = 0x44 Bytes** (nicht unsere Struct-Größe)
- Der Ergebnis-Befehlsblock `{self, total, type, cmd_no}` sitzt bei +0x44
- **Robust Locate = die Lösung:** den Antwortbereich nach dem erwarteten
  Ergebnis-Typ u32 durchsuchen (`SDBGP_RESULT_OF(cmd_type)` = type |
  `0x02000000`); die Befehls-Struct = 8 Bytes davor. Jetzt in der Lib
  (funktioniert für jeden Befehl).

**Der Präzedenz-Bug (behoben):** der Type-Match des Exchange war
`command.type == (cmd_type & 0xffffff) | 0x02000000` — `==` bindet stärker als
`|`, dadurch war „found" für den ERSTEN Antwortbefehl immer wahr, egal welchen
Typ er hatte. Die Reads funktionierten zufällig. Jetzt: strikter Match.

## 4. DAS ANTWORT-FORMAT (in v6 geknackt)

```
Ergebnisbefehl = {self=0x28, total=0x28+N*0x18, type=0x02050020, cmd_no=0,
                  status=1, 0, 0, 0, echo_a_echo, records_returned,
                  records[N]}
Record (0x18 B) = {tag=0x10, id, marker=0, value}
```

- **echo_a (Request-Arg +0x08) = die ANGEFRAGTE Record-Anzahl**
  (`0` → 0 Records; `1` → 1 Record — live bestätigt)
- **cmd+36 = die GELIEFERTE Record-Anzahl**
- **Der Handler IGNORIERT unser id-Array komplett** (sowohl plain als auch
  `0xff01`-getaggt) — er durchläuft SEIN EIGENES Inventar: erster Eintrag =
  **id `0x27`, Wert `0xffffffffffffffff`** (-1 = ungültig/nicht lesbar)
- Der Antworttext (den die Lib kopiert) beginnt bei cmd+0x18; die Records
  beginnen bei text+16 (= cmd+40)

## 5. WAS DIE ANTWORT UNS BEIGEBRACHT HAT (der v3-Dump, byte-exakt)

- **Das Register-ID-Inventar:** `0x12..0x1e` getaggt `0xff0100xx`
- **Die Syshub-Registeradressliste** (die `0x3f03xxxx`-Familie, dieselbe, die
  der Coredump-Builder einbettet):
  `0x3f03c201, 0x3f03c208, 0x3f03c212, 0x3f03da11, 0x3f03da10, 0x3f03c200,
  0x3f03c290, 0x3f03c300, 0x3f03f200, 0x3f03f290, 0x3f03f300`
- Zusätzliche Befehlsblöcke für GET_BACKTRACE (`0x01050030`) und GET_MMU
  (`0x01200021`) fahren im selben Puffer mit.

**Interpretation:** die GET_REG-Antwort = die Selbstbeschreibung des
Debug-Subsystems: sein Register-Inventar, die von ihm verwalteten
Syshub-Registeradressen und seine Geschwisterbefehle. Die Syshub-Adressen =
die Routing-Registerkarte, die G6 sperrt — gelesen durch die sanktionierte Tür,
ohne dass ein Fenster im Spiel ist.

## 6. DIE LIB (was jetzt existiert)

- `a53_get_reg_slots(ctx, ids, count, dst, max, &out)` — plain ids
- `a53_get_reg_slots_ex(ctx, ids, count, id_tag, echo_a, echo_b, dst, max, &out)`
  — volle Kontrolle (Tag und Echoes werden vom Handler heute ignoriert, für die
  Format-Evolution vorgehalten)
- Der Exchange: Scan-Locate + strikter Typ + vollständige Debug-Dumps auf beiden
  Fehlerpfaden (`debug=1`)
- Parser-Regel: Records beginnen bei `text+16`, Anzahl = `records_returned`
  bei `text+12`

## 7. OFFEN (v7 ausstehend + die Folgeschritte)

1. **Der Inventar-Durchlauf (v7):** echo_a = {4, 16, 64, 256} + echo_b
   Start-Index-Sonden — jedes `{id, value}` des Debug-Inventars des A53
   ausgeben. Die Werte = der Zustand des Torwächters.
2. **Die -1-Wert-Semantik:** id `0x27` liest `-1` — ungültige id, unlesbares
   Register oder der Inventar-Cursor hinter dem Ende?
3. **Die Änderungs-Jagd:** gibt es einen sanktionierten Befehl, der den
   Debug-Zustand ÄNDERT (ein SET_REG? der TEST-Befehl `0x01ff0001`? Die
   GET_MMU/GET_CONF-Handler = in der 1.00-ELF für ihre Semantik dekodierbar)?
4. **Die Syshub-Registerkarte → der Read-Pfad:** sobald das Inventar gedumpt
   ist, die `0x3f03xxxx`-Adressen gegen das Syshub-TLB-Layout
   (`0x03230000`, 62 Einträge) kreuzreferenzieren — der Routing-Zustand der
   Brücke, lesbar durch die Tür, die der A53 selbst öffnet.

## 8. DAS EINZEILEN-MODELL

> Wir haben nicht länger an die Wand geklopft. Der A53 öffnet uns seine eigenen
> Notizbücher — wir mussten nur seine Sprache lernen (`echo_a` = wie viele
> Zeilen gelesen werden sollen).
