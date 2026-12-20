# SONY-SCHLÜSSEL / XTS — STATUS (die Schlüsselgeschichte auf einer Seite)
**Datum:** 2026-11-17 · **Firmware:** 13.60 Retail · **Für:** die Teamfrage „Was ist mit den Sony-Schlüsseln passiert?“

---

## 1. DIE DIREKTE ANTWORT

**Die XTS-Schlüssel befinden sich in keinem Speicher, den wir erfasst haben — zweimal nachgewiesen.** Umfassende Scans (768 KB SRAM + alle 238 MB DRAM-Dumps, AES-128 UND AES-256, beide Byte-Reihenfolgen, vollständige Prüfung der Schlüsselplan-Beziehungen) ergaben **keine Schlüsselpläne**. Die Schlüssel liegen in den **Hardware-KMB-Slots** (Key Material Blocks) des ZCN-Krypto-Engines und lassen sich nicht durch Speicherzugriffe extrahieren. Auch im ruhenden Zustand zeigt der A53-Speicher sie nicht.

**ABER der XTS-ENTSCHLÜSSELUNGSPFAD gehört uns bereits — wir müssen den Schlüssel nicht stehlen.**

## 2. WAS WIR DEKODIERT HABEN (der XTS-Mechanismus)

| Element | Adresse | Zugriffsschranke |
|---|---|---|
| `a53io_decrypt_block_submit` (Typ `0x21` = XTS) | `0xffffffff8089ac30` | **Kernel-intern, aus Ring 0 aufrufbar, KEINE Owner-Prüfungen** (auditiert: 81 Referenzen) |
| Warten/Abschluss | `0xffffffff8089e1a0` | ebenso |
| XTS-Index anfordern / freigeben | `0xffffffff80da3920` / `0x805e65e0`/`0x805e6a20` | ebenso |
| XTS-Deskriptor | `{tag 0x0C, key_index, start_idx}` (16 B) | Submit-seitige Prüfung `(*p & 0x7B) == 8` ist erfüllt |
| Regulärer Referenzablauf | `ppfs_a53io_decrypt_test` `0xffffffff80da3be0` | entspricht dem Ablauf unseres Payloads |

Vollständiges Dokument: `A53IO_DECRYPT_STAGE3_13.60_EN.md` (FR/FA-Versionen sind vorhanden).

**Folge — die Konsole IST das Entschlüsselungsorakel:** Das gepatchte System entschlüsselt XTS-Blöcke bei Bedarf für uns (Route B im FPKG-Dokument). Mit Kernel-Lese-/Schreibzugriff können wir `ppfs_a53io_decrypt_test` hooken (der Puffer mit der entschlüsselten Ausgabe läuft dort durch) und die Puffer abgreifen, während das System das Spiel liest. Ein Schlüssel ist nicht nötig.

## 3. WO DIE SCHLÜSSEL TATSÄCHLICH LIEGEN (ZCN-Engine)

Die ZCN-Krypto-Engine (MMIO-Basis `0x022E0000`, 19 virtuelle Queues) führt Folgendes aus:
**AES-XTS (Festplattenverschlüsselung) + SHA-256 (Integrität — trotz „SHA-3“ in den Quellnamen, Befund S-18) + CMAC + ZLIB**, versorgt durch IDMA-/ODMA-Engines.

- **Schlüsselspeicher = Hardware-KMB-Slots** (Key Material Blocks). Die Slot-Schnittstelle ist in der Firmware vorhanden (DWARF-bestätigte Klasse `A53::ZCN::*`); Speicherlesevorgänge zeigen kein Schlüsselmaterial — diese Slots sind die Designantwort auf genau unsere Scans.
- Die hochentropischen Bereiche in unseren Dumps (60 MB `pagetable2nd`, 2,7 MB `mmprivate`, 320 KB `mmdriverparam`) sind **AES-ähnlicher Ciphertext oder bereinigte Daten** — KEINE Schlüsselspeicher (bestätigt: keine Schlüsselpläne, keine Keystream-Wiederverwendung, kein Kurzschlüssel-XOR-Muster).

## 4. WEGE ZU DEN SCHLÜSSELN (nach Priorität)

1. **Das Orakel (kein Schlüssel nötig)** — `a53io_decrypt_run` (XTS anfordern → submit → warten → freigeben) kann aus jedem Payload aufgerufen werden. Bei einem neu verschlüsselten Fake-Paket ist die Frage, welchen `key_index` das System akzeptiert — das ist der Selektor im PFS-Node-Feld `+0x474`. **Das ist die PS5-FPKG-spezifische Unbekannte, keine Schlüssel-Extraktion.**
2. **S-15 + S-17 (Kanal zu den Schlüssel-Slots)** — **Bit 26 des ZCN-Befehls überschreibt das PASID-Feld** (wichtiger Befund): Befehle mit Kernel-PASID erreichen die Krypto-Pipeline. In Verbindung mit der **KMB-Aufzählung** (Fehler bei unzulässigem Zugriff sind wiederherstellbar → Slot-für-Slot-Abfrage) eröffnet dies einen **Chosen-Plaintext-Kanal zu den Schlüssel-Slots**: Man kann abfragen, was jeder KMB-Slot entschlüsselt, ohne dass der Schlüsselplan jemals im Speicher vorliegen muss.
   Vollständiges Dokument: `A53_SECURITY_FINDINGS_EN.md`, S-15/S-17.
3. **Mitschnitt während der Nutzung** — Falls die Firmware für jeden Vorgang einen Schlüsselplan auf Stack/Heap erzeugt, könnte ein schneller SDBGP-Dump des SRAM-Fensters des Krypto-Treibers während einer A53IO-Entschlüsselungsschleife ihn vorübergehend erfassen. Ein Payload-Slot, geringer Aufwand. (Unsere Dumps waren Ruhezustands-Snapshots — genau diesen Zustand haben wir noch nicht erfasst.)
4. **Nicht praktikabel:** Keyfind im Speicher (zweimal bestätigtes negatives Ergebnis), Entropieanalyse (keine Schlüssel in den Blobs), Dump des G6-Ciphertexts (für den x86-Pfad im Ruhezustand verschlüsselt).

## 5. BEDEUTUNG FÜR DAS FPKG-ZIEL

- **Wir brauchten nie die Konsolenschlüssel** — das System muss UNSERE Schlüssel akzeptieren (neu verschlüsseltes Fake-Paket) oder über das Orakel entschlüsseln (Route B).
- Da der XTS-Mechanismus keine Owner-Schranke hat, ist **Stufe 3 der Entschlüsselungskette vollständig freigeschaltet**; offen sind die Knoten 1/2 (Paketvalidierung / Annahme der DevPFS-Metadaten) und Knoten 5 (SELF-Start).
- Der Schlüssel-Slot-Kanal (S-15/S-17) ist für den PC-Emulationszweig relevant (Titel-Schlüssel aus einem entschlüsselten Dump extrahieren) — nachrangig gegenüber dem nativen FPKG-Ziel.

## 6. DOKUMENTÜBERSICHT (wo die Themen stehen)

| Thema | Dokument |
|---|---|
| XTS-Entschlüsselungsmechanismus (Stufe 3, Signaturen, Ablauf) | `A53IO_DECRYPT_STAGE3_13.60_EN.md` |
| Negative Schlüsselscans + Identität der Speicherbereiche | `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` §2, §6 |
| ZCN-Architektur + KMB-Speicher | dasselbe Dokument §8 + `A53_ZCN_CRYPTO_ENGINE_EN.md` |
| PASID-Umgehung S-15, KMB-Aufzählung S-17, SHA-256 S-18 | `A53_SECURITY_FINDINGS_EN.md` |
| Orakel-Route im FPKG-Plan (Route B) | `PS5_FPKG_CRITICAL_PATH_13.60_EN.md` §3 |
| Geprüfte und verworfene Schlüsselpfade | `A53_PROVEN_TOOLKIT_BASE_EN.md` §6 |
