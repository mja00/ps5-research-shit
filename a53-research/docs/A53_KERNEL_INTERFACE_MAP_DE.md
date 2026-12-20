# Schnittstellenkarte zwischen A53-Sicherheitsprozessor und FreeBSD-Kernel

**Erstellt:** 2026-11-17
**Firmware:** PS5-Systemsoftware 13.60 (Retail)
**Umfang:** Alle kernel-seitigen Mechanismen, die mit dem ARM-Cortex-A53-Sicherheits-Coprozessor (MP4) kommunizieren, ihn steuern oder zugänglich machen

---

## Inhaltsverzeichnis

1. [Architekturüberblick](#1-architekturüberblick)
2. [Kernel-Geräteknoten](#2-kernel-geräteknoten)
3. [Der SDBGP/DECI5S-Debug-Transport](#3-der-sdbgpdeci5s-debug-transport)
4. [Die a53mm-IOMMU-Mapper-Schnittstelle](#4-die-a53mm-iommu-mapper-schnittstelle)
5. [Syshub-/Secure-Mail-Kernelfunktionen](#5-syshubsecure-mail-kernelfunktionen)
6. [Hypervisor-TMR-Durchsetzungsebene](#6-hypervisor-tmr-durchsetzungsebene)
7. [AUTHID-Autorisierungsmodell](#7-authid-autorisierungsmodell)
8. [Die softc-Treiberstruktur (mp4sc)](#8-die-softc-treiberstruktur-mp4sc)
9. [Globaler Kernelzustand: a53mm_context](#9-globaler-kernelzustand-a53mm_context)
10. [ZCN-BAR2-Register-Doorbell](#10-zcn-bar2-register-doorbell)
11. [Physische Adressbereiche und dmap](#11-physische-adressbereiche-und-dmap)
12. [Kernel-Offsetindex (13.60)](#12-kernel-offsetindex-1360)
13. [Datenflussdiagramme](#13-datenflussdiagramme)
14. [Querverweise: Kernelfunktionen → A53-Firmware-Handler](#14-querverweise-kernelfunktionen--a53-firmware-handler)
15. [Sicherheitsrelevante Beobachtungen](#15-sicherheitsrelevante-beobachtungen)

---

## 1. Architekturüberblick

Die PS5 enthält einen ARM-Cortex-A53-Coprozessor (Sony-Bezeichnung **MP4**), der auf EL3 (der höchsten ARM-Berechtigungsstufe) läuft. Er verwaltet die IOMMU-Seitentabellen der GPU und den NVMe-Flashcontroller. Der x86-FreeBSD-Kernel kommuniziert über zwei unabhängige Kanäle mit ihm:

```
x86-FreeBSD-Kernel
  │
  ├── [Kanal A] SDBGP/DECI5S-Debug-Transport
  │     • Gerät: /dev/mp4/dump
  │     • Protokoll: DECI5S-Paketframing + SDBGP-Befehlsschicht
  │     • Auslöser: ZCN-BAR2-Register-Doorbell (0xf6000..0xf9000)
  │     • Befehle: READ_MEMORY, GET_CONF, GET_MSGBUF, GET_SYSHUB_TLB,
  │                 ADDRESS_TRANSLATION, WRITE_MEMORY (nur bei ausreichenden Belegen)
  │     • Richtung: x86 → A53-Anfrage → A53 → x86-Antwort (synchron)
  │
  └── [Kanal B] a53mm-Mapper-/Indirektaufruf-Schnittstelle
        • Gerät: /dev/a53mm
        • Protokoll: Kernel-ioctl → gemeinsam genutzter Ringpuffer → A53-Befehlsring
        • Auslöser: Kernel-Funktion call_indirect (ioctl 0xC030AC03)
        • Befehle: IOMMU map/unmap/remap, fence, DVM TLBI
        • Richtung: x86 → A53-Befehlsring → Verarbeitung durch A53 → Abfrage des Abschlusses
```

Beide Kanäle erfordern eine AUTHID-Autorisierung (die A53 prüft die Berechtigung des öffnenden Prozesses), und beide werden durch den Hardware-Selektor des Kernels (Devkit-/Retail-Modus-Umschalter) gesteuert.

---

## 2. Kernel-Geräteknoten

### 2.1 `/dev/mp4/dump` — Debug-/Diagnosekanal

| Eigenschaft | Wert |
|---|---|
| Öffnungssperre | AUTHID-Prüfung des ucred des öffnenden Prozesses (erfordert SYSCORE: `0x4800000000000007`) |
| Leseverhalten | Gibt den zuletzt veröffentlichten Coredump-Datenstrom zurück (SDBGP-Antwortpuffer) |
| Exklusives Öffnen | Ja — `revoke()` entfernt veraltete Halter |
| kqueue-Unterstützung | EVFILT_READ wird ausgelöst, wenn die A53 eine Antwort veröffentlicht |
| Verwendete ioctls | `IOCTL_START` (0x800C410B), `IOCTL_FINISH` (0x8008410F), `IOCTL_ALTER_STATE` (0x40184115) |

**Ablauf:**

```
1. auth_scope_begin()          — ucred-AUTHID auf SYSCORE umstellen
2. revoke("/dev/mp4/dump")     — vorherigen Halter entfernen
3. open("/dev/mp4/dump", O_RDONLY)
4. kqueue() + EVFILT_READ      — asynchrone Benachrichtigung einrichten
5. ioctl(IOCTL_START)          — Sitzung beginnen (12-Byte-Kontext)
6. wait_for_device_event()     — auf Sitzungs-ACK der A53 warten
7. ioctl(IOCTL_ALTER_STATE)    — Zustandsautomaten überführen
8. kernel_copyout(mp4sc)       — softc-Schnappschuss erstellen, um Mailbox-Slots zu finden
9. ... (Befehle ausführen, siehe Abschnitt 3) ...
10. ioctl(IOCTL_FINISH)        — Sitzung beenden (8-Byte-Kontext)
11. close(fd)
12. auth_scope_end()           — ursprüngliche AUTHID wiederherstellen
```

### 2.2 `/dev/a53mm` — IOMMU-Mapper-Kanal

| Eigenschaft | Wert |
|---|---|
| Öffnungssperre | Hardware-Selektor muss im Devkit-Modus stehen (selector = 3 oder 4) |
| Exklusives Öffnen | Ja — Sperre für genau einen Öffner bei a53mm_context+0x790 |
| Zustandsautomat | a53mm_context.state bei +0x118 |
| Prozessverfolgung | Verkettete Liste bei a53mm_context+0x120 (Einträge: `{next, obj}`, obj+0xBC = pid) |

**Wichtige ioctls:**

| ioctl | Code | Funktion |
|---|---|---|
| `give_direct_mem_to_mapper` | `0xC030AC02` | Ordnet vom Host verwalteten physischen Speicher für DMA-Zugriffe der A53 zu |
| `call_indirect` (submit) | `0xC030AC03` | Übermittelt einen Befehlsbuffer an den Eingangsring der A53 |
| `poll_completion` | `0xC004AC0D` | Prüft, ob die A53 einen übermittelten Befehl abgeschlossen hat |

**Sicherheitsinvariante:** Der Kernel verwaltet eine PID-spezifische Kontextliste. `give_dmem` und `call_indirect` prüfen vor der Ausführung, ob für die PID des Aufrufers ein Kontext existiert — ein fehlender Kontext würde einen Kernel-Panic auslösen.

---

## 3. Der SDBGP/DECI5S-Debug-Transport

Dies ist die Protokollschicht, die von allen `/dev/mp4/dump`-Befehlen verwendet wird. Der Kernel erstellt Pakete in einem gemeinsam genutzten DMA-Puffer und signalisiert der A53 über die ZCN-BAR2-Doorbell.

### 3.1 Paketstruktur

```
┌──────────────────────────────────────────────────────────┐
│ deci5s_hdr (40 bytes)                                    │
│   magic       = 0x73354450 ("PD5s")                     │
│   self_size   = 40                                       │
│   packet_size = Gesamtlänge des Pakets                   │
│   src         = 0x80FF0180 (DECI5S_SRC_KERNEL)           │
│   dst         = 0x80FF0201 (DECI5S_DST_MP4)              │
│   protocol_id = 0x20000201 (DECI5S_PROTO_SDBGP)          │
│   timestamp   = 0 (unbenutzt)                            │
├──────────────────────────────────────────────────────────┤
│ deci5s_cmd_hdr (24 bytes, an obigen Header angehängt)    │
│   dcmp        = 0x18                                     │
│   code        = packet_size - 40                         │
│   sequence_no = hochzählender Zähler (aus mp4sc+0x160)   │
│   attr        = 1                                        │
│   num_commands = Anzahl nachfolgender SDBGP-Befehle      │
├──────────────────────────────────────────────────────────┤
│ sdbgp_command[0] (variable Größe)                        │
│   self_size, total_size, type, command_no                │
│   ... befehlsspezifische Nutzdaten ...                    │
├──────────────────────────────────────────────────────────┤
│ sdbgp_command[1] (variable Größe)                        │
│   ...                                                     │
└──────────────────────────────────────────────────────────┘
```

### 3.2 SDBGP-Befehlstypen

| Befehl | Typcode | Anfrage | Antwort | Beschreibung |
|---|---|---|---|---|
| GET_CONF | `0x01010010` | (leer) | Konfigurationsblob | Präambel — wird immer vor READ gesendet; jeder Aufruf erzeugt eine Zeile im seriellen A53-Protokoll |
| READ_MEMORY | `0x01040021` | mem_arg{access,addr,size} | mem_result + Daten | Liest den physischen Adressraum der A53. Fenster: `[0, 0xC0000)` = 768 KiB SRAM |
| WRITE_MEMORY | `0x0104xxxx` | mem_arg + Daten | mem_result | Schreiben in den A53-Adressraum (nur bei ausreichenden Belegen; command_no aus Scan der Spezifikationstabelle) |
| GET_MSGBUF | `0x01190201` | (2 u32-Argumente, ignoriert) | NUL-terminierter Text | Liest den EL3-Seriell-Bootprotokollring (bei PA 0xEC000000, Kapazität 0xF0000) |
| GET_SYSHUB_TLB | `0x01200111` | `{start, count}` als 2 u64 | 0x20-Byte-TLB-Einträge | Liest die Syshub-TLB-Einträge der A53 (G6↔PA-Übersetzungstabelle) |
| ADDRESS_TRANSLATION | `0x01200011` | VA (u64) | 4× PAR_EL1 (u64) | Bittet die A53, eine virtuelle Adresse über ihre eigene EL0-/EL1-/EL3-MMU zu übersetzen |

**Antwortmuster:** Antworttyp = `(request_type & 0x00FFFFFF) | 0x02000000`. Beispiel: `0x01040021` → `0x02040021`.

### 3.3 Kodierung des Speicherzugriffs

Das Feld `access_and_type` in `deci5s_mem_arg`:

```
Bits [31:8]  = Speichertyp (Adressraum-Auswahl)
Bits [7:0]   = Kodierung der Zugriffsgröße (abgeleitet aus Adress- | Längenausrichtung)
```

| Speichertyp | Bedeutung | Beobachtung |
|---|---|---|
| `0x020100` | PA_TO_EL3 (physisch → A53-EL3-Ansicht) | Standard für SRAM-Lesezugriffe |
| `0x020000` | (alternativer physischer Adressraum) | In vom Kernel akzeptierten Antworten beobachtet |
| `0x020200` | (alternativer physischer Adressraum) | In vom Kernel akzeptierten Antworten beobachtet |
| `0x400000` | (nicht dokumentierter Adressraum) | In vom Kernel akzeptierten Antworten beobachtet |
| `0x430000` | (nicht dokumentierter Adressraum) | In vom Kernel akzeptierten Antworten beobachtet |

**Kodierung der Zugriffsgröße** (aus der Ausrichtung von Adresse | Länge):

| Bedingung | Kodierung |
|---|---|
| `(addr \| len) & 1` | `0x01` (Byte) |
| `(addr \| len) & 2` | `0x03` (Halbwort) |
| `(addr \| len) & 4` | `0x04` (Wort) |
| `(addr \| len) & 8` | `0x05` (Doppelwort) |
| sonst | `0x06` (auf Quadwort ausgerichtet) |

---

## 4. Die a53mm-IOMMU-Mapper-Schnittstelle

Das Gerät `/dev/a53mm` bietet direkten Zugriff auf den IOMMU-Befehlsring der A53. Dies ist die Produktionsschnittstelle, die der GPU-Treiber zur Verwaltung virtueller-zu-physischen Adressübersetzungen verwendet.

### 4.1 give_direct_mem_to_mapper (ioctl 0xC030AC02)

Ordnet vom Host verwalteten physischen Speicher im Adressraum der A53 für DMA zu:

```
Eingabe:  6 × u64-Slots
  slot[0] = PID (muss nichtnegativ sein)
  slot[1] = Host-VA (muss < 0x5000000000 sein)
  slot[2] = Größe (auf 2 MiB ausgerichtet, 0 = wird als 2 MiB behandelt)
  slot[3] = Ausrichtungsbedingung (auf 2 MiB ausgerichtet)
  slot[4] = Flags (0 oder 1)
  slot[5] = Benutzerzeiger auf ein 8-Byte-Ergebnis

Ausgabe: 8-Byte-Zuordnungsoffset (für die A53 sichtbare Adresse des gemeinsam genutzten Bereichs)
```

### 4.2 call_indirect / submit (ioctl 0xC030AC03)

Übermittelt einen Befehlsbuffer an den Eingangsring der A53:

```
Eingabe:  6 × u64-Slots
  in[0] = Controllerindex (0..5 für die 6-Kanal-Pipeline)
  in[1] = Adresse des zugeordneten Buffers (aus dem Ergebnis von give_dmem)
  in[2] = Bufferlänge in Bytes
  in[3] = Zeiger auf den 8-Byte-Abschluss-Ergebnisbereich
  in[4] = Zeiger auf eine u32-Handle-Ausgabe
  in[5] = Tag

Der Buffer enthält Wörter des A53-Befehlsrings:
  0xC084 = fence (unbedenklicher No-op)
  Andere Opcodes = IOMMU map/unmap/remap (siehe Abschnitt 14)
```

### 4.3 poll_completion (ioctl 0xC004AC0D)

```
Eingabe:  u32-Handle (aus submit)
Ausgabe: schreibt in den bei submit angegebenen Abschlussbereich
```

Der Kernel beobachtet einen 8-Byte-Abschluss: `{u32 status, u32 info}`. Eine Änderung gegenüber dem anfänglichen `0xCCCCCCCC`-Sentinel zeigt an, dass die A53 den Befehl verarbeitet hat.

---

## 5. Syshub-/Secure-Mail-Kernelfunktionen

Diese Funktionen operieren an der Grenze zwischen Kernel, Hypervisor und A53:

| Kernelfunktion | Image-Offset | Selektor | Beschreibung |
|---|---|---|---|
| `sceSblMp4SyshubSetTlbs` | `0xE42F70` | `0x16` | Schreibt Syshub-TLB-Einträge (0x20-Byte-Einträge). Konfiguriert die G6↔PA-Adressübersetzung. |
| `sceSblMp4SyshubDumpTlbs` | `0xE430E0` | `0x17` | Liest Syshub-TLB-Einträge (0x18-Byte-Einträge). Wird pro Coredump-Zyklus 4× aufgerufen. |
| `sceSblMp4SetDvmSdpControl2` | `0xE43340` | `0x19` | Schreibt das DVM-/SDP-Steuerregister. Dies ist die IOMMU-Kohärenzkonfiguration. |
| WAC-Binärloader | `0xE430D0` | ID `0x3D` | Lädt WAC-Binärblobs (Write-Access Control?). |
| `sceSblServiceSysMailSend` | `0x5B44A0` | — | Allgemeines Secure-Mail-Senden: `(service, msg, len, reply, &rlen, flags)`. |
| AMM-WAC-Informationsdump | `0xC31530` | — | Gibt den Zustand auf Loader-Seite von AMM-WAC aus. BAR2-Basis = zcn_bar2 (zur Laufzeit verifiziert). |

**Wichtige Beobachtung:** `sceSblMp4SetDvmSdpControl2` (Selektor 0x19) schreibt das DVM-/SDP-Steuerregister, das das IOMMU-Kohärenzverhalten bestimmt. Die dekompilierte A53-Firmware zeigt, dass der DVM-/SDP-Steuerwert eine deterministische Funktion `f(AUTHID)` ist — der x86-Kernel konfiguriert ihn über den Selektor, und die A53 verwendet die in softc+0x4B8 gespeicherte AUTHID als Schlüssel für die Abfrage.

---

## 6. Hypervisor-TMR-Schnittstelle (Belegumfang)

Der Kernel verfügt über eine VMMCALL-Schnittstelle und TMR-bezogene Zustands-Slots. Dies belegt, dass TMR-Operationen existieren; es belegt **nicht**, dass TMR die Ursache der beobachteten Lesezugriffe mit ausschließlich `0xFF` von Kandidatenadressen mit A53-/G6-Werten ist.

### 6.1 VMMCALL-Schnittstelle

| Dienst | EAX | Beschreibung |
|---|---|---|
| TMR-Operationen | `0x14` | Schutz des Trusted Memory Region verwalten |

Der Kernel übergibt TMR-Strukturen über Folgendes an den Hypervisor:

```c
// kernel_offsets_1360.h
KOFF_VMMCALL_DISPATCH = 0xE26F10  // mov rcx,rsi; mov eax,0x14; mov ebx,edi; vmmcall
```

### 6.2 TMR-Zustands-Slots

| Slot | Selektor | Offset | Layout |
|---|---|---|---|
| TMR-Slot 0x1E | restore | `0x2C193C0` | `{..., u64 ptr @ +0x10, u64 len @ +0x18}` |
| TMR-Slot 0x1F | unmap | `0x2C193D8` | `{..., u64 ptr @ +0x10, u64 len @ +0x18}` |

Der Wrapper `hv_restore_pt_tmr` bei `0x647220` und die TMR-Abfragefunktion bei `0xEC5A50` verwalten diese Strukturen.

**Auswirkung auf A53-Zugriffe:** ungeklärt. Beim gemessenen Lauf mit 13.60 hatten ausgewählte niedrige Kandidaten-PAs vorhandene Identity-dmap-Einträge, lieferten aber ausschließlich `0xFF`, während ein anderer numerischer Kandidat mit hoher PA gemischte Bytes zurückgab. Die aufgezeichnete TMR-Tabelle enthielt die getesteten niedrigen G6-Wert-Adressen nicht. Aus diesen Beobachtungen lässt sich der gelesene Inhalt weder TMR, EPT, dem Fabric noch einer bestimmten Backing-Region zuordnen. Siehe `DMAP_FINDINGS_REPORT_EN.md`, `TEST_LOG_13.60_EN.md` §S5.3/§S6 und das Ledger der dualen Speicherkarte.

---

## 7. AUTHID-Autorisierungsmodell

AUTHID ist die zentrale Autorisierungsberechtigung für alle Interaktionen mit der A53. Es handelt sich um einen 64-Bit-Wert, der in der FreeBSD-Struktur `ucred` gespeichert und sowohl von den Kernel-Gerätetreibern als auch von der A53-Firmware geprüft wird.

### 7.1 Kernel-seitige AUTHID-Verwaltung

```c
// Aus a53_kernel_lib.c — das AUTHID-Austauschmuster
static void auth_scope_begin(struct auth_scope *scope) {
    pid_t pid = getpid();
    scope->previous_auth_id = kernel_get_ucred_authid(pid);
    kernel_set_ucred_authid(pid, SYSCORE_AUTH_ID);  // 0x4800000000000007
    scope->active = 1;
}
```

Der Kernel speichert die AUTHID bei `ucred+0xBC` in der Prozess-Berechtigungsstruktur. Die Funktionen `kernel_get_ucred_authid()` und `kernel_set_ucred_authid()` im ps5-payload-sdk bearbeiten dieses Feld.

### 7.2 AUTHID-Prüfung auf der A53-Firmwareseite

Beim Öffnen von `/dev/mp4/dump` erfasst der Kernel die AUTHID des öffnenden Prozesses und speichert sie in der softc-Treiberstruktur. Die A53-Firmware verwendet diese AUTHID anschließend für alle Autorisierungsentscheidungen:

```
Geräteöffnung  →  Kernel kopiert ucred+0xBC → softc+0x4B8
                 Kernel kopiert Bitmap pro Kanal → softc+0x4B0

A53-Firmware liest softc+0x4B8 für:
  • MMC: authid_gate_cmd_dispatch (0x04C02458) — steuert IOMMU map/unmap
  • IOC: IOC_authidGatedFlashDispatch (0x04C19124) — steuert Flash-Lese-/Schreibzugriffe
  • IOC: IOC_executePipelineLoop (0x04C19254) — Pipeline-seitige Prüfung

Muster der Autorisierungsprüfung (aus MMC und IOC dekompiliert):
  bitmap = *(uint64_t *)(softc + 0x4B0) & 0x3FFFFFF;
  authid = *(uint64_t *)(softc + 0x4B8);
  if ((bitmap >> channel) & 1) == 0) → ablehnen
```

### 7.3 Bekannte AUTHID-Werte

| AUTHID | Zweck | Quelle |
|---|---|---|
| `0x4800000000000007` | SYSCORE — vollständiger Zugriff auf `/dev/mp4/dump` | Statische Kernelanalyse + Laufzeitverifizierung |
| (pro Prozess) | Produktions-AUTHID des öffnenden Prozesses | Aus ucred zum Zeitpunkt der Geräteöffnung |

### 7.4 IOC-Fähigkeitsflags (im IOC-Pfad bei softc+0x4B8)

| Flag | Bedeutung |
|---|---|
| `0x1000` | Berechtigung zum Lesen des Flashs |
| `0x2000` | Berechtigung zum Schreiben auf den Flash |

---

## 8. Die softc-Treiberstruktur (mp4sc)

Die Struktur `mp4sc` ist die gerätespezifische softc des Kernels für den MP4-Treiber. Sie wird im Kernelspeicher angelegt und enthält den Mailbox-Zustand, Befehlsbuffer und Autorisierungskontext.

### 8.1 Speicherort

Wird durch Durchlaufen der Geräteliste des Kernel-Busses gefunden:

```
bus_data_devices (image + 0x2D58228)
  → verkettete Liste über dev+0x18
  → dev+0x58 = nameunit-Zeiger → "mp40" (0x3034706D)
  → dev+0x88 = mp4sc-Zeiger
```

### 8.2 Wichtige Offsets

| Offset | Typ | Feld | Beschreibung |
|---|---|---|---|
| `+0x18` | u64 | Ressourcenliste | Zeiger auf BAR-Ressourcenarray |
| `+0x18 → +0x10` | u64 | zcn_bar2 | PCIe-BAR2-Basis für den Zugriff auf ZCN-Register |
| `+0x160` | u32 | Sequenznummer | Hochzählender SDBGP-Anfragezähler |
| `+0x164` | u32 | Coredump-Befehl | Wird zum Auslösen von MP4_COREDUMP_CMD (0x20303000) geschrieben |
| `+0x4A8` | u32 | Bitmap ausgeführter Befehle | 11-Bit-Feld (Maske 0x7FF) |
| `+0x4B0` | u64 | Berechtigungsbitmap für Kanäle | 26-Bit-Maske — Zugriffssperre je Kanal für A53-Firmware |
| `+0x4B8` | u64 | AUTHID / Fähigkeit | MMC: AUTHID aus ucred; IOC: Fähigkeitsflags (0x1000/0x2000) |
| `+0x4D0` | u64 | Bitmap aktiver Kanäle | Verfolgt Kanäle mit ausstehender Arbeit |
| `+0x4D8` | u64 | NVMe-Abschlusszustand | Wird von IOC_processNvmCompletions verwendet |
| `+0x4EC` | u32 | Physische Basis der NVMe-CQ | Physische Basis der NVMe-Completion-Queue |
| `+0x4FC` | u64 | Konfigurationsparameter | Wird an den IOC-Ausführungskontext übergeben |

### 8.3 Ermittlung der Mailbox-Slots

Die Funktion `initialize_mailbox()` ermittelt das SDBGP-Mailbox-Layout in mp4sc durch Musterabgleich:

```
1. /dev/mp4/dump öffnen, Sitzung mit IOCTL_START beginnen
2. Auf Geräteereignis warten (A53 bestätigt die Sitzung)
3. kernel_copyout(mp4sc, snapshot, 0x1000)  — 4-KiB-Schnappschuss
4. Nach dem Flagmuster 0x212 suchen (Markierung „Sitzung aktiv")
5. Rückwärts gehen, um das Zustandsautomatenfeld zu finden (Phase 3, 7 oder 0xF)
6. Vorwärts gehen, um den Buffer-Slot zu finden (Kernel-VA-Muster: oberste Bytes 0xFFFFFF,
   untere 20 Bits null = Seitenausrichtung)
7. Ableiten:
     buffer_slot = mp4sc + offset_of_buffer_va
     iommu_slot  = buffer_slot - 8   (IOMMU-Adresse für A53-DMA)
     size_slot   = buffer_slot - 16  (Bufferkapazität)
```

### 8.4 Sicherheitsbeobachtung

Die softc-Struktur liegt im gewöhnlichen Kernelspeicher und ist nicht durch Integritätsmechanismen geschützt (kein HMAC, kein Hardware-Seal). Mit Kernel-Lese-/Schreibzugriff lässt sich jedes Feld ändern — einschließlich AUTHID und Berechtigungsbitmap. Dies ist Fund **S-10** im Sicherheitsbericht.

---

## 9. Globaler Kernelzustand: a53mm_context

Das Modul `a53mm` verwaltet globalen Zustand für die IOMMU-Mapper-Schnittstelle:

| Offset relativ zur Image-Basis | Feld | Größe | Beschreibung |
|---|---|---|---|
| `0x3A88318` | a53mm_context | 0x9A0 | Vollständige Kontextstruktur (wird beim Laden des Moduls mit memset initialisiert) |
| `0x3A88340` | Mutex | — | „a53mm state mtx“ |
| `0x3A88350` | modify_priv_td | 8 | Thread-Deskriptor für Privilegienänderung |
| `0x3A88430` | Zustandsautomat | 8 | Aktueller Zustand (0 = Leerlauf, ungleich null = aktiv) |
| `0x3A88438` | Kopf der Kontextliste | 8 | Verkettete Liste der PID-Kontexte (`{next, obj}`, obj+0xBC = pid) |
| `0x3A88638` | current_owner | 4 | PID des aktuellen Besitzers, -1 = frei |
| `0x3A884D8` | Basis des indirekten IRS | 8 | Zustand des indirekten Eingangsrings je Controller |
| `0x3A88AA8` | Sperre für einen Öffner | — | Verhindert gleichzeitiges Öffnen von /dev/a53mm |
| `0x3A88B68` | Geöffnet-Flag | 4 | 1 = Gerät wird gehalten |
| `0x3A88440` | PTE-Ringzustand | — | Ring der IOMMU-Seitentabelleneinträge |

---

## 10. ZCN-BAR2-Register-Doorbell

Das ZCN-PCIe-Gerät (Zeroize/Crypto/NVMe) stellt BAR2-gemappte Register bereit, die als Hardware-Doorbell für die Kommunikation mit der A53 dienen.

### 10.1 Ermittlung von BAR2

```
mp4sc + 0x18 → Ressourcenliste → Ressource + 0x10 → zcn_bar2
```

### 10.2 Doorbell-Sequenz

Um die A53 zur Verarbeitung eines SDBGP-Befehlsbuffers aufzufordern:

```c
// 1. IOMMU-Adresse des Buffers schreiben (in obere/untere Hälfte aufgeteilt)
kernel_write32(zcn_bar2 + 0xf7000, (uint32_t)(iommu >> 32));  // obere IOMMU-Adresse
kernel_write32(zcn_bar2 + 0xf8000, (uint32_t)iommu);          // untere IOMMU-Adresse

// 2. Buffergröße schreiben
kernel_write32(zcn_bar2 + 0xf9000, (uint32_t)raw_size);       // Bufferkapazität

// 3. Sequenznummer und Befehl in mp4sc schreiben
kernel_write32(mp4sc + 0x160, request_sequence);               // Sequenzzähler
kernel_write32(mp4sc + 0x164, MP4_COREDUMP_CMD);               // 0x20303000

// 4. Doorbell auslösen
kernel_write32(zcn_bar2 + 0xf6000, MP4_COREDUMP_CMD);         // löst A53 aus
```

Die A53-Firmware liest die IOMMU-Adresse aus diesen Registern, übersetzt sie über ihren Syshub-TLB, um den physischen Buffer zu finden, verarbeitet die SDBGP-Befehle und schreibt die Antwort in denselben Buffer. Der Kernel kopiert anschließend die Antwort mit `kernel_copyout()`.

### 10.3 Registerkarte

| BAR2-Offset | Richtung | Zweck |
|---|---|---|
| `0xF6000` | Schreiben | Doorbell-Auslöser (Befehlswert) |
| `0xF7000` | Schreiben | IOMMU-Bufferadresse [63:32] |
| `0xF8000` | Schreiben | IOMMU-Bufferadresse [31:0] |
| `0xF9000` | Schreiben | Bufferkapazität in Bytes |

---

## 11. Physische Adressbereiche und dmap

Der x86-Kernel und der A53-Prozessor verwenden unterschiedliche physische Adressräume. Ihre Zuordnung zu verstehen, ist für die Interpretation von Dump-Daten entscheidend.

### 11.1 Tabelle der Adressbereiche

| Bereich | Beispielbereich | Verwendet von | Hinweise |
|---|---|---|---|
| x86-Host-PA | `0x0` — beobachtete Werte bis `0x900000000` | x86-MMU, DMA | Umfasst niedrige RAM- und hohe Kandidatenbereiche; den erfassten physmap und dmap-Belege pro Start prüfen |
| x86-Kernel-VA | `0xFFFFFFFF80200000`+ | Kerneltext/-daten | image_base = kdata_base - 0xCC0000 |
| x86-dmap-VA | pro Start randomisiert | Direkte physische Abbildung | gemessene Basis = `pml4_VA - cr3`; die statische Adresse `0xFFFFF80000000000` nicht als erfasste Laufzeitbasis verwenden |
| A53 G6 | `0x88000000`+ | Durch Syshub-TLB abgebildet | Syshub übersetzt A53-Zugriffe; die allgemeine Formel G6→Host-PA ist mit diesem Belegsatz nicht festgestellt |
| A53-CPU-VA | `0x04C00000` (SRAM) | Ausführung von A53-EL3-Code | Durch interne A53-MMU abgebildet |
| IOMMU-VA | pro Prozess | Virtuelle GPU-Adressen | Die A53 verwaltet die Seitentabellen |

### 11.2 Wichtige physische Adressbereiche

| PA-Bereich | Inhalt | Von x86 zugänglich? |
|---|---|---|
| `0x1C000000` | A53-`privdram`-Anker | Abgebildet; beim gemessenen Start gab `kernel_copyout()` Nicht-Null-Daten zurück |
| `0x88100000` | Niedrige Kandidatenadresse mit G6-/LMA-Wert | Im gemessenen x86-dmap vorhanden; Lesezugriff ergab ausschließlich `0xFF` |
| `0x88400000` | Niedrige Kandidatenadresse mit Controller-/G6-Wert | Im gemessenen x86-dmap vorhanden; Lesezugriff ergab ausschließlich `0xFF` |
| `0x800000000` | Numerischer Kandidat ×16 der Referenz-LMA `0x80000000` | 64-KiB-Lesezugriff ergab gemischte Bytes; Beziehung zur A53-Firmware ist unverifiziert |
| `0x884200000`–`0x884900000` | Hohe Kandidaten-PAs für `a53-ctrl-*`-Erfassungen | Erfassungen enthalten Allokationsdatensätze; Zuordnung zu A53-Controller-DRAM-Code ist ungeklärt |

**Interpretation:** Vorhandene Seitentabelleneinträge, Zugehörigkeit zu `physmap`/`phys_avail`, erfolgreiche x86-Lesezugriffe und A53-G6-Backing sind voneinander unabhängige Beobachtungen. Ein Lesezugriff mit ausschließlich `0xFF` beweist keinen fehlenden PTE, und ein Lesezugriff auf eine hohe PA mit anderen Bytes als `0xFF` beweist keinen A53-Alias. Die aktuelle Syshub-Tabelle in `workbench/a53_crossref.py` ist teilweise fest kodiert und ihre Funktion `map_g6_to_host_pa()` ist nicht implementiert; diesen Bericht nicht als validierte allgemeine Übersetzung verwenden.

### 11.3 dmap-Messung

Die Laufzeitbasis von dmap wird abgeleitet (nicht fest kodiert):

```c
dmap_base = pml4_VA - cr3
// wobei pml4_VA = vmspace+0x308, cr3 = vmspace+0x310
// vmspace über allproc-Durchlauf → proc+0x200 gefunden
```

Die Konstante `0xFFFFF80000000000` erscheint im Kerneltext, aber der tatsächliche Laufzeitwert kann abweichen (abhängig von KASLR).

---

## 12. Kernel-Offsetindex (13.60)

Alle Offsets beziehen sich auf die Laufzeit-Image-Basis (`kdata_base - 0xCC0000`, typischerweise `0xFFFFFFFF80200000`).

### 12.1 Code-Offsets

| Offset | Symbol | Tag | Beschreibung |
|---|---|---|---|
| `0x834340` | `a53mm_ioctl_dispatch` | RT | Haupt-ioctl-Handler von a53mm |
| `0x819AA0` | `a53mm_call_indirect_buffer` | RT | Übermittelt Befehl an den A53-Eingangsring |
| `0x8196B0` | `a53mm_give_direct_mem_to_mapper` | ST | Ordnet Host-Speicher für A53-DMA zu |
| `0xB95A20` | Anhängen an Eingangsring | ST | Reiht Befehl im A53-Ring ein |
| `0xD95890` | Übermitteln des Eingangsrings | ST | Löst die Verarbeitung des A53-Rings aus |
| `0xE42F70` | `sceSblMp4SyshubSetTlbs` | ST | Schreibt Syshub-TLB-Einträge (Selektor 0x16) |
| `0xE430E0` | `sceSblMp4SyshubDumpTlbs` | ST | Liest Syshub-TLB-Einträge (Selektor 0x17) |
| `0xE430D0` | WAC-Binärloader | ST | WAC-Blob-Loader (Index 1, ID 0x3D) |
| `0xE43340` | `sceSblMp4SetDvmSdpControl2` | ST | DVM-/SDP-Steuerung (Selektor 0x19) |
| `0x5B44A0` | `sceSblServiceSysMailSend` | ST | Allgemeines Secure-Mail-Senden |
| `0xE26F10` | VMMCALL-Dispatch | ST | `mov eax,0x14; vmmcall` TMR-Verwaltung |
| `0xEC5A50` | TMR-Abfragefunktion | ST | TMR-Zustand abfragen |
| `0x647220` | `hv_restore_pt_tmr`-Wrapper | ST | TMR-Seitentabellenzustand wiederherstellen |
| `0xC31530` | AMM-WAC-Informationsdump | ST | AMM-WAC-Loader-Diagnose |

### 12.2 Daten-Offsets

| Offset | Symbol | Tag | Beschreibung |
|---|---|---|---|
| `0x18F446C` | HW-Selektor | RT | Devkit-/Retail-Modus-Dword (gelesen und geschrieben) |
| `0xB178B0` | Sperre selector==2 | RT | Gibt (sel == 2) zurück |
| `0xB178D0` | Devkit-Sperre | RT | Gibt (sel == 3 \|\| sel == 4) zurück — sperrt a53mm-Indirektaufruf |
| `0x3A88318` | a53mm_context | RT | Globaler Zustand mit 0x9A0 Byte |
| `0x2C193C0` | TMR-Slot 0x1E | ST | TMR-Wiederherstellungszustand |
| `0x2C193D8` | TMR-Slot 0x1F | ST | TMR-Unmap-Zustand |
| `0x3BD8B80` | phys_avail[] | ST | Verfügbare physische Speicherbereichspaare |
| `0x3BC5310` | s4_preserved_physmap[] | ST | Erhaltene physische Karte für S4 |
| `0x3599E80` | allproc | ST | Kopf der Prozessliste |
| `0x2D58228` | bus_data_devices | RT | Verkettete Geräteliste des Busses |

### 12.3 Konstanten

| Name | Wert | Beschreibung |
|---|---|---|
| DMAP-Basis | `0xFFFFF80000000000` | Statische Konstante (Laufzeitwert kann abweichen) |
| SYSCORE_AUTH_ID | `0x4800000000000007` | AUTHID mit vollständigem A53-Debugzugriff |
| MP4_COREDUMP_CMD | `0x20303000` | Befehlswert zum Auslösen der A53-Doorbell |
| A53-SRAM-Fenster | `[0, 0xC0000)` = 768 KiB | Über SDBGP READ_MEMORY lesbar |

---

## 13. Datenflussdiagramme

### 13.1 SDBGP-Lesefluss (Kanal A)

```
x86-Userland                 x86-Kernel                   A53 (EL3)
     │                           │                           │
     │  open("/dev/mp4/dump")    │                           │
     │  mit SYSCORE AUTHID       │                           │
     │ ─────────────────────────>│                           │
     │                           │  IOCTL_START              │
     │                           │  (Sitzungs-Handshake)     │
     │                           │ ─────────────────────────>│
     │                           │  <── Sitzungs-ACK ────────│
     │                           │                           │
     │  DECI5S-Paket erstellen   │                           │
     │  im Kernelbuffer          │                           │
     │   • GET_CONF-Präambel     │                           │
     │   • READ_MEMORY-Befehl   │                           │
     │                           │                           │
     │  kernel_copyin(Paket      │                           │
     │    → gemeinsamer DMA-Buf.)│                           │
     │                           │                           │
     │  ZCN-BAR2-Doorbell schreiben:                         │
     │   0xF7000 = IOMMU hi     │                           │
     │   0xF8000 = IOMMU lo     │  ───── Doorbell ─────────>│
     │   0xF9000 = Größe        │                           │
     │   mp4sc+0x164 = 0x20303000                           │
     │   0xF6000 = 0x20303000   │                           │
     │                           │                           │
     │  kevent(EVFILT_READ)      │                           │
     │  ─── warten ──────────────│  A53 liest Buffer über    │
     │                           │  Syshub-TLB (G6→PA)       │
     │                           │  Verarbeitet SDBGP-Befehle│
     │                           │  Schreibt Antwort in Buf.│
     │                           │  <── Ereignismeldung ─────│
     │                           │                           │
     │  kernel_copyout(Buffer    │                           │
     │    → Antwort)             │                           │
     │  Antwort analysieren:     │                           │
     │   Magic, Sequenz prüfen,  │                           │
     │   mem_result-Eintrag finden,                           │
     │   Daten-Nutzlast auslesen │                           │
```

### 13.2 a53mm-Befehlsfluss (Kanal B)

```
x86-GPU-Treiber             x86-Kernel (a53mm)            A53 (EL3)
     │                           │                           │
     │  open("/dev/a53mm")      │  Devkit-Sperre prüfen    │
     │ ─────────────────────────>│  Ein-Öffner-Sperre       │
     │                           │  PID-Kontext erstellen  │
     │                           │                           │
     │  give_dmem(0xC030AC02)    │  Slots validieren        │
     │ ─────────────────────────>│  Host-PA für DMA zuordnen│
     │                           │  zugeordneten Offset    │
     │                           │  zurückgeben             │
     │                           │                           │
     │  Befehlsbuffer erstellen: │                           │
     │   [IOMMU map/unmap-Befehle]                          │
     │   [fence 0xC084]          │                           │
     │                           │                           │
     │  submit(0xC030AC03)       │  PID-Kontext prüfen     │
     │ ─────────────────────────>│  an Eingangsring anhängen│
     │                           │  A53 signalisieren       │
     │                           │  ──────────────────────> │
     │                           │                           │
     │                           │  A53 liest Eingangsring  │
     │                           │  authid_gate_cmd_dispatch│
     │                           │   prüft softc+0x4B0/4B8 │
     │                           │  Verarbeitet IOMMU-Befehle│
     │                           │  Schreibt Abschluss      │
     │                           │                           │
     │  poll(0xC004AC0D)         │                           │
     │ ─────────────────────────>│  Abschlussbereich prüfen│
     │  <── Abschlussstatus ─────│                           │
```

---

## 14. Querverweise: Kernelfunktionen → A53-Firmware-Handler

| Kernelfunktion | Kernel-Offset | A53-Firmware-Handler | A53-SRAM-Adresse | Subsystem |
|---|---|---|---|---|
| a53mm_ioctl_dispatch | `0x834340` | authid_gate_cmd_dispatch | `0x04C02458` | MMC-Autorisierung |
| a53mm_call_indirect (Eingangsring) | `0x819AA0` | MmPipelineApp_updateRings | `0x04C0397C` | MMC-Pipeline |
| sceSblMp4SyshubSetTlbs (sel 0x16) | `0xE42F70` | syshub_init_all (über TLB-Schreiben) | — | Syshub-Konfiguration |
| sceSblMp4SyshubDumpTlbs (sel 0x17) | `0xE430E0` | (Syshub-TLB-Lesehandler) | — | Syshub-Abfrage |
| sceSblMp4SetDvmSdpControl2 (sel 0x19) | `0xE43340` | MmPipelineApp_submitDvmTlbi | `0x04C113F8` | DVM-Kohärenz |
| /dev/mp4/dump read (SDBGP) | — | READ_MEMORY-Dispatcher | (Spezifikationstabelle) | Debug |
| /dev/mp4/dump read (GET_MSGBUF) | — | Handler für EL3-Bootprotokollring | — | Diagnose |
| /dev/mp4/dump read (ADDRESS_TRANSLATION) | — | Executor der MMU-AT-Instruktion | — | Debug |
| Coredump-Zyklus (4× DumpTlbs) | — | Syshub-TLB-Serialisierer | — | Diagnose |
| IOC-Flash-Befehle (über IOC-Pfad) | — | IOC_authidGatedFlashDispatch | `0x04C19124` | NVMe-Flash |
| IOC-Pipeline-Verarbeitung | — | IOC_executePipelineLoop | `0x04C19254` | IOC-Pipeline |

---

## 15. Sicherheitsrelevante Beobachtungen

### 15.1 Gemeinsam genutzter Autorisierungszustand ohne Integritätsschutz

Die softc-Struktur (mp4sc) enthält AUTHID und Berechtigungsbitmap im gewöhnlichen Kernelspeicher. Mit Kernel-Lese-/Schreibzugriff kann ein Angreifer:
- die aktuelle AUTHID und Berechtigungsbitmap lesen
- die AUTHID ändern, um erweiterte A53-Berechtigungen zu erhalten
- die Berechtigungsbitmap ändern, um zusätzliche Kanäle freizuschalten

Kein HMAC, Hardware-Seal oder Integritätscheck schützt diese Felder.

### 15.2 Umgehung der Devkit-Sperre

Der Hardware-Selektor bei `image+0x18F446C` steuert die Devkit-/Retail-Modus-Sperre. Wird dieses Dword von 2 (Retail) auf 3 oder 4 (Devkit) geändert, werden Folgendes ermöglicht:
- Öffnen von `/dev/a53mm` (IOMMU-Mapper-Schnittstelle)
- Übermitteln beliebiger Befehle an den Eingangsring der A53

Dazu ist Kernel-Schreibzugriff erforderlich, der Voraussetzung für alle Interaktionen mit der A53 ist.

### 15.3 AUTHID-Austauschmuster

Jede Interaktion mit der A53 beginnt damit, die AUTHID des Aufrufers auf SYSCORE (`0x4800000000000007`) umzustellen, die Operation auszuführen und die ursprüngliche AUTHID wiederherzustellen. Dieses Muster ist pro Operation atomar, aber nicht gesperrt — eine gleichzeitige Operation könnte eine unerwartete AUTHID beobachten.

### 15.4 Sicherheitsmodell mit zwei Kanälen

Die A53-Firmware setzt die Autorisierung auf **beiden** Kanälen unabhängig durch:
- Kanal A (SDBGP): Die A53 liest die AUTHID aus dem SDBGP-Sitzungskontext.
- Kanal B (a53mm): Die A53 liest AUTHID/Bitmap aus softc+0x4B0/0x4B8.

Beide verwenden dieselbe 26-Bit-Bitmapmaske (`& 0x3FFFFFF`) und dieselben softc-Offsets. Das deutet darauf hin, dass die A53-Firmware nicht zwischen den beiden Kernel-Schnittstellen unterscheidet — sie vertraut dem Autorisierungszustand in softc.

### 15.5 TMR als letzte Schutzmaßnahme

Selbst mit Kernel-Lese-/Schreibzugriff und Devkit-Modus bleibt die Ursache der Kandidaten-Lesezugriffe, die ausschließlich `0xFF` liefern, ungeklärt. Der Kernel stellt TMR-bezogenen Zustand bereit (Slots bei `0x2C193C0` / `0x2C193D8`), aber keine aktuellen Belege verbinden diese aktiven Slots mit den getesteten Bereichen mit G6-Werten. TMR nicht als nachgewiesene Sperre behandeln, solange kein Abgleich auf Bereichsebene und kein kontrollierter Lesevergleich vorliegen.

---

*Dieses Dokument gehört zur PS5-A53-Sicherheitsanalyse für die Einreichung eines Bug-Bounty-Berichts.*
*Alle Feststellungen stammen aus der Analyse vorhandener Dump-Daten — Exploit-Tools sind nicht enthalten.*
