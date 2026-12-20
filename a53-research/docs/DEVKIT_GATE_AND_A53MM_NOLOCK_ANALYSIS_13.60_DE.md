# Analyse der DevKit-Sperre und A53MM-Sperre — Firmware 13.60 (kernel_13.60.elf)

## Zusammenfassung

Dieser Bericht erweitert die frühere Analyse der PPR/PFS- und A53-Kernelpfade. Er beantwortet die Frage zum Payload-Entwurf: *„Was muss gepatcht werden, damit die Pfade ohne Sperre funktionieren?“* Eine statische Prüfung des geladenen `kernel_13.60.elf` (Ghidra-Projekt `secret`, über GhydraMCP-API 3000) ergibt:

1. Die DevKit-Sperre bei `0xffffffff80d178d0` prüft einen Selektor mit zwei Vergleichen. Ein 2-Byte-Patch lässt sie immer true zurückgeben.
2. Der MP4-Buffer-ioctl-Zweig (`0x8014410d`) in `mp4_ioctl_dispatch` hängt nur von dieser Sperre und einem Bereichsvalidator ab. Der A53MM-Owner-Zustand wird nicht berührt.
3. Die A53IO-Aufgabenpfade (XTS-Entschlüsselung Typ `0x21`, Kraken-Dekomprimierung Typ `0x28`) prüfen an keiner Stelle der Enqueue-/Submit-/Wait-Kette den A53MM-Privilegien-Owner.
4. Das A53MM-Privilegien-Owner-Global (`DAT_ffffffff83c88638`) wird vom A53MM-Kontextwiederherstellungspfad geschrieben, nicht von einem ioctl. Die „Lock“-Funktion verlangt, dass der Aufrufer bereits Owner ist; sie entsperrt nichts.
5. Daher lautet die minimale Konfiguration ohne Sperre: ein 2-Byte-Codepatch (die Sperre) plus ein Dword-Datenschreibzugriff (das Owner-Global). Ein Patch innerhalb von `a53mm_lock_region_with_pid` ist nicht erforderlich.

## Umfang und Methode

Alle Befunde stammen aus dem offenen Ghidra-Projekt mit `kernel_13.60.elf` (x86:LE:64, Image-Basis `0xffffffff80200000`). Decompilierungen und Disassemblierungen wurden über die GhydraMCP-Bridge abgerufen (v3.0.0-rc.1, HTTP-API 3000 auf Port 8193). Adresskonvention der rohen Team-Dumps: `file offset = VA - 0xffffffff80200000`. Es wurden keine dynamischen Tests durchgeführt.

## 1. Die DevKit-Sperre (`0xffffffff80d178d0`)

Die frühere Decompilierung dieser Funktion stellte sie irreführend als `return 0` dar. Die Disassemblierung auf Instruktionsebene ist maßgeblich:

```
ffffffff80d178d0  55                 PUSH     RBP
ffffffff80d178d1  48 89 E5           MOV      RBP, RSP
ffffffff80d178d4  8B 0D 92 CB DD 00  MOV      ECX, dword ptr [0xffffffff81af446c]   ; hardware-type selector
ffffffff80d178da  B8 01 00 00 00     MOV      EAX, 1
ffffffff80d178df  83 F9 03           CMP      ECX, 3                                ; 3 = DevKit
ffffffff80d178e2  74 0E               JZ       0xffffffff80d178f2                    ; return 1
ffffffff80d178e4  8B 0D 82 CB DD 00  MOV      ECX, dword ptr [0xffffffff81af446c]
ffffffff80d178ea  31 C0              XOR      EAX, EAX
ffffffff80d178ec  83 F9 04           CMP      ECX, 4                                ; 4 = DevKit Intdev
ffffffff80d178ef  0F 94 C0           SETZ     AL                                    ; 1 only if selector==4
ffffffff80d178f2  5D                 POP      RBP
ffffffff80d178f3  C3                 RET
```

Wirksame Semantik: `return (sel == 3) || (sel == 4)`. CEX Retail (Selektor 1) passiert beide Vergleiche und gibt 0 zurück.

Dasselbe Selektor-Global wird von einer Familie kleiner Schwesterprädikate etwa bei `0xffffffff80d17900`–`0xffffffff80d179a0` gelesen (`sel == 3`, `sel == 4`, `sel == 5` usw.) sowie von `FUN_ffffffff80d16b20`, einem bitmaskengesteuerten Bereichsvalidator für Modulbereiche (5 Lesezugriffe).

### Patch der Sperre

| | VA | Datei-Offset | Originalbytes | Patchbytes | Wirkung |
|---|---|---|---|---|---|
| Minimal | `0xffffffff80d178df` | `0xB178DF` | `83 F9 03` | `EB 10` | Unbedingter `JMP` zu `POP RBP`; Funktion gibt immer 1 zurück |

Eine gleichwertige Alternative: `SETZ AL` bei `0xffffffff80d178ef` (`0F 94 C0`) durch `MOV AL,1` (`B0 01`) ersetzen.

Die Sperre hat im Kernel ungefähr 100 Aufrufstellen (Entwicklungsmodus-Prädikate in MP4-, A53MM- und SBL-Modulen); ein einzelner Patchpunkt hat daher große Hebelwirkung.

## 2. MP4-ioctl-Dispatch (`mp4_ioctl_dispatch`, Einstieg `0xffffffff80e42430`)

Der Zweig `0x8014410d` (Skalar nur bei `0xffffffff80e425d8` innerhalb dieser Funktion gefunden) verlangt:

- ioctl-Argumentlänge `0x14` (`*param_3 == 0x14`),
- einen nicht-NULL Buffer-Zeiger bei Argument-Offset +16 (`piVar4[4]`),
- einen nicht-nullwertigen Rückgabewert der DevKit-Sperre,
- einen true-Rückgabewert des Validators `FUN_ffffffff802b86b0(...)` (siehe Vorbehalte).

Bei Erfolg werden Ring-/Basis-/Größenfelder gespeichert und das Completion-Objekt signalisiert (`FUN_ffffffff806fa9b0`). **Kein A53MM-Aufruf, kein Owner-Lesezugriff, nirgends eine Sperre in diesem Dispatch.** Die TMR-Sperre und der SysMail-Pfad werden von diesem Zweig nicht berührt.

## 3. Modell des A53MM-Privilegien-Owners

### Owner-Global

`DAT_ffffffff83c88638` ist die PID des „aktuellen Owners“ des A53MM-Privilegienzustands (`a53mm_context.current_owner`, Quelldatei `sys/mp4/x86/kernel/modules/a53mm/a53mm.c`).

- **Schreibzugriffe** (aus 81 Referenzen): `a53mm_module_load` (`0xffffffff80a2f9f7`), `FUN_ffffffff80a30220` (`0xffffffff80a30604`), `FUN_ffffffff80a33610` (`0xffffffff80a33834`), `a53mm_restore_context_locked` (`0xffffffff80a33cdc`), `FUN_ffffffff80a33da0` (`0xffffffff80a340c8`).
- `a53mm_restore_context_locked` (`0xffffffff80a33da0`, Diagnoseausgaben `@@@ a53mm_restore_context_locked @@@`, `A53MM_STATE_SWAPPING_IN`) setzt `DAT_ffffffff83c88638 = *(int *)(*(long *)(proc + 8) + 0xbc)` — der Owner wird also zur PID des Prozesses, dessen A53MM-Kontext gerade eingetauscht wird. Dies ist ein Prozesslebenszykluspfad, kein ioctl.

### `a53mm_lock_region_with_pid` (`0xffffffff80837680`)

Korrigierte Semantik (der Plan im früheren Bericht hatte dies umgekehrt):

1. Verlangt 16-KiB-Seitenausrichtung von `addr`/`size` (`& 0x3fff == 0`), andernfalls `EINVAL`.
2. Verlangt, dass die PID des Aufrufers bereits `DAT_ffffffff83c88638` entspricht:

```
ffffffff80837753  44 39 3D DE 0E 45 03  CMP  dword ptr [0xffffffff83c88638], R15D
ffffffff8083775a  75 3E                 JNZ  0xffffffff8083779a        ; "pid is not current owner" -> EINVAL
```

3. Sucht den Prozess, lehnt ab, wenn `proc + 0x3150` (`priv_on_exit_done`) nicht null ist, validiert den VA-Bereich gegen die VM-Grenzen des Prozesses und ruft dann die interne Mapper-Sperre auf (`FUN_ffffffff80837900`).

**Fazit: Ohne vorherige Ownership ist die Funktion wirkungslos.** Ein unveränderter Aufruf mit der PID des Payloads gibt `EINVAL` zurück. Um die Ownership-Prüfung zu umgehen, ohne das Owner-Global anzufassen, kann das `JNZ` bei `0xffffffff8083775a` (Datei-Offset `0x63775A`) durch `90 90` ersetzt werden.

### A53MMSYS-ioctl-Dispatcher (`a53mmsys_ioctl_dispatch`)

Zweige, die das Owner-Global lesen und durchsetzen (`DAT_ffffffff83c88638 == curpid`, andernfalls Fehler `0x23`):

| Befehl | Wirkung |
|---|---|
| `0xc008b509` | Mapper-Aussetzung/Fortsetzung für Owner umschalten |
| `0xc010b50b` | 0x200-Byte-Mapper-Snapshot-Copyout (Owner-gesperrt) |
| `0xc018b508` | PA-Übersetzung für Owner (verwendet Budgetfelder `m_gameBudgetPA_2M`) |
| `0xc020b501` | Wrapper für Bereichssperre/-freigabe → `a53mm_lock_region_with_pid` / `a53mm_unlock_region_with_pid` |

Andere Befehle (`0xc004b50c` Owner lesen, `0xc018b506`/`0xc018b507`/`0xc020b506`/`0xc020b50a`/`0xc028b502`/`0xc028b505`/`0xc070b503`) sind Status-/Metadaten-/Administrationspfade ohne Owner-Vergleich.

## 4. A53IO-Aufgabenpfade erfordern keine Sperre

Die Querverweisprüfung von `DAT_ffffffff83c88638` zeigt **null Referenzen** aus dem A53IO-Modul (`a53io_enqueue_async_request` bei `0xffffffff807c0670`, `a53io_wait_completion` bei `0xffffffff807c0080`, `a53io_decrypt_block_submit` bei `0xffffffff8089ac30`, `a53io_decompress_kblocks` bei `0xffffffff8089b2e0`). Entschlüsselungs- (`0x21`) und Kraken- (`0x28`) Submit-Ketten können daher ohne A53MM-Ownership angesteuert werden.

## 5. SysMail `0x19` — nicht anfassen

`sceSblMp4SetDvmSdpControl2` (`0xffffffff80e43340`) erstellt eine 16-Byte-Nachricht mit Selektor `0x19`, sendet sie über `FUN_ffffffff807b44a0` (SecReg/SysMail, Transport 2) und löscht anschließend den Buffer. Ein NOP dieses Aufrufs riskiert eine Abweichung des PSP-seitigen Zustands (möglicher Panic). Empfehlung bleibt: unverändert lassen.

## 6. Minimale Konfiguration ohne Sperre

| # | Aktion | VA | Datei-Offset | Bytes |
|---|---|---|---|---|
| 1 | Sperre → immer true | `0xffffffff80d178df` | `0xB178DF` | `83 F9 03` → `EB 10` |
| 2 | Owner-Global → Payload-PID | `0xffffffff83c88638` | `0x1C88638` | Dword-Schreibzugriff (Daten, kein Code) |

### Chirurgische Alternative nur für `0x8014410d` (kein Sperren-Patch, null Seiteneffekte)

Der Validator `FUN_ffffffff802b86b0` wurde aufgelöst (siehe §7): Der Funktionskörper besteht im ausgelieferten Image 13.60 **aus INT3-Padding** (gegen das rohe ELF bei Datei-Offset `0xB86B0` verifiziert, kein Ghidra-Importartefakt). Der `CALL` aus `mp4_ioctl_dispatch` zeigt daher auf INT3 — der Pfad `0x8014410d` ist im Auslieferungszustand auf jedem Hardwaretyp toter Code. Der chirurgische Patch ersetzt drei Instruktionen in `mp4_ioctl_dispatch` und lässt die gemeinsame Sperre unangetastet:

| # | Instruktion | VA | Datei-Offset | Original | Patch | Wirkung |
|---|---|---|---|---|---|---|
| 1 | Sperren-Ergebnis `JZ EINVAL` | `0xffffffff80e42613` | `0xC42613` | `0F 84 B3 01 00 00` | `90` ×6 | Sperrenergebnis ignoriert |
| 2 | `CALL` Validator | `0xffffffff80e42624` | `0xC42624` | `E8 87 60 47 FF` | `90` ×5 | INT3-Aufruf entfernt (zwingend — siehe §7) |
| 3 | Validator-Ergebnis `JZ EINVAL` | `0xffffffff80e4262b` | `0xC4262B` | `0F 84 9B 01 00 00` | `90` ×6 | veraltetes `AL` ist nicht mehr fatal (`EAX` wird bei `0xffffffff80e42631` neu geladen) |

Mit nur diesen drei NOPs ist der Zweig `0x8014410d` vollständig entsperrt, **ohne** die gemeinsame DevKit-Sperre zu patchen und **ohne** einen A53MM-Owner-Schreibzugriff. Der Owner-Schreibzugriff (Aktion #2 in der Haupttabelle) ist nur erforderlich, wenn der Payload zusätzlich A53MMSYS-Mapper-ioctls ansteuert.

### `mp4_device_open`-Sperre (`0xffffffff80e428a0`)

`mp4_dispatch_log.txt` (Objdump des Partners) machte einen vierten Patchpunkt vor dem Dispatcher sichtbar: den Geräteöffnungspfad. Ablauf:

```
0xffffffff80e428b8  call FUN_ffffffff80819080     ; cred/priv check (rcx+0x140)
0xffffffff80e428c2  je   fail (return 1)
0xffffffff80e428ca  call FUN_ffffffff807f2cc0     ; kernel debug-flags check (0x8102 / 0xA202)
0xffffffff80e428cf  je   0xffffffff80e4290e       ; debug enabled -> skip all HW gates
0xffffffff80e428d3  call FUN_ffffffff807f3050
0xffffffff80e428d8  jne  fail
0xffffffff80e428dc  call FUN_ffffffff807f30c0
0xffffffff80e428e5  call FUN_ffffffff80d17920     ; sel == 4
0xffffffff80e428ee  call mp4_ioctl_8014410d_gate  ; sel == 3 || 4
0xffffffff80e428f7  call FUN_ffffffff80d178b0     ; sel == 2 (third HW type)
0xffffffff80e42900  call FUN_ffffffff80cdc9a0(0x7d)  ; priv check
0xffffffff80e4290e  <success: set softc 0x850 = 1, byte 0x4e1 = 1, return 0>
```

Semantik der verifizierten Sperren: `FUN_ffffffff80d178b0` = `return (sel == 2)`; `FUN_ffffffff807f2cc0` = Debug-Flags-Prüfung gegen `0xffffffff81c6c068` (`== 0x8102 || == 0xA202`). Auf Retail weist jede HW-Sperre ab.

Patch (1 Byte): `0xffffffff80e428cf`, Datei-Offset `0xC428CF`: `74 3B` → `EB 3B` — immer den Pfad „Debug aktiviert“ nehmen; damit Credential-Prüfung, alle drei Hardware-Sperren und die Priv-Prüfung überspringen. Originalbytes in `mp4_dispatch_log.txt` verifiziert; in `src/main.c` enthalten (`apply_nolock_patches`, Wiederherstellung unterstützt).

Optional: Owner-Prüfung innerhalb `a53mm_lock_region_with_pid` umgehen (`0xffffffff8083775a`, `75 3E` → `90 90`), falls der Payload einen Codepatch statt eines Datenschreibzugriffs bevorzugt. Beachten: Der Datenschreibzugriff wird beim A53MM-Kontextwechsel heraus wieder überschrieben; bei lang laufender Mapper-Arbeit `a53mm_restore_context_locked` hooken oder das Global nach jedem Wechsel erneut schreiben.

### Was NICHT gepatcht werden soll

| Ziel | Grund |
|---|---|
| `sceSblMp4SetDvmSdpControl2` / SysMail-Selektor `0x19` (`0xffffffff80e43340`) | Abweichung des PSP-seitigen Zustands; möglicher Panic |
| TMR-Hardware-Schnittstelle | x86-seitige Schreibsperre seit 5.00; der alte `pwn_mp4`-Ansatz ist nicht mehr praktikabel |
| Pfad `JNZ` der Sperre selbst | Überflüssig — Patch `EB 10` erzwingt bereits Rückgabewert 1 |

## 7. Offene Punkte / Vorbehalte

- `FUN_ffffffff802b86b0` (Validator zwischen Sperre und Ring-Einrichtung im Zweig `0x8014410d`) — **aufgelöst**: Die Adresse enthält im geladenen Image nur `0xCC`-Bytes; das rohe ELF bei Datei-Offset `0xB86B0` bestätigt dies (Mapping mit `a53mm_lock_region_with_pid` bei `0x637680` gegengeprüft, stimmt exakt mit Ghidra überein). Die Funktion wurde aus dem 13.60-Build entfernt, ihre Aufrufstelle blieb bestehen. Folge: Der ausgelieferte Pfad `0x8014410d` ist tot; der Validator-`CALL` muss für die Funktion des Zweigs durch NOPs ersetzt werden (chirurgische Patch-Tabelle in §6).
- `FUN_ffffffff8085a970` ist `build_g6metadata_pkg`: ein dünner Wrapper, der über den DevPFS-Vnode-Op das Vnode-ioctl `0x2048bd01` (`APR_BUILD_G6METADATA`) ausführt und den 0x80-Byte-Deskriptor füllt. Plan B („die ioctls selbst senden“) erfordert daher zwei Aufrufe über den DevPFS-Vnode: Erstellen (`0x2048bd01`), dann an A53 übermitteln (`0x2080b068`).
- Der Patch „immer Erfolg“ für `DEVPFS_A53IOC_BUILDMETADATA` (`0x2080b068`) lässt im vorgetäuschten Erfolgsfall den 0x80-Byte-Ausgabebuffer uninitialisiert; nachgelagerter Code liest diese Ausgabefelder (`local_b0`, Größen `local_b8`/`local_a8`/`local_98` in `devpfs_bind_packages`). Vor der Auslieferung dieses Pfads prüfen.
- Der Vorbehalt aus dem früheren Bericht gilt weiterhin: Die Ergebnisse von `devpfs_bind_packages` (Bind-Aufrufe `FUN_ffffffff8089c230`/`FUN_ffffffff8089c5f0`) sind vom ioctl-Zweig getrennt.

## Wichtige Adressen

| Objekt | VA | Datei-Offset* |
|---|---|---|
| DevKit-Sperre | `0xffffffff80d178d0` | `0xB178D0` |
| Patchpunkt der Sperre (`CMP ECX,3`) | `0xffffffff80d178df` | `0xB178DF` |
| Hardwaretyp-Selektor | `0xffffffff81af446c` | `0x1AF446C` |
| MP4-ioctl-Dispatch | `0xffffffff80e42430` | `0xC42430` |
| Skalar `0x8014410d` | `0xffffffff80e425d8` | `0xC425D8` |
| A53MM-Owner-Global | `0xffffffff83c88638` | `0x1C88638` |
| Owner-Schreibzugriff (Kontextwiederherstellung) | `0xffffffff80a33da0` / Schreiben bei `0xffffffff80a340c8` | `0x833DA0` / `0x8340C8` |
| Owner-CMP in lock_region | `0xffffffff80837753` | `0x637753` |
| Owner-JNZ-Patchpunkt | `0xffffffff8083775a` | `0x63775A` |
| `a53mmsys_ioctl_dispatch` | `0xffffffff80a35640` (ungefährer Einstieg) | — |
| `sceSblMp4SetDvmSdpControl2` | `0xffffffff80e43340` | `0xC43340` |
| `a53io_decrypt_block_submit` | `0xffffffff8089ac30` | `0x69AC30` |
| `a53io_enqueue_async_request` | `0xffffffff807c0670` | `0x5C0670` |
| `a53io_wait_completion` | `0xffffffff807c0080` | `0x5C0080` |

\* Datei-Offset = VA − `0xffffffff80200000`.

## Grenzen der Beleglage

- Nur statische Analyse; keine Laufzeitverifikation, keine Payload-Ausführung, kein Zugriff auf geschützten Speicher.
- `FUN_ffffffff802b86b0` bleibt ungeklärt (fehlerhafte Funktionsgrenzen in Ghidra).
- Die Schwesterprädikate des DevKit (`0xffffffff80d17900`-Familie) werden durch die empfohlene Konfiguration nicht gepatcht; andere Sperren im Kernel weisen CEX weiterhin ab. Der 2-Byte-Patch beschränkt sich auf den Zweig `0x8014410d` von `mp4_ioctl_dispatch` sowie die ungefähr 100 generischen Aufrufstellen, die lediglich „is devkit“ als true benötigen.
