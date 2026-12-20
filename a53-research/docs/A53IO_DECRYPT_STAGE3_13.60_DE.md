# A53IO-XTS-Entschlüsselung (Stufe 3) — Firmware 13.60

Begleitdokument zu `DEVKIT_GATE_AND_A53MM_NOLOCK_ANALYSIS_13.60_EN.md`. Beschreibt den vom Payload nach dem Patch-Satz verwendeten A53IO-Kryptografiepfad. Alle Offsets wurden statisch im Ghidra-Projekt `secret` / `kernel_13.60.elf` verifiziert.

## Zentrale Erkenntnis

`a53io_decrypt_block_submit` ist **kernelintern und aus Ring 0 aufrufbar** — die Anfrage 0x21 überschreitet nie eine User-ABI. Der Payload ruft die Funktion direkt auf; eine Anfrage-Struktur muss nicht erstellt werden (die Funktion erstellt sie selbst, verwendet Bounce-Buffer, reiht die Anfrage ein und gibt ein Handle zurück). Auf diesem Pfad gibt es **keine Privilegien- oder Owner-Prüfungen** (über alle 81 Referenzen auf das a53mm-Owner-Global geprüft).

## Aufrufziele aus Ring 0 (VA − `0xffffffff80200000`)

| Helper | VA | Datei-Offset | Hinweise |
|---|---|---|---|
| `a53io_decrypt_block_submit` | `0xffffffff8089ac30` | `0x69AC30` | Übermittelt Anfrage, gibt Handle zurück |
| wait/completion | `0xffffffff8089e1a0` | `0x69E1A0` | Gibt Statuscode + Payload-Wert zurück |
| XTS-Index anfordern | `0xffffffff80da3920` | `0xBA3920` | Aufrufer übergibt das Feld `+0x474` des PFS-Knotens als Selektor |
| XTS-Index freigeben (1) | `0xffffffff805e65e0` | `0x3E65E0` | `release(1, index & 0xFFFF)` |
| XTS-Index freigeben (2) | `0xffffffff805e6a20` | `0x3E6A20` | `release2(index & 0xFFFF, 2)` |

## Signaturen

```c
int a53io_decrypt_block_submit(u64 src, u64 size, u64 dst,
                               struct a53io_xts_desc *desc,
                               u64 keydesc, u32 param6, u32 *out_handle);

int a53io_wait(u32 handle, u16 *out_sc, u32 *out_val);   /* wrapper over 0x69E1A0 */

int a53io_get_xts_index(u32 sel, u32 *out_index);
int a53io_put_xts_index(u32 index);                      /* two-step release */
```

## XTS-Deskriptor (16 Byte, vom regulären Aufrufer auf dem Stack erstellt)

```c
struct a53io_xts_desc {
    uint32_t tag;        /* 0x0C — passes submit-side check (*p & 0x7B) == 8 */
    uint32_t key_index;  /* from acquire helper */
    uint64_t start_idx;  /* block start index */
};
```

Validierung auf der Submit-Seite (aus `a53io_decrypt_block_submit`): Das vom Deskriptorargument referenzierte Dword muss `(*p & 0x7F) == 5 || (*p & 0x7B) == 8` erfüllen; Tag `0x0C` erfüllt die zweite Bedingung (`0x0C & 0x7B == 8`).

## Einschränkungen und Verhalten

- `src`/`dst` sollten an 16 KiB ausgerichtet sein. Sind sie nicht ausgerichtet **und** ist `size < 0x10001`, verwendet die Funktion transparent Bounce-Buffer aus dem A53IO-Pool (`FUN_ffffffff807bc0c0` alloc, `FUN_ffffffff807bc1b0` free) und kopiert vor Abschluss zurück.
- Größen ≥ `0x10001` mit nicht ausgerichteten Adressen werden abgelehnt (`EINVAL`).
- `keydesc` (Rohschlüsselmodus): Zeiger auf `{u32 flags; (pad); u64 key_ptr}`. Die obersten zwei Bits `0b01` bedeuten 8 Byte Schlüssel-Staging, andernfalls 32 Byte (`FUN_ffffffff807bc3b0`). `0` = Schlüssel stammt aus der XTS-Indextabelle.
- Anfrage-Header (intern aufgebaut): Typ `0x21`, Payload-Zeiger, Slot-ID, PID des Prozesses des aufrufenden Threads, curthread, cred-Zeiger. Payload-Bereich (nur als Referenz, nicht manuell erstellen): `+0x60` src_pa, `+0x68` size, `+0x70` dst_pa, `+0x78` desc ptr, `+0x80` keydesc ptr, `+0x88/+0x90` ursprüngliche Bounce-Adressen.

## Payload-Ablauf (entspricht `ppfs_a53io_decrypt_test`, `0xffffffff80da3be0`)

```
1. key_index = a53io_get_xts_index(sel, &key_index)
2. desc = { tag: 0x0C, key_index, start_idx }
3. rc = a53io_decrypt_block_submit(src, size, dst, &desc, 0, 0, &handle)
4. rc = a53io_wait(handle, &sc, &val)          /* sc == 0 -> success */
5. a53io_put_xts_index(key_index)              /* always, even on failure */
```

In `src/main.c` implementiert als: `a53io_get_xts_index`, `a53io_decrypt_block`, `a53io_wait`, `a53io_put_xts_index` und der kombinierte Aufruf `a53io_decrypt_run(src, size, dst, sel, start_idx, &sc, &val)`.

## Vollständige Kette (Stufen 1→3)

```
kernel patches (4 sites, src/main.c apply_nolock_patches)
  → mp4_device_open patched path (device opens on any HW type)
  → DevPFS: 0x2048bd01 build → 0x2080b068 push (run_devpfs_stage)
  → a53io_decrypt_run (type 0x21) — no a53mm owner, no gate, no lock
```

## Grenzen der Beleglage

- Nur statische Analyse; Verhalten auf Hardware bleibt bis zum ersten Lauf unverifiziert.
- `param6` wurde im einzigen geprüften Aufrufpunkt als `0` beobachtet; seine Bedeutung ist unbestätigt.
- Das Verhalten bei Erschöpfung des Bounce-Pools bei gleichzeitigen Übermittlungen wurde nicht geprüft.
