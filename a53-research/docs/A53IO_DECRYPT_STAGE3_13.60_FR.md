# Déchiffrement XTS A53IO (Stage 3) — Firmware 13.60

Compagnon de `DEVKIT_GATE_AND_A53MM_NOLOCK_ANALYSIS_13.60_FR.md`. Documente le chemin
crypto A53IO utilisé par le payload après le jeu de patchs. Tous les offsets vérifiés
statiquement dans le projet Ghidra `secret` / `kernel_13.60.elf`.

## Finding clé

`a53io_decrypt_block_submit` est **interne au kernel et appelable en ring-0** — la
requête 0x21 ne traverse jamais une ABI user. Le payload l'appelle directement ; aucune
construction de struct de requête n'est nécessaire (la fonction la construit, fait les
bounce-buffers, enfile, et retourne un handle). Il y a **zéro check de privilege-owner**
sur ce chemin (audité sur les 81 références du global owner a53mm).

## Cibles d'appel ring-0 (VA — base `0xffffffff80200000`)

| Helper | VA | Offset fichier | Notes |
|---|---|---|---|
| `a53io_decrypt_block_submit` | `0xffffffff8089ac30` | `0x69AC30` | submit, retourne un handle |
| wait/complétion | `0xffffffff8089e1a0` | `0x69E1A0` | retourne un code de statut + la valeur payload |
| acquire de l'index XTS | `0xffffffff80da3920` | `0xBA3920` | l'appelant passe le champ `+0x474` du nœud PFS comme sélecteur |
| release de l'index XTS (1) | `0xffffffff805e65e0` | `0x3E65E0` | `release(1, index & 0xFFFF)` |
| release de l'index XTS (2) | `0xffffffff805e6a20` | `0x3E6A20` | `release2(index & 0xFFFF, 2)` |

## Signatures

```c
int a53io_decrypt_block_submit(u64 src, u64 size, u64 dst,
                               struct a53io_xts_desc *desc,
                               u64 keydesc, u32 param6, u32 *out_handle);

int a53io_wait(u32 handle, u16 *out_sc, u32 *out_val);   /* wrapper sur 0x69E1A0 */

int a53io_get_xts_index(u32 sel, u32 *out_index);
int a53io_put_xts_index(u32 index);                      /* release en deux étapes */
```

## Descripteur XTS (16 octets, construit sur la pile par l'appelant légitime)

```c
struct a53io_xts_desc {
    uint32_t tag;        /* 0x0C — passe le check côté submit (*p & 0x7B) == 8 */
    uint32_t key_index;  /* du helper acquire */
    uint64_t start_idx;  /* index de début de bloc */
};
```

Validation côté submit (depuis `a53io_decrypt_block_submit`) : le dword pointé par
l'argument descripteur doit satisfaire `(*p & 0x7F) == 5 || (*p & 0x7B) == 8` ; le tag
`0x0C` matche la deuxième condition (`0x0C & 0x7B == 8`).

## Contraintes et comportement

- `src`/`dst` devraient être alignés 16 KiB. Si non aligné **et** `size < 0x10001`, la
  fonction fait transparentement du bounce-buffer via le pool A53IO (alloc
  `FUN_ffffffff807bc0c0`, free `FUN_ffffffff807bc1b0`) et copie en retour avant la complétion.
- Tailles = `0x10001` avec des adresses non alignées = rejetées (`EINVAL`).
- `keydesc` (mode clé brute) : pointeur vers `{u32 flags; (pad); u64 key_ptr}`. Les deux
  bits hauts `0b01` → staging de clé 8 octets, sinon 32 octets (`FUN_ffffffff807bc3b0`).
  `0` = la clé vient de la table d'index XTS.
- En-tête de requête (construit en interne) : type `0x21`, pointeur payload, slot id,
  pid du process du thread appelant, curthread, pointeur cred. Zone payload
  (référence seulement, ne pas construire à la main) : `+0x60` src_pa, `+0x68` size,
  `+0x70` dst_pa, `+0x78` desc ptr, `+0x80` keydesc ptr, `+0x88/+0x90` les originaux du bounce.

## Flux du payload (miroir de `ppfs_a53io_decrypt_test`, `0xffffffff80da3be0`)

```
1. key_index = a53io_get_xts_index(sel, &key_index)
2. desc = { tag: 0x0C, key_index, start_idx }
3. rc = a53io_decrypt_block_submit(src, size, dst, &desc, 0, 0, &handle)
4. rc = a53io_wait(handle, &sc, &val)          /* sc == 0 -> succès */
5. a53io_put_xts_index(key_index)              /* toujours, même en cas d'échec */
```

Implémenté dans `src/main.c` comme : `a53io_get_xts_index`, `a53io_decrypt_block`,
`a53io_wait`, `a53io_put_xts_index`, et le combiné `a53io_decrypt_run(src, size, dst, sel, start_idx, &sc, &val)`.

## Chaîne complète (stages 1→3)

```
patchs kernel (4 sites, src/main.c apply_nolock_patches)
  → chemin mp4_device_open patché (le device s'ouvre sur tout type HW)
  → DevPFS : build 0x2048bd01 → push 0x2080b068 (run_devpfs_stage)
  → a53io_decrypt_run (type 0x21) — pas de owner a53mm, pas de gate, pas de lock
```

## Limites de preuve

- Analyse statique seulement ; le comportement sur hardware non vérifié jusqu'au premier run.
- `param6` observé à `0` sur le seul call site audité ; sémantique non confirmée.
- Comportement d'épuisement du bounce-pool sous des submitters concurrents non audité.
