# CAMPAGNE A53 — BASE DES OUTILS PROUVÉS
**Date :** 2026-11-17 · **FW :** 13.60 retail · **But :** LA référence clean de chaque outil/chemin PROUVÉ qui marche, par chemin d'attaque. À lire avant de construire quoi que ce soit de nouveau. Tout ce qui n'est pas prouvé est marqué `[U]`, tout ce qui est mort est en §6 (ne PAS retester).

---

## 1. LES CHEMINS PROUVÉS

### Chemin A — x86 → DRAM host (le chemin de lecture dmap) ✅ PROUVÉ
La primitive la plus forte qu'on ait. Lecture ring-0 kernel de toute RAM que le kernel mappe.

| Primitive | Où | Statut |
|---|---|---|
| `resolve_kernel_base()` | patch_engine.h | ✅ KASLR-safe, mesuré à chaque boot |
| `apply_nolock_patches()` | patch_engine.h | ✅ 4 sites, idempotent, check auto-revert |
| `kread(addr, buf, n)` / `kwrite` | patch_engine.h | ✅ RW kernel n'importe où |
| `measure_dmap_base(mypid, &pml4_pa)` | runners | ✅ `pm_pml4 - pm_cr3`, randomisé par boot |
| `walk_present(base, pml4_pa, va)` | runners | ✅ gate de sécurité MCE (obligatoire avant toute lecture dmap) |
| `kernel_copyout(base \| pa, buf, len)` | lib | ✅ **238 Mo prouvés** (run pt1) |

**PAs host prouvés lisibles (13.60, un boot) :**
| PA | Quoi | Statut |
|---|---|---|
| `0x1c000000` (4 Mo) | privdram = staging des MODULES kernel x86 | ✅ données non-nulles |
| `0x06800000` (8,3 Mo) | MMPrivate — anneau de compteurs live des contrôleurs | ✅ (0x200000-0x8080000 dumpé) |
| `0x0a200000` / `0x0ba00000` | admincmdbuf / MMTrcTail | ✅ petites valeurs live |
| `0x54000000` (64 Mo) | pool « pagetable » — 356 vraies pages PT + poison `0x12` | ✅ dump complet |
| `0x58000000` (192 Mo) | « pagetable2nd » — pages PT + **60 Mo de masse high-entropy** | ✅ dump complet |
| `0x7f800000` (64 Ko) | rings | ✅ descripteurs au repos |
| `0x47f200000` (320 Ko) | MMDriverParam — blob 100% high-entropy | ✅ |
| `0xfdd88000` (16 Ko) | iommummio — shadow des registres IOMMU | ✅ |
| **`0x800000000`** | vue x16 de la LMA A53 `0x80000000` | ✅ **LIVE** (4 Ko de zéros + 60 Ko high-entropy, 0 prologues) — contenu PAS du code en clair |

### Chemin B — x86 → SRAM A53 (transport debug SDBGP) ✅ PROUVÉ
| Primitive | Où | Statut |
|---|---|---|
| `a53_context_init()` / `a53_read_raw(ctx, off, dst, len)` | a53_kernel_lib.c | ✅ fenêtre `[0, 0xC0000)`, mem_type défaut `PA_TO_EL3` |
| boucle chunks 4 Ko → capture complète | runners | ✅ 768 Ko capturés ×3 (deux unités, cross-validées) |
| spec/table des commandes | SRAM `[0, 0x28000)` | ✅ structure décodée {sram_offset, cmd, handler} |
| `a53_write` (boucle vérif 16B) | lib | `[U]` rc=-1 propre au dernier run — encoding ou gate côté A53 |

### Chemin C — matrice mem_type (fenêtres du transport debug) ⚠️ PARTIEL
| mem_type | Ce qu'il a atteint | Statut |
|---|---|---|
| `0x020100` (PA_TO_EL3) | SRAM `[0,0xC0000)` seulement | ✅ prouvé |
| `0x020000` | lisible aux adresses basses ; **refusé à l'MMIO Syshub `0x03230000` et à la DRAM G6** | ⚠️ partiel |
| `0x020200` | même profil | ⚠️ partiel |
| types inconnus | **le levier** — l'enum complet vit dans les handlers `deci5s_sdbgp_context_*` symbolisés de la 1.00 | `[U]` prochain décodage |

### Chemin D — appels de fonctions kernel ring-0 ✅ DÉCODÉS, prêts à piloter
| Cible | VA (13.60) | Gate |
|---|---|---|
| Chaîne `a53io_decrypt_run` (XTS type `0x21`) | `a53io_decrypt_block_submit` `0xffffffff8089ac30` | **AUCUN check owner** — prouvé par l'audit 81-réfs |
| Décompression Kraken (type `0x28`) | `a53io_decompress_kblocks` `0xffffffff8089b2e0` | pas de check owner |
| `a53mm_give_direct_mem_to_mapper(pid,va,len,align,mode,out)` | `0xffffffff80a196b0` | anneau PTE + secure-mail "AmmGiveDmem" 0x51 |
| ioctl `0xC030AC02` sur /dev/a53mm | plage VA host → mapper A53 | « the host retains its VA and can access the same bytes directly » |
| ioctls a53mmsys | `0xC004B50C` owner, `0xC010B504` unmap, `0xC018B507` liste (rec 0x28 depuis MMPrivate), `0xC018B508` traduction PA A53↔host | gated owner là où noté |
| Stage DevPFS | build `0x2048bd01` → push `0x2080b068` (`run_devpfs_stage()`) | implémenté dans src/main.c |

### Chemin E — runners de payloads éprouvés (ce que chaque run a établi)
| Payload | Ce qu'il a prouvé | Fichiers |
|---|---|---|
| `dram2` / `dramdump` | matrice dmap ; gating phys_avail ; 19 ELFs de modules kernel x86 dans privdram | a53-*dmap.bin |
| `pt1` | dump de 238 Mo des allocations (le monde A53) | a53-pt-*.bin |
| `open1` | lecture live du a53mm_context → la carte des allocations {nom, PA, taille, KVA} | a53mm-ctx-*.bin |
| `mmu0` | matrice de sonde 6-PA ; baseline de refus Syshub ; baseline SRAM ; el3loader_x16 LIVE | a53-mmu0-*.bin |
| `firmware_6` | extents DRAM ctrl (tables de records d'allocation, stride 0x178) | a53-ctrl-*.bin |
| `tlb`/`tlb2` | GET_SYSHUB_TLB = réponse structurellement vide | a53-tlb-*.bin |
| `coredump` ×3 | /dev/mp4/dump = transport ioctl seulement (START/ALTER_STATE/FINISH) | a53-dump-*.bin |

## 2. OFFSETS CLÉS (13.60, RT-vérifiés — liste maître : `src/kernel_offsets_1360.h`)

```
base image : kdata_base - 0xCC0000 (runtime ; resolve_kernel_base() gère le KASLR)
a53mm_context        image+0x3A88318  (0x9a0 o : +0x118 état, +0x320 owner, +0x790 lock, +0x850 flag-opened)
A53MM_GIVE_DMEM      image+0xA196B0   (VA Ghidra 0xffffffff80a196b0)
A53MM_DISPATCH       image+0xA34340   A53MM_CALL_IND 0xA19AA0
mp4_device_open      VA 0xffffffff80e428a0  pt de patch 0xC428CF (74 3B -> EB 3B)
4 sites de patch     0xC42613 / 0xC42624 / 0xC4262B / 0xC428D1 (voir patch_engine.h)
Sélecteur HW         image+0x18F446C  (devkit = 3)
Registres Syshub TLB PA A53 0x03230000 (62 entrées x0x10 ; status +0x3e0 ; attr +0x4d8)
TMR : sceSblTmrMap   VA 0xffffffff80808080 ; table live image+0x36E10E0 (32 slots x0x28)
Anneau PTE (mapper)  a53mm_context+0x440
allproc              image+0x3599E80 (walk : +0xBC pid, +0x200 vmspace, +0x308 pml4, +0x310 cr3)
```

## 3. BUILD & EXPÉDITION (la boucle qui marche)

```powershell
# build (toolchain publique — la règle pour les payloads expédiés)
cd a53_kernel_lib
powershell -ExecutionPolicy Bypass -File build.ps1 -Main main_X.c -OutElf a53_X.elf

# packaging (convention dl/ : elf BRUT + zip SOURCES-SEULES)
Copy-Item a53_X.elf ..\workbench\dl\a53_X.elf
Compress-Archive main_X.c, a53_kernel_lib.h, a53_kernel_lib.c, ..\src\patch_engine.h, ..\src\kernel_offsets_1360.h -> ..\workbench\dl\a53_X.zip

# run (testeur)
ncat 192.168.1.73 9021 < a53_X.elf
# sortie : console complet + captures /data/*.bin
```
Règles : un payload par cycle, numéroté (famille_N, le testeur prend le plus haut) ; zip = sources seules ; ELF brut dans `dl/` ; reboot complet après tout payload en erreur de ressource.

## 4. LES LEVIERS ACTIFS (classés, avec leur gate)

1. **Décodage de l'enum mem_type** (offline, handlers `deci5s_sdbgp_context_*` de la 1.00) → la fenêtre debug qui atteint l'MMIO A53 `0x03230000` + la DRAM G6. *Gate : nommer le type, puis sonder.* — LE levier pour l'objectif dump-via-debug.
2. **Canari mmu1** = save → modifier UNE entrée de routage via le chemin sanctionné (secure-mail SetTlbs sel 0x16 / anneau PTE mapper) → relancer mmu0 Parts 2/5 → mesurer le delta → restore. *Gate : seulement après que le levier 1 a nommé le chemin écrivable.*
3. **Sonde S-15 ZCN PASID bypass** (security findings) — le bit 26 de commande outrepasse le PASID ; + énumération KMB S-17 (erreurs d'accès illégal récupérables) = canal chosen-plaintext vers les key slots. *Gate : décodage statique d'abord.*
4. **Injection Plan C** — appeler `a53mm_give_direct_mem_to_mapper` dans le kernel ; complètement décodé, constructible à la demande. Chemin de secours, sans dépendance.

## 5. À SAVOIR AVANT DE CONSTRUIRE (état de la carte)

- Les octets DRAM G6 visibles du x86 ne sont **PAS en clair** (el3loader_x16 = high-entropy, pas d'ARM64) — candidat chiffré-at-rest ou identité de région différente. Lire plus de G6 via dmap donne du chiffré, pas du firmware.
- La tête de section `.text.el3.loader` de la réf 1.00 = l'image des tables stage-1 MMU du loader (descripteurs → `0x88001000..0x88005000`, blocks → `0x80000000`/`0xc0000000`).
- Le pool `pagetable` (0x54000000) = les tables mapper/pont (host↔A53), PAS la MMU d'exécution du A53 ; cible dominante `0x80100000000`.
- Gate open a53mm : le fdopen du driver rend 0 inconditionnellement ; l'EBUSY = couche policy en amont.
- SRAM : régions code stables ; ~9 plages de pages (0x016000..0x0c0000) = données runtime live (changées entre captures). **Sérialiser les sessions de test** — une session parallèle peut modifier l'état console.

## 6. PROUVÉ MORT — NE PAS RETESTER ❌

| Chemin | Résultat | Quand |
|---|---|---|
| Vues G6 directes (`0x88100000`, `0x88400000`, `0x884200000`+ direct) | ALL-FF | mesuré ×beaucoup |
| Racine `0x88000000` (direct ET x16) via dmap | ALL-FF | mmu0 |
| MMIO Syshub via mem_types 0x020000/0x020200/0x020100 | refusé (0xffffffff) | mmu0 |
| Commande GET_SYSHUB_TLB | structurellement vide `{0x10, 0}` | tlb/tlb2 |
| Schedules de clé AES nulle part (SRAM + 238 Mo DRAM, les deux ordres) | négatif | keyfind ×2 |
| EBUSY de l'open a53mm comme problème driver | le gate est en amont (fdopen rend 0) | statique + open1 |
| Lectures sdbgp DRAM dans les runs de production | silence du transport | Run 2 |
| Payloads dépendants du timing (polling/suspend) | 3 consoles crashées | session 5 |

## 7. LIVRES DE FLUX (les références à lire en premier)

- `A53_MMU_UNLOCK_PLAN_FR.md` — le plan de déverrouillage + statut STRIKE 4
- `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_FR.md` — le ledger des domaines d'adresses
- `A53_KERNEL_INTERFACE_MAP_FR.md` — chaque interface kernel↔A53
- `A53_SECURITY_FINDINGS_FR.md` — 18 findings (S-15/S-17 = le levier crypto)
- `TEST_LOG_13.60_FR.md` — tout ce qui est testé, raté, décodé (S1-S6)
- `docs/*_EN.md`, `docs/*_FA.md` — les versions anglaise/persane des docs de base
| Balayage enum mem_type (256 types 0x02XX00) | champ IGNORE - controle adresse dans le gestionnaire de lecture A53 | STRIKE 5 (suivi mmu0) |
