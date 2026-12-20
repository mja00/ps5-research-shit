# Analyse du gate DevKit et du lock A53MM — Firmware 13.60 (kernel_13.60.elf)

## Résumé exécutif

Ce rapport prolonge l'analyse antérieure PPR/PFS et du chemin kernel A53. Il répond à la
question de design du payload : *« que faut-il patcher pour que les chemins marchent sans
lock ? »* La revue statique du `kernel_13.60.elf` chargé (projet Ghidra `secret`, via
l'API GhydraMCP 3000) établit :

1. Le gate DevKit à `0xffffffff80d178d0` est un check de sélecteur à deux comparaisons.
   Un patch de 2 octets le fait toujours renvoyer true.
2. La branche ioctl buffer MP4 (`0x8014410d`) dans `mp4_ioctl_dispatch` ne dépend que de
   ce gate et d'un validateur de plage. Elle ne touche jamais l'état owner A53MM.
3. Les chemins de tâches A53IO (déchiffrement XTS type `0x21`, décompression Kraken
   type `0x28`) ne vérifient le propriétaire de privilège A53MM à aucun point de la
   chaîne enqueue/submit/wait.
4. Le global de propriétaire de privilège A53MM (`DAT_ffffffff83c88638`) est écrit par le
   chemin de restauration de contexte A53MM, pas par un ioctl. La fonction « lock » exige
   que l'appelant soit déjà le propriétaire ; elle ne déverrouille rien.
5. Donc la configuration no-lock minimale = : un patch de code de 2 octets (le gate) plus
   une écriture dword de données (le global owner). Aucun patch dans
   `a53mm_lock_region_with_pid` n'est requis.

## Portée et méthode

Toutes les conclusions dérivent du projet Ghidra ouvert contenant `kernel_13.60.elf`
(x86:LE:64, image base `0xffffffff80200000`). Décompilations et désassemblages tirés à
travers le pont GhydraMCP (v3.0.0-rc.1, HTTP API 3000 sur le port 8193). Convention
d'adresses des dumps bruts de l'équipe : `offset fichier = VA - 0xffffffff80200000`.
Aucun test dynamique n'a été effectué.

## 1. Le gate DevKit (`0xffffffff80d178d0`)

La décompilation antérieure de cette fonction trompeusement rendue `return 0`. Le
désassemblage instruction par instruction = la vérité terrain :

```
ffffffff80d178d0  55                 PUSH     RBP
ffffffff80d178d1  48 89 E5           MOV      RBP, RSP
ffffffff80d178d4  8B 0D 92 CB DD 00  MOV      ECX, dword ptr [0xffffffff81af446c]   ; sélecteur de type hardware
ffffffff80d178da  B8 01 00 00 00     MOV      EAX, 1
ffffffff80d178df  83 F9 03           CMP      ECX, 3                                ; 3 = DevKit
ffffffff80d178e2  74 0E               JZ       0xffffffff80d178f2                    ; return 1
ffffffff80d178e4  8B 0D 82 CB DD 00  MOV      ECX, dword ptr [0xffffffff81af446c]
ffffffff80d178ea  31 C0              XOR      EAX, EAX
ffffffff80d178ec  83 F9 04           CMP      ECX, 4                                ; 4 = DevKit Intdev
ffffffff80d178ef  0F 94 C0           SETZ     AL                                    ; 1 seulement si selector==4
ffffffff80d178f2  5D                 POP      RBP
ffffffff80d178f3  C3                 RET
```

Sémantique effective : `return (sel == 3) || (sel == 4)`. Le CEX retail (sélecteur 1)
tombe à travers les deux comparaisons et renvoie 0.

Le même global de sélecteur est lu par une famille de petits prédicats sœurs autour de
`0xffffffff80d17900`-`0xffffffff80d179a0` (`sel == 3`, `sel == 4`, `sel == 5`, etc.) et
par `FUN_ffffffff80d16b20`, un validateur de plage de module-regions à masque de bits
(5 lectures).

### Patch du gate

| | VA | Offset fichier | Octets originaux | Octets patch | Effet |
|---|---|---|---|---|---|
| Minimal | `0xffffffff80d178df` | `0xB178DF` | `83 F9 03` | `EB 10` | `JMP` inconditionnel vers `POP RBP` ; la fonction renvoie toujours 1 |

Une alternative équivalente : remplacer `SETZ AL` à `0xffffffff80d178ef` (`0F 94 C0`)
par `MOV AL,1` (`B0 01`).

Le gate a ~100 call sites à travers le kernel (prédicats development-mode dans tous les
modules MP4, A53MM et SBL), donc un seul point de patch = fort levier.

## 2. Dispatch ioctl MP4 (`mp4_ioctl_dispatch`, entrée `0xffffffff80e42430`)

La branche `0x8014410d` (scalaire trouvé seulement à `0xffffffff80e425d8` dans cette
fonction) exige :

- la longueur d'arg ioctl `0x14` (`*param_3 == 0x14`),
- un pointeur de buffer non-NULL à l'offset d'arg +16 (`piVar4[4]`),
- que le gate DevKit renvoie non-zéro,
- que le validateur `FUN_ffffffff802b86b0(...)` renvoie true (voir les caveats).

En cas de succès il stocke les champs ring/base/size et signale l'objet de complétion
(`FUN_ffffffff806fa9b0`). **Aucun appel A53MM, aucune lecture owner, aucun lock nulle
part dans ce dispatch.** Le lock TMR et le chemin SysMail ne sont pas touchés par cette branche.

## 3. Le modèle de propriétaire de privilège A53MM

### Global owner

`DAT_ffffffff83c88638` = le PID « current owner » de l'état de privilège A53MM
(`a53mm_context.current_owner`, fichier source `sys/mp4/x86/kernel/modules/a53mm/a53mm.c`).

- **Écritures** (sur 81 références) : `a53mm_module_load` (`0xffffffff80a2f9f7`),
  `FUN_ffffffff80a30220` (`0xffffffff80a30604`), `FUN_ffffffff80a33610`
  (`0xffffffff80a33834`), `a53mm_restore_context_locked` (`0xffffffff80a33cdc`),
  `FUN_ffffffff80a33da0` (`0xffffffff80a340c8`).
- `a53mm_restore_context_locked` (`0xffffffff80a33da0`, diagnostics
  `@@@ a53mm_restore_context_locked @@@`, `A53MM_STATE_SWAPPING_IN`) met
  `DAT_ffffffff83c88638 = *(int *)(*(long *)(proc + 8) + 0xbc)` — c.-à-d. le propriétaire
  devient le PID du process dont le contexte A53MM est swappé. C'est un chemin de
  cycle de vie process, pas un ioctl.

### `a53mm_lock_region_with_pid` (`0xffffffff80837680`)

Sémantique corrigée (le plan du rapport antérieur l'avait inversée) :

1. Exige l'alignement de page 16 KiB de `addr`/`size` (`& 0x3fff == 0`), sinon `EINVAL`.
2. Exige que le PID de l'appelant égale déjà `DAT_ffffffff83c88638` :

```
ffffffff80837753  44 39 3D DE 0E 45 03  CMP  dword ptr [0xffffffff83c88638], R15D
ffffffff8083775a  75 3E                 JNZ  0xffffffff8083779a        ; « pid is not current owner » -> EINVAL
```

3. Cherche le process, rejette si `proc + 0x3150` (priv_on_exit_done) est non-zéro,
   valide la plage VA contre les bornes VM du process, puis invoque le lock interne du
   mapper (`FUN_ffffffff80837900`).

**Conclusion : la fonction est un no-op sans propriété préalable. L'appeler avec le PID
du payload tel quel renvoie `EINVAL`.** Pour contourner le check de propriété sans
toucher au global owner, patcher le `JNZ` à `0xffffffff8083775a` (offset fichier
`0x63775A`) en `90 90`.

### Dispatcher ioctl A53MMSYS (`a53mmsys_ioctl_dispatch`)

Branches qui lisent et font respecter le global owner (`DAT_ffffffff83c88638 == curpid`,
erreur `0x23` sinon) :

| Commande | Effet |
|---|---|
| `0xc008b509` | toggle suspend/resume du mapper pour l'owner |
| `0xc010b50b` | copyout du snapshot mapper de 0x200 octets (gated owner) |
| `0xc018b508` | traduction PA pour l'owner (utilise les champs budget `m_gameBudgetPA_2M`) |
| `0xc020b501` | wrapper lock/unlock de région → `a53mm_lock_region_with_pid` / `a53mm_unlock_region_with_pid` |

Les autres commandes (`0xc004b50c` lit owner, `0xc018b506`/`0xc018b507`/`0xc020b506`/`0xc020b50a`/`0xc028b502`/`0xc028b505`/`0xc070b503`) sont des chemins de statut/métadonnées/admin sans la comparaison owner.

## 4. Les chemins de tâches A53IO n'exigent aucun lock

L'audit de cross-reference de `DAT_ffffffff83c88638` montre **zéro référence** depuis le
module A53IO (`a53io_enqueue_async_request` à `0xffffffff807c0670`,
`a53io_wait_completion` à `0xffffffff807c0080`, `a53io_decrypt_block_submit` à
`0xffffffff8089ac30`, `a53io_decompress_kblocks` à `0xffffffff8089b2e0`). Les chaînes
submit du déchiffrement (`0x21`) et Kraken (`0x28`) peuvent donc être pilotées sans
aucune propriété A53MM.

## 5. SysMail `0x19` — ne pas y toucher

`sceSblMp4SetDvmSdpControl2` (`0xffffffff80e43340`) construit un message de 16 octets
avec le sélecteur `0x19` et l'envoie via `FUN_ffffffff807b44a0` (SecReg/SysMail,
transport 2), puis essuie le buffer. NOP-er cet appel risque une divergence d'état côté
PSP (panic possible). La recommandation tient : le laisser en place.

## 6. Configuration no-lock minimale

| # | Action | VA | Offset fichier | Octets |
|---|---|---|---|---|
| 1 | Gate → toujours true | `0xffffffff80d178df` | `0xB178DF` | `83 F9 03` → `EB 10` |
| 2 | Global owner → PID du payload | `0xffffffff83c88638` | `0x1C88638` | écriture dword (données, pas code) |

### Alternative chirurgicale pour `0x8014410d` seulement (pas de patch gate, rayon d'impact zéro)

Le validateur `FUN_ffffffff802b86b0` a été résolu (voir §7) : le corps de la fonction =
**du padding INT3 dans l'image 13.60 livrée** (vérifié contre l'ELF brut à l'offset
fichier `0xB86B0`, pas un artefact d'import Ghidra). Le `CALL` depuis
`mp4_ioctl_dispatch` pointe donc vers INT3 — le chemin `0x8014410d` = code mort tel que
livré sur tout type hardware. Le patch chirurgical remplace trois instructions dans
`mp4_ioctl_dispatch` et laisse le gate partagé intact :

| # | Instruction | VA | Offset fichier | Original | Patch | Effet |
|---|---|---|---|---|---|---|
| 1 | gate-result `JZ EINVAL` | `0xffffffff80e42613` | `0xC42613` | `0F 84 B3 01 00 00` | `90` ×6 | le résultat du gate ignoré |
| 2 | `CALL` validateur | `0xffffffff80e42624` | `0xC42624` | `E8 87 60 47 FF` | `90` ×5 | le call INT3 retiré (obligatoire — voir §7) |
| 3 | validator-result `JZ EINVAL` | `0xffffffff80e4262b` | `0xC4262B` | `0F 84 9B 01 00 00` | `90` ×6 | le `AL` périmé plus fatal (`EAX` rechargé à `0xffffffff80e42631`) |

Avec seulement ces trois NOPs, la branche `0x8014410d` est entièrement déverrouillée
**sans** patcher le gate DevKit partagé et **sans** aucune écriture owner A53MM. L'écriture
owner (action #2 de la table principale) n'est requise que si le payload pilote aussi les
ioctls mapper A53MMSYS.

### Gate `mp4_device_open` (`0xffffffff80e428a0`)

`mp4_dispatch_log.txt` (objdump du partenaire) a fait remonter un quatrième point de
patch en amont du dispatcher : le chemin d'open du device. Le flux :

```
0xffffffff80e428b8  call FUN_ffffffff80819080     ; check cred/priv (rcx+0x140)
0xffffffff80e428c2  je   fail (return 1)
0xffffffff80e428ca  call FUN_ffffffff807f2cc0     ; check des debug-flags kernel (0x8102 / 0xA202)
0xffffffff80e428cf  je   0xffffffff80e4290e       ; debug activé -> skip tous les gates HW
0xffffffff80e428d3  call FUN_ffffffff807f3050
0xffffffff80e428d8  jne  fail
0xffffffff80e428dc  call FUN_ffffffff807f30c0
0xffffffff80e428e5  call FUN_ffffffff80d17920     ; sel == 4
0xffffffff80e428ee  call mp4_ioctl_8014410d_gate  ; sel == 3 || 4
0xffffffff80e428f7  call FUN_ffffffff80d178b0     ; sel == 2 (troisième type HW)
0xffffffff80e42900  call FUN_ffffffff80cdc9a0(0x7d)  ; check priv
0xffffffff80e4290e  <succès : set softc 0x850 = 1, byte 0x4e1 = 1, return 0>
```

Sémantique des gates vérifiée : `FUN_ffffffff80d178b0` = `return (sel == 2)` ;
`FUN_ffffffff807f2cc0` = check des debug-flags contre `0xffffffff81c6c068`
(`== 0x8102 || == 0xA202`). Sur retail chaque gate HW rejette.

Patch (1 octet) : `0xffffffff80e428cf`, offset fichier `0xC428CF` : `74 3B` → `EB 3B` —
toujours prendre le chemin debug-activé, en sautant le check cred et les trois gates
hardware plus le check priv. Octets originaux vérifiés dans `mp4_dispatch_log.txt` ;
inclus dans `src/main.c` (`apply_nolock_patches`, restore supporté).

Optionnel : bypass du check-owner dans `a53mm_lock_region_with_pid` (`0xffffffff8083775a`,
`75 3E` → `90 90`) si le payload préfère un patch de code à l'écriture de données. Note :
l'écriture de données est re-écrasée au swap-out de contexte A53MM ; si le payload fait
du travail mapper longévif, préférer hooker `a53mm_restore_context_locked` ou ré-écrire
le global après chaque swap.

### Ce qu'il ne faut PAS patcher

| Cible | Raison |
|---|---|
| `sceSblMp4SetDvmSdpControl2` / SysMail sélecteur `0x19` (`0xffffffff80e43340`) | divergence d'état côté PSP ; panic possible |
| Interface hardware TMR | lock d'écriture x86-side depuis le 5.00 ; la vieille approche `pwn_mp4` n'est plus viable |
| Le chemin du `JNZ` du gate lui-même | redondant — le patch `EB 10` force déjà le return 1 |

## 7. Éléments ouverts / caveats

- `FUN_ffffffff802b86b0` (validateur appelé entre le gate et la setup du ring dans la
  branche `0x8014410d`) — **résolu** : l'adresse ne contient que des octets `0xCC` dans
  l'image chargée, et l'ELF brut à l'offset fichier `0xB86B0` le confirme (mapping
  sanity-checké contre `a53mm_lock_region_with_pid` à `0x637680`, qui matche Ghidra
  exactement). La fonction a été strippée du build 13.60 alors que son call site reste.
  Conséquence : le chemin `0x8014410d` est mort tel que livré ; le `CALL` du validateur
  doit être NOP-é pour que la branche marche (table de patch chirurgicale en §6).
- `FUN_ffffffff8085a970` = `build_g6metadata_pkg` : un wrapper mince émettant l'ioctl
  vnode `0x2048bd01` (`APR_BUILD_G6METADATA`) à travers l'op vnode DevPFS, qui remplit le
  descripteur de `0x80` octets. Le Plan B (« envoyer les ioctls nous-mêmes ») exige donc
  deux appels à travers le vnode DevPFS : build (`0x2048bd01`) puis push-to-A53 (`0x2080b068`).
- Le patch « always success » de `DEVPFS_A53IOC_BUILDMETADATA` (`0x2080b068`) laisse le
  buffer de sortie de `0x80` octets non-initialisé sur le chemin de faux succès ; le code
  aval lit ces champs de sortie (`local_b0`, tailles `local_b8`/`local_a8`/`local_98` dans
  `devpfs_bind_packages`). Valider avant d'expédier ce chemin.
- La prudence du rapport antérieur tient : les résultats de `devpfs_bind_packages` (les
  appels bind `FUN_ffffffff8089c230`/`FUN_ffffffff8089c5f0`) sont séparés de la branche ioctl.

## Adresses clés

| Objet | VA | Offset fichier* |
|---|---|---|
| Gate DevKit | `0xffffffff80d178d0` | `0xB178D0` |
| Point de patch du gate (`CMP ECX,3`) | `0xffffffff80d178df` | `0xB178DF` |
| Sélecteur de type hardware | `0xffffffff81af446c` | `0x1AF446C` |
| Dispatch ioctl MP4 | `0xffffffff80e42430` | `0xC42430` |
| Scalaire `0x8014410d` | `0xffffffff80e425d8` | `0xC425D8` |
| Global owner A53MM | `0xffffffff83c88638` | `0x1C88638` |
| Owner-write (context restore) | `0xffffffff80a33da0` / écriture à `0xffffffff80a340c8` | `0x833DA0` / `0x8340C8` |
| Owner CMP dans lock_region | `0xffffffff80837753` | `0x637753` |
| Point de patch owner JNZ | `0xffffffff8083775a` | `0x63775A` |
| `a53mmsys_ioctl_dispatch` | `0xffffffff80a35640` (entrée approx.) | - |
| `sceSblMp4SetDvmSdpControl2` | `0xffffffff80e43340` | `0xC43340` |
| `a53io_decrypt_block_submit` | `0xffffffff8089ac30` | `0x69AC30` |
| `a53io_enqueue_async_request` | `0xffffffff807c0670` | `0x5C0670` |
| `a53io_wait_completion` | `0xffffffff807c0080` | `0x5C0080` |

\* offset fichier = VA - `0xffffffff80200000`.

## Limites de preuve

- Analyse statique seulement ; aucune vérification runtime, aucune exécution de payload,
  aucun accès mémoire protégé.
- `FUN_ffffffff802b86b0` reste non résolu (bornes de fonction mauvaises dans Ghidra).
- Les prédicats sœurs DevKit (famille `0xffffffff80d17900`) ne sont pas patchés par la
  configuration recommandée ; d'autres gates ailleurs dans le kernel rejetteront
  toujours le CEX. La portée du patch de 2 octets = le chemin `0x8014410d` de
  `mp4_ioctl_dispatch` et les ~100 appelants génériques du gate qui n'ont besoin que de
  « is devkit » true.
