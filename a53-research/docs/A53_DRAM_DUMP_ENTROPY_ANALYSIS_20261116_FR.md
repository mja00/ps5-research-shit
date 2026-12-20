# Jeu de dumps DRAM A53 — identité des données + analyse entropie/chasse aux clés

**Date :** 2026-11-16 · **Mis à jour :** 2026-11-17 (mapping du moteur crypto ZCN, confirmation du stockage des clés)
**Entrées :** `E:\Download\Nouveau dossier\dump` (run a53_pt1, 128 fichiers) + `a53-sram-full.bin`
**Outils :** `workbench/entropy_keyhunt/analyze_dumps.py`, `probe2.py`, `probe3.py`, `probe4.py` (rapport dans `workbench/entropy_keyhunt/report.txt`)
**Question :** qu'est-ce que ces données, et des clés sont-elles cachées dans l'entropie ?

---

## 1. Inventaire (ce qui a été capturé)

| Région | PA de base | Capturé | Identité du contenu |
|---|---|---|---|
| `pagetable` | 0x54000000 | 64 Mo (queue du chunk 0x0-0x200000 manquante ?) | tables de pages du mapper A53 + poison + zéros |
| `pagetable2nd` | 0x58000000 | 174 Mo (0x1400000-0xC000000 ; les 20 premiers Mo manquants) | mixe : zéros/poison/pages PT + **~60 Mo de masse high-entropy** |
| `mmprivate` | 0x06800000 | 6,8 Mo (0x200000-0x8080000) | zéros + **compteurs live de contrôleurs** + ~2,7 Mo high-entropy |
| `mmdriverparam` | 0x47f200000 | 320 Ko | blob 100% high-entropy |
| `rings` | 0x7f800000 | 64 Ko | essentiellement vide (idle) |
| `iommummio` | 0xfdd88000 | 16 Ko | quasi-vide (2 valeurs) |
| `mmtrctail` | 0x0ba00000 | 16 Ko | quasi-vide (1 valeur) |
| `a53-el3-region` | - | 160 Ko | **code octet-identique à SRAM[0:160K]** (2 runs de données-runtime diffèrent : 0x16b18-0x16fff, 0x27258-0x27fff = 4 752 o) |
| `a53-ctrl-*` (3 fichiers) | G6 0x88400000+ | 536 Ko | **PAS de l'état mapper — des records live d'allocation mémoire de process de jeu** |
| `a53-physmap/physavail.txt` | - | binaire | paires u64 (base,end) (voir §5) |

## 2. La masse high-entropy (~67 Mo) — la question de « l'entropie »

Mesuré (échelle propre 0-8) : `pagetable2nd` 0x03400000-0x08600000 (PA 0x5b400000-0x61e00000, 60 Mo),
`mmprivate` 0x600000-0x8080000 (PA 0x6e00000-0x7000000, 2,7 Mo), `mmdriverparam` (320 Ko) :

- Entropie du fichier entier **H = 7,996-8,000** (histogramme 256 octets sur 8 Mo) — au plafond du random/chiffrement fort.
- Par blocs de 1 Ko H = 7,74-7,85 (vrai random 1 Ko ~ 7,90±0,05 — biais local marginal seulement).
- **Tous les blocs alignés 16 octets uniques** (0 dup sur 20 480 / 131 072-blocs).
- Pas d'autocorrélation de stride (s4/s8/s16/s64 ~ 0,001-0,004) → pas des PTEs, pas des tables de lookahead compressé.
- Pas d'entêtes de container/magic (zlib/gzip/lz4/xz/zstd/oodle) près des débuts de régions.
- **Aucun schedule de clé AES-128/256** — scan exhaustif, chaque offset, les DEUX ordres d'octets (avant + stockage inversé), les 128 fichiers + la SRAM, vérification exacte de la relation de schedule. Confirme et étend le négatif `aes_keyfind` antérieur.
- **Pas de réutilisation de keystream** : le dédup aligné-16B cross-régions a trouvé zéro répétition entre les régions high-entropy (les 987 964 répétitions sont toutes dans les tables de records ctrl — les mêmes records mirrorés à travers les 3 contrôleurs).

**Verdict : l'entropie ne cache PAS de clés.** Aucun schedule étendu n'existe dans la mémoire capturée ; aucun pad réutilisé ; les blobs sont soit chiffrés classe-AES (clé jamais en mémoire) soit un scrub random. Le matériel de clé est soit dans des key-slots hardware du A53, soit dans des registres seulement *pendant* une op crypto (nos dumps = snapshots quiescents).

## 3. Ce que chaque région est réellement

### 3.1 `pagetable` (PA 0x54000000)
Poison = l'octet `0x12` (confirmé : 2 Mo solides de `0x12` au chunk 0x1800000). Les vraies pages de PT
= les blocs bas-entropie (autocorr s16 0,25-0,29, les 356 pages / 29 584 entrées de la campagne). Chunks
0x18-0x26 presque intégralement poison ; 0x2e-0x3c mixés zéros/PT.

### 3.2 `pagetable2nd` (PA 0x58000000)
- 0x1400000-0x3200000 : zéros + poison + quelques pages PT.
- **0x3400000-0x8600000 : la masse high-entropy de 60 Mo** (les valeurs couvrent tout u64, bit0 = 50,0 % exactement, <2^52 = 0 % — pseudorandom pur).
- 0x8800000-0x9000000 : poison/zéros ; 0x9200000-0xbe00000 : plus de chunks « m » avec des dups partiels (contenu mixé).

### 3.3 `mmprivate` (PA 0x06800000)
- 0x200000-0x600000 : surtout zéros + poison éparse.
- Les pages de la région 0x400000 = **compteurs live** : 476/512 u64 nuls, 42 non-nuls petites valeurs (0xd8, 0x4, 0xfff, 0xcc0...) ; la page N vs N+1 diffèrent de seulement ~447 o avec des valeurs de slots avançant par strides +0xc0/+0x20 → un anneau de records/compteurs de contrôleurs. *C'est de l'état A53 live, lisible et écrivable.*
- 0x600000-0x8080000 : masse high-entropy (même profil que §2).

### 3.4 `mmdriverparam` (PA 0x47f200000)
100 % high-entropy depuis l'octet 0 (tête `ef6cf64a1e1cfd0b01ee612e...`, queue random). 100 % de blocs
16/512/4096-o uniques. Aucun en-tête de container reconnu. **L'identité du contenu et la transform
sont non résolues** : ces observations ne prouvent ni un chiffrement, ni un scrub, ni une image SRAM
compressée. L'association avec une classe de config A53/ZCN exige aussi un chemin pointeur/propriété
vérifié, pas juste un nom similaire ou une taille d'allocation.

### 3.5 `a53-el3-region`
Code identique à SRAM[0:160K] (mêmes offsets) — le code firmware du cœur A53 qu'on détient déjà ;
seuls deux petits runs de données-runtime diffèrent vs la capture SRAM plus ancienne (compteurs/log
frais). **Aucun nouveau matériel de code.** Ses cibles `bl` sortent de la fenêtre SRAM (0x18145ec,
0x1871f58 ±40, 0x1877038 ±32, 0x41b09c ±54) — le cœur SRAM appelle dans la plus grande image firmware
non-résidente (région VA ~ 0x1871f58) qu'on n'a PAS en clair — cohérent avec « la spec table vit hors de
la fenêtre lisible ».

### 3.6 `a53-ctrl-*` — mal-étiquettés, en fait précieux
Tables de records, stride **0x178** octets/record, champs : string de nom (+0x20), u32 id (0xd409/0xd40e...),
u32 0x20, u64 masque `0xffff000000000000`, u32 0x7a99, **deux VAs kernel `0xfffffd0f84403db0`,
`0xfffffd0f84401490`**. Noms : `CompositorShmPooledMem`, `SysCore.elf`, `mono local heap (je)`,
`hermes-free-heap`, `__vm_gc_heap`, `yoga heap`, `ScePsmResourceHeap`, `libSceGvMp4Parser.sprx`,
`libSceRemotePlayClientIpc.sprx`, `SceKernelTlsBlkApp20`, `stack guard`,
`SUBSCRIPTIONS-FETCH-FROM-ENTITLEMENT`, `pscheckout`...
io_ctrl : 19,4 % des u64 = PA 0x8xxxxxxxxx (PAs game-budget). Premiers u64s : `0xf678000`, `0x1f1624000`,
KVA `0xfffffd0f84400468`.
Les fichiers contiennent des tables structurées de records d'allocation avec des noms de games/modules et
des champs ressemblant à des KVA/PA kernel ; les trois captures partagent des records. Ceci soutient de
classer leur *contenu* comme des métadonnées d'allocation plutôt que des instructions de contrôleur.
Ça ne prouve pas en soi quel process/contexte possède chaque record, que les PAs listés soient des
cibles mapper actives, ou que ces octets backing les plages VA DRAM des contrôleurs A53.

## 4. `rings` / `iommummio` / `mmtrctail` — au repos à la capture

- rings @0x7f800000 : 6 u64 non-nuls (`0xc0000000` ×4, `0xc0010000`, `0x40000001`) — descripteurs d'anneau au repos.
- iommummio : `0x1000` @+0x18, `0x10` @+0x2020. mmtrctail : `0x40000000` @0.

## 5. physmap / physavail décodés (côté x86, 13.60, ce boot)

- `physmap` (10 paires) : `[0x40000,0x6c000) [0x100000,0x60800000) [0x60c00000,0x64000000) [0x64829000,0x7a200000) [0x7f800000,0x7f9d0000) [0x474600000,0x47f300000) [0x880000000,0x894380000) [0x895040000,0x8e0000000) [0x8e2000000,0x8e3200000) [0x8f4000000,0x900000000)`
- `physavail` (6 paires) : `[0x40000,0x6c000) [0x100000,0x34c00000) [0x60c00000,0x64000000) [0x6482c000,0x7a200000) [0x7f800000,0x7f9d0000) [0x47f200000,0x47f2e8000)`
- **Chaque allocation A53 qu'on a dumpée est dans physmap** : MMPrivate 0x06800000, admincmdbuf 0x0a200000,
  MMTrcTail 0x0ba00000, pagetable 0x54000000, pagetable2nd 0x58000000, rings 0x7f800000,
  MMDriverParam 0x47f200000 ∈ [0x474600000,0x47f300000). C'est *pourquoi* les 238 Mo de kernel_copyout ont marché.
- Les candidats bas **0x88100000 / 0x88400000 sont absents des listes d'allocateur**, mais le walk dmap x86
  mesuré a trouvé des entrées identity présentes pour eux ; les lectures ont renvoyé tout `0xFF`. L'appartenance
  aux listes et la présence dans les page-tables sont des faits différents, et la source de backing de ces
  octets reste inconnue.
- Note : le sommet physavail = 0x34c00000 alors que physmap va à 0x60800000 → 0x34c00000-0x60800000 est
  mappé-mais-réservé (kernel/HV/scratch).
- Le free-run physavail live de `MMDriverParam` : [0x47f200000,0x47f2e8000) = exactement le voisinage du blob 320 Ko.

## 6. Réponses

1. **« C'est quoi ? »** — pagetable/pagetable2nd contiennent un mélange de poison, de zéros, de pages PTE-like et de
   régions high-entropy ; la racine de traduction CPU active n'est pas identifiée. mmprivate inclut un état éparse
   ressemblant aux contrôleurs et des régions high-entropy. `mmdriverparam` reste non-classé. `ctrl-*` contient
   des tables de records d'allocation ; leur relation avec les plages d'exécution des contrôleurs A53 est non résolue.
   `el3-region` chevauche l'image SRAM.
2. **« Des clés sont-elles cachées dans l'entropie ? »** — Aucun schedule de clé étendu ni bloc aligné répété n'a été
   trouvé dans ces scans. Ce négatif n'identifie pas les blobs high-entropy ni ne prouve où résident les clés.
3. Routes de clés restantes (du Plan B de la campagne + nouvelle option + analyse DWARF ZCN) :
   - **Crypto-oracle** via la machinerie mailbox décodée (A53IO decrypt 0x21 / Kraken 0x28 comme oracle).
   Les notes de symboles/décompilation ZCN (§8) décrivent des composants crypto candidats (files, AES-XTS,
   IDMA/ODMA et noms liés à KMB). Ceci n'établit ni que les régions capturées sont passées par ce pipeline ni
   que les clés ne peuvent jamais apparaître en mémoire ; garder ça comme une hypothèse séparée.
   - **NOUVEAU — capture-pendant-usage** : le schedule peut exister de façon transitoire dans la SRAM pendant un
   déchiffrement actif. Design du payload : boucler des requêtes A53IO-decrypt sur un buffer scratch, puis
   immédiatement SDBGP-dumper la fenêtre du driver crypto SRAM (et les globals `0x229xxxx` que le cœur SRAM
   touche). Si le firmware étend les clés en un schedule stack/heap par op, un dump en rafale l'attrape. Vaut un
   slot de payload.
   - **NOUVEAU — bypass PASID** (S-15, High) : le bit 26 de commande du moteur crypto ZCN outrepasse le champ
   PASID, permettant aux commandes kernel-PASID d'atteindre le pipeline crypto. Combiné au chemin d'énumération
   KMB (S-17), ça ouvre un canal pour sonder le contenu des key-slots via des attaques chosen-plaintext sans
   avoir besoin du schedule AES en mémoire du tout. Voir `A53_SECURITY_FINDINGS_EN.md` S-15/S-17.

## 7. Prochaines étapes actionnables

1. Re-étiqueter `a53-ctrl-*` dans docs/campagne comme **records de memory-map de jeu** (ce sont les « kernel
   pointer tables (mapper state) » du doc de campagne, mal identifiés) : décoder le record de stride 0x178
   entièrement (nom, id, taille, masque, KVA×2) — c'est un index live de ce que le mapper mappe.
2. L'anneau de compteurs mmprivate @PA 0x6c00000 : diff de deux captures à 1 s d'écart (deux payloads ou dumps
   /data) pour trouver les champs « ticking » — le heartbeat live des contrôleurs.
3. Expérience capture-pendant-usage (§6.3b) pour le schedule de clé transitoire.
4. Garder les régions high-entropy **non-classées**. Revisiter avec un chemin producteur/consommateur décodé, un
   plaintext correspondant, ou un format validé ; l'entropie seule ne clôt pas la question compression/chiffrement.
5. **NOUVEAU** — sonde de bypass PASID (§8, S-15) : forger des commandes ZCN avec le bit 26 posé + PASID kernel
   pour tester si le moteur crypto accepte des commandes depuis l'espace d'adressage kernel. Si confirmé, énumérer
   les slots KMB accessibles (chemin S-17 : les erreurs d'accès illégal sont récupérables, permettant une sonde
   slot par slot).
6. Corréler l'allocation `mmdriverparam` avec une classe ZCN `MMDriverParam` seulement à travers une adresse ou
   une chaîne de référence call/données vérifiée. Ne pas supposer que le blob est chiffré ou que la classe le possède.

## 8. Moteur crypto ZCN — architecture du stockage des clés (2026-11-17)

L'analyse des symboles DWARF de `a53_dwarf` et la décompilation Ghidra fournissent un contexte d'architecture
ZCN candidat. Ils ne fournissent pas une chaîne contenu→pipeline complète pour ces dumps côté host :

### 8.1 Architecture hardware

| Composant | Détail |
|---|---|
| Base MMIO | 0x022E0000 (espace de registres ZCN) |
| Files virtuelles | 19 VQs (canaux de soumission de commandes) |
| Pipeline crypto | AES-XTS (chiffrement disque) + SHA-256 (intégrité, malgré « SHA-3 » dans les noms de code) + CMAC + ZLIB |
| Engines DMA | IDMA (entrée) / ODMA (sortie) — interfaces identifiées ; la visibilité CPU pour chaque opération est non vérifiée |
| Stockage des clés | **Key Material Blocks (KMBs)** — l'interface de slots hardware est présente ; le comportement de readback n'est pas complètement établi |
| Hiérarchie de classes | `A53::ZCN::ZcnDriver` → `A53::ZCN::ZcnVq` (par file) → engines PTDMA/IDMA/ODMA |

**Limite de portée :** la présence de ces classes/fonctions ne montre pas que `mmdriverparam`, l'intervalle
high-entropy de 60 Mo, ou l'intervalle high-entropy de `mmprivate` est leur entrée/sortie. Les explications
proposées de propriété, de chiffrement, et de stockage de clés restent des hypothèses tant qu'un lien concret
d'adresse/data-flow runtime n'est pas montré.

### 8.2 Pourquoi les clés n'apparaissent pas dans les dumps

1. **Les interfaces KMB existent** : les symboles et le code ZCN exposent des interfaces liées à KMB, mais ces
   captures n'établissent pas le comportement complet de readback des slots ni la provenance des clés.
2. **Le chemin de données crypto n'est pas lié à ces blobs** : les interfaces IDMA/crypto/ODMA existent, mais la
   masse high-entropy de 67 Mo n'a pas été identifiée comme leur sortie.
3. **Aucun schedule trouvé dans les octets scannés** : le scan n'a trouvé aucun schedule AES correspondant ; ça
   ne prouve pas que l'expansion est hardware-only ni n'exclut un état transitoire/non-observé.
4. **Le timing de capture = preuve limitée** : les snapshots ne peuvent pas établir l'état transitoire pendant des
   opérations crypto actives ni si un tel état a été effacé.

### 8.3 Implications de sécurité pour le jeu de dumps

- Le blob `mmdriverparam` et les plages high-entropy sont non-classés ; aucun lien vérifié d'adresse/data-flow
  ne les attache aux classes ZCN ni ne prouve un chiffrement AES-XTS.
- **Finding S-18 (Informational) :** le firmware utilise SHA-256 en interne malgré les conventions de nommage du
  code source référençant « SHA-3 » — réduit la marge théorique de sécurité de 256-bit à 128-bit de résistance aux collisions.

### 8.4 Cross-references

| Document | Pertinence |
|---|---|
| `A53_SECURITY_FINDINGS_EN.md` | S-15 (bypass PASID), S-16 (ReqID mis à zéro), S-17 (énumération KMB), S-18 (SHA-256) |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` §11 | sous-système IOC, registres NVMe, gates AUTHID |
| `A53_KERNEL_INTERFACE_MAP_EN.md` §3-4 | SDBGP + le transport a53mm utilisé pour capturer ces dumps |
| `A53_CROSSREF_EVIDENCE.md` §19 | catalogue des fonctions du moteur crypto ZCN (noms confirmés DWARF) |

---
*Scripts : `workbench/entropy_keyhunt/` (`analyze_dumps.py` = classifieur+scans, `probe2-4.py` = plongées profondes).*
*Note : la carte d'entropie 4 Ko du premier passage dans `analyze_dumps.py` utilisait une normalisation
(`×8/log2(4096)`) qui sous-estimait l'entropie de 33 % ; sa classe « m » = H réel = 7,5. Les chiffres corrigés
sont ceux cités ici.*
*18 findings de sécurité documentés à travers toutes les analyses — voir `A53_SECURITY_FINDINGS_EN.md` pour le catalogue complet.*
*~140 fonctions du firmware nommées via cross-reference DWARF Ghidra — voir `A53_CROSSREF_EVIDENCE.md` pour la liste complète.*
