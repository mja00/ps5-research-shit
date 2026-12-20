# PS5 A53 coprocesseur sécurisé — inventaire des fichiers dump

**Date :** 2026-11-17  
**Firmware :** 13.60  
**Cible :** coprocesseur sécurisé PS5 Aeolia (A53)  
**Emplacement du dump :** `E:\Download\Nouveau dossier\dump`  
**Nombre total de fichiers :** 130  
**Taille totale :** 239.39 MB  

---

## 1. Résumé exécutif

Ce document inventorie 130 fichiers binaires capturés dans la mémoire du coprocesseur sécurisé ARM Cortex-A53 de la PS5 au moyen du protocole de débogage SDBGP. Il s’agit de régions mémoire brutes — pas de binaires firmware au sens habituel — obtenues avec kernel_copyout depuis l’espace d’adressage direct (dmap) de FreeBSD, traduit via l’infrastructure de tables de pages IOMMU de l’A53.

Le jeu de dumps couvre :

- **62 MB** d’entrées de tables de pages IOMMU (ensemble primaire)
- **170 MB** d’allocation de tables de pages secondaires, dont une plage d’environ 60 MB à haute entropie et d’identité non résolue
- **6,3 MB** de mémoire privée du contrôleur MMC (état actif)
- **524 KB** d’enregistrements DRAM de contrôleurs (carte mémoire du jeu en cours)
- **160 KB** de code firmware EL3 (seul contenu exécutable du jeu)
- **320 KB** d’allocation `mmdriverparam` à haute entropie et d’identité non résolue
- **64 KB** de descripteurs de rings buffer DMA
- **16 KB** d’espace de registres MMIO IOMMU
- **16 KB** de pointeur de fin de trace MMC
- **256 octets** de disposition mémoire physique côté x86

Pris ensemble, ces fichiers offrent la vue la plus complète de l’état mémoire d’exécution de l’A53 jamais capturée sur une console PS5 de production sous le firmware 13.60.

---

## 2. Méthode de capture

### 2.1 Protocole

Toutes les captures ont été réalisées via l’interface **SDBGP** (System Debug Protocol), exposée par `/dev/mp4/dump` côté x86 (FreeBSD) de la PS5. Ce protocole permet au noyau x86 d’envoyer des requêtes de lecture vers des régions mémoire gérées par l’A53.

### 2.2 Chaîne de traduction

```
x86 kernel_copyout(dmap_va)
       |
       v
  FreeBSD dmap: VA = 0xFFFFFE0000000000 + PA
       |
       v
  Adresse physique hôte (PA)
       |
       v
  L’IOMMU A53 traduit G6 VA -> PA hôte
       |
       v
  Mémoire du contrôleur A53 (données réelles)
```

Le côté x86 voit les régions mémoire A53 sous forme d’adresses physiques hôte dans ses plages `physmap`. La primitive `kernel_copyout` copie les données depuis ces PA via la fenêtre d’adresses virtuelles direct-map de FreeBSD.

### 2.3 Convention de nommage

Les fichiers suivent le modèle :

```
a53-pt-<region_name>-<hex_offset>.bin    -- fragments de régions dumpées via les tables de pages
a53-ctrl-<controller_name>.bin           -- enregistrements DRAM des contrôleurs
a53-el3-region.bin                       -- SRAM du firmware EL3
a53-phys*.txt                            -- disposition mémoire physique côté x86
```

Le préfixe `pt-` indique que la région a été identifiée par parcours des tables de pages IOMMU. L’offset hexadécimal est le décalage en octets depuis la PA de base de la région. Chaque fragment fait généralement 2 MB (0x200000 octets), sauf les fragments finaux plus courts.

---

## 3. Inventaire complet des fichiers

### 3.1 Résumé par catégorie

| Catégorie | Préfixe | Fichiers | Taille | PA de base | Type de contenu |
|---|---|---|---|---|---|
| Tables de pages (primaires) | `a53-pt-pagetable-` | 31 | 62.00 MB | 0x54000000 | PTE IOMMU + poison + zéros |
| Tables de pages (secondaires) | `a53-pt-pagetable2nd-` | 85 | 170.00 MB | 0x58000000 | régions PTE/poison/zéros et plage d’environ 60 MB à haute entropie d’identité non résolue |
| Mémoire privée MMC | `a53-pt-mmprivate-` | 4 | 6.31 MB | 0x06800000 | compteurs/octets structurés et plage à haute entropie d’identité non résolue |
| DRAM des contrôleurs | `a53-ctrl-*` | 3 | 0.51 MB | G6 0x88400000+ | enregistrements de carte mémoire du jeu en cours |
| Allocation `mmdriverparam` | `a53-pt-mmdriverparam-` | 1 | 0.31 MB | 0x47F200000 | Haute entropie ; identité/transformation du contenu non résolue |
| Firmware EL3 | `a53-el3-region` | 1 | 0.16 MB | SRAM | code exécutable ARM64 |
| Rings DMA | `a53-pt-rings-` | 1 | 0.06 MB | 0x7F800000 | descripteurs des rings de commandes/réponses |
| MMIO IOMMU | `a53-pt-iommummio-` | 1 | 0.02 MB | 0xFDD88000 | espace des registres matériels |
| Pointeur de fin de trace MMC | `a53-pt-mmtrctail-` | 1 | 0.02 MB | 0x0BA00000 | pointeur du tampon de trace |
| Carte physique (x86) | `a53-physmap` | 1 | 160 B | n/a | plages physmap hôte |
| Mémoire physique disponible (x86) | `a53-physavail` | 1 | 96 B | n/a | plages de mémoire libre hôte |
| **Total** | | **130** | **239.39 MB** | | |

### 3.2 Liste complète des fichiers

#### Tables de pages — ensemble primaire (31 fichiers, 62 MB)

| # | Nom de fichier | Offset | Taille | Plage PA |
|---|---|---|---|---|
| 1 | `a53-pt-pagetable-00000000.bin` | 0x0000000 | 2 MB | 0x54000000-0x541FFFFF |
| 2 | `a53-pt-pagetable-00200000.bin` | 0x0200000 | 2 MB | 0x54200000-0x543FFFFF |
| 3 | `a53-pt-pagetable-00400000.bin` | 0x0400000 | 2 MB | 0x54400000-0x545FFFFF |
| 4 | `a53-pt-pagetable-00600000.bin` | 0x0600000 | 2 MB | 0x54600000-0x547FFFFF |
| 5 | `a53-pt-pagetable-00800000.bin` | 0x0800000 | 2 MB | 0x54800000-0x549FFFFF |
| 6 | `a53-pt-pagetable-00a00000.bin` | 0x0A00000 | 2 MB | 0x54A00000-0x54BFFFFF |
| 7 | `a53-pt-pagetable-00c00000.bin` | 0x0C00000 | 2 MB | 0x54C00000-0x54DFFFFF |
| 8 | `a53-pt-pagetable-00e00000.bin` | 0x0E00000 | 2 MB | 0x54E00000-0x54FFFFFF |
| 9 | `a53-pt-pagetable-01000000.bin` | 0x1000000 | 2 MB | 0x55000000-0x551FFFFF |
| 10 | `a53-pt-pagetable-01200000.bin` | 0x1200000 | 2 MB | 0x55200000-0x553FFFFF |
| 11 | `a53-pt-pagetable-01400000.bin` | 0x1400000 | 2 MB | 0x55400000-0x555FFFFF |
| 12 | `a53-pt-pagetable-01600000.bin` | 0x1600000 | 2 MB | 0x55600000-0x557FFFFF |
| 13 | `a53-pt-pagetable-01800000.bin` | 0x1800000 | 2 MB | 0x55800000-0x559FFFFF |
| 14 | `a53-pt-pagetable-01a00000.bin` | 0x1A00000 | 2 MB | 0x55A00000-0x55BFFFFF |
| 15 | `a53-pt-pagetable-01c00000.bin` | 0x1C00000 | 2 MB | 0x55C00000-0x55DFFFFF |
| 16 | `a53-pt-pagetable-01e00000.bin` | 0x1E00000 | 2 MB | 0x55E00000-0x55FFFFFF |
| 17 | `a53-pt-pagetable-02000000.bin` | 0x2000000 | 2 MB | 0x56000000-0x561FFFFF |
| 18 | `a53-pt-pagetable-02200000.bin` | 0x2200000 | 2 MB | 0x56200000-0x563FFFFF |
| 19 | `a53-pt-pagetable-02400000.bin` | 0x2400000 | 2 MB | 0x56400000-0x565FFFFF |
| 20 | `a53-pt-pagetable-02600000.bin` | 0x2600000 | 2 MB | 0x56600000-0x567FFFFF |
| 21 | `a53-pt-pagetable-02800000.bin` | 0x2800000 | 2 MB | 0x56800000-0x569FFFFF |
| 22 | `a53-pt-pagetable-02a00000.bin` | 0x2A00000 | 2 MB | 0x56A00000-0x56BFFFFF |
| 23 | `a53-pt-pagetable-02c00000.bin` | 0x2C00000 | 2 MB | 0x56C00000-0x56DFFFFF |
| 24 | `a53-pt-pagetable-02e00000.bin` | 0x2E00000 | 2 MB | 0x56E00000-0x56FFFFFF |
| 25 | `a53-pt-pagetable-03000000.bin` | 0x3000000 | 2 MB | 0x57000000-0x571FFFFF |
| 26 | `a53-pt-pagetable-03200000.bin` | 0x3200000 | 2 MB | 0x57200000-0x573FFFFF |
| 27 | `a53-pt-pagetable-03400000.bin` | 0x3400000 | 2 MB | 0x57400000-0x575FFFFF |
| 28 | `a53-pt-pagetable-03600000.bin` | 0x3600000 | 2 MB | 0x57600000-0x577FFFFF |
| 29 | `a53-pt-pagetable-03800000.bin` | 0x3800000 | 2 MB | 0x57800000-0x579FFFFF |
| 30 | `a53-pt-pagetable-03a00000.bin` | 0x3A00000 | 2 MB | 0x57A00000-0x57BFFFFF |
| 31 | `a53-pt-pagetable-03c00000.bin` | 0x3C00000 | 2 MB | 0x57C00000-0x57DFFFFF |

**Couverture :** contiguë, 0x54000000-0x57DFFFFF (62 MB). Aucun trou.

#### Tables de pages — ensemble secondaire (85 fichiers, 170 MB)

| # | Nom de fichier | Offset | Taille | Plage PA |
|---|---|---|---|---|
| 1 | `a53-pt-pagetable2nd-01400000.bin` | 0x1400000 | 2 MB | 0x59400000-0x595FFFFF |
| 2 | `a53-pt-pagetable2nd-01600000.bin` | 0x1600000 | 2 MB | 0x59600000-0x597FFFFF |
| 3 | `a53-pt-pagetable2nd-01800000.bin` | 0x1800000 | 2 MB | 0x59800000-0x599FFFFF |
| 4 | `a53-pt-pagetable2nd-01a00000.bin` | 0x1A00000 | 2 MB | 0x59A00000-0x59BFFFFF |
| 5 | `a53-pt-pagetable2nd-01c00000.bin` | 0x1C00000 | 2 MB | 0x59C00000-0x59DFFFFF |
| 6 | `a53-pt-pagetable2nd-01e00000.bin` | 0x1E00000 | 2 MB | 0x59E00000-0x59FFFFFF |
| 7 | `a53-pt-pagetable2nd-02000000.bin` | 0x2000000 | 2 MB | 0x5A000000-0x5A1FFFFF |
| 8 | `a53-pt-pagetable2nd-02200000.bin` | 0x2200000 | 2 MB | 0x5A200000-0x5A3FFFFF |
| 9 | `a53-pt-pagetable2nd-02400000.bin` | 0x2400000 | 2 MB | 0x5A400000-0x5A5FFFFF |
| 10 | `a53-pt-pagetable2nd-02600000.bin` | 0x2600000 | 2 MB | 0x5A600000-0x5A7FFFFF |
| 11 | `a53-pt-pagetable2nd-02800000.bin` | 0x2800000 | 2 MB | 0x5A800000-0x5A9FFFFF |
| 12 | `a53-pt-pagetable2nd-02a00000.bin` | 0x2A00000 | 2 MB | 0x5AA00000-0x5ABFFFFF |
| 13 | `a53-pt-pagetable2nd-02c00000.bin` | 0x2C00000 | 2 MB | 0x5AC00000-0x5ADFFFFF |
| 14 | `a53-pt-pagetable2nd-02e00000.bin` | 0x2E00000 | 2 MB | 0x5AE00000-0x5AFFFFFF |
| 15 | `a53-pt-pagetable2nd-03000000.bin` | 0x3000000 | 2 MB | 0x5B000000-0x5B1FFFFF |
| -- | *(lacune : offset 0x3200000 manquant)* | 0x3200000 | -- | 0x5B200000-0x5B3FFFFF |
| 16 | `a53-pt-pagetable2nd-03400000.bin` | 0x3400000 | 2 MB | 0x5B400000-0x5B5FFFFF |
| 17 | `a53-pt-pagetable2nd-03600000.bin` | 0x3600000 | 2 MB | 0x5B600000-0x5B7FFFFF |
| 18 | `a53-pt-pagetable2nd-03800000.bin` | 0x3800000 | 2 MB | 0x5B800000-0x5B9FFFFF |
| 19 | `a53-pt-pagetable2nd-03a00000.bin` | 0x3A00000 | 2 MB | 0x5BA00000-0x5BBFFFFF |
| 20 | `a53-pt-pagetable2nd-03c00000.bin` | 0x3C00000 | 2 MB | 0x5BC00000-0x5BDFFFFF |
| 21 | `a53-pt-pagetable2nd-03e00000.bin` | 0x3E00000 | 2 MB | 0x5BE00000-0x5BFFFFFF |
| 22-85 | `a53-pt-pagetable2nd-04000000.bin` through `a53-pt-pagetable2nd-0be00000.bin` | 0x4000000-0xBE00000 | 2 MB each | 0x5C000000-0x63FFFFFF |

**Couverture :** 0x59400000-0x63FFFFFF (170 MB capturés sur une plage totale de 192 MB).  
**Lacunes :** les 20 premiers MB manquent (offsets 0x0000000-0x13FFFFF), ainsi qu’une plage de 2 MB à l’offset 0x3200000.

#### Mémoire privée MMC (4 fichiers, 6.31 MB)

| # | Nom de fichier | Offset | Taille | Plage PA |
|---|---|---|---|---|
| 1 | `a53-pt-mmprivate-00200000.bin` | 0x200000 | 2 MB | 0x06A00000-0x06BFFFFF |
| 2 | `a53-pt-mmprivate-00400000.bin` | 0x400000 | 2 MB | 0x06C00000-0x06DFFFFF |
| 3 | `a53-pt-mmprivate-00600000.bin` | 0x600000 | 2 MB | 0x06E00000-0x06FFFFFF |
| 4 | `a53-pt-mmprivate-00800000.bin` | 0x800000 | 320 KB | 0x07000000-0x0704FFFF |

**Couverture :** 0x06A00000-0x0704FFFF (6.31 MB). Les premiers 2 MB ne sont pas capturés (offset 0x0-0x1FFFFF).

#### Enregistrements DRAM des contrôleurs (3 fichiers, 524 KB)

| # | Nom de fichier | Taille |
|---|---|---|
| 1 | `a53-ctrl-ctrl_dram_text.bin` | 140 KB |
| 2 | `a53-ctrl-io_ctrl_dram_text.bin` | 284 KB |
| 3 | `a53-ctrl-mm_ctrl_dram_text.bin` | 100 KB |

**Espace d’adressage :** base G6 0x88400000+. Ce sont des adresses virtuelles dans l’espace G6 (invité) de l’A53, et non des PA hôte.

#### Fichiers uniques

| # | Nom de fichier | Taille | PA |
|---|---|---|---|
| 1 | `a53-pt-mmdriverparam-00000000.bin` | 320 KB | 0x47F200000 |
| 2 | `a53-el3-region.bin` | 160 KB | SRAM (local) |
| 3 | `a53-pt-rings-00000000.bin` | 64 KB | 0x7F800000 |
| 4 | `a53-pt-iommummio-00000000.bin` | 16 KB | 0xFDD88000 |
| 5 | `a53-pt-mmtrctail-00000000.bin` | 16 KB | 0x0BA00000 |
| 6 | `a53-physmap.txt` | 160 B | n/a (côté x86) |
| 7 | `a53-physavail.txt` | 96 B | n/a (côté x86) |

---

## 4. Analyse détaillée des régions

### 4.1 Tables de pages IOMMU — ensemble primaire (`a53-pt-pagetable-*`)

**Fichiers :** 31 fragments, 62 MB  
**Plage PA :** 0x54000000-0x57DFFFFF  
**Entropie :** mixte — faible (zéros/poison) et moyenne (PTE valides)

#### Nature du contenu

Ensemble primaire d’entrées de tables de pages IOMMU de l’A53. L’IOMMU (nommé « Syshub » par AMD/Sony) est la couche de traduction d’adresses qui associe les adresses virtuelles G6 (la vue mémoire de l’A53) aux adresses physiques hôte (où les données résident effectivement en DRAM). Ces 62 MB contiennent toute l’infrastructure des tables de traduction de l’espace d’adressage primaire.

#### Répartition du contenu

La région de 62 MB contient un mélange de trois types de contenu :

| Type de contenu | Valeur d’octet | Signification |
|---|---|---|
| Entrées PTE valides | u64 structuré | traductions réelles de tables de pages (G6 VA -> PA hôte) |
| Octets poison | 0x12 répété | pages libérées/désallouées (marqueur poison de l’allocateur slab) |
| Octets nuls | 0x00 | emplacements de tables de pages inutilisés/non alloués |

Une analyse de campagne antérieure a identifié **356 pages** contenant **29 584 entrées PTE valides** sur les 62 MB. Le reste est composé de poison (pages libérées) et de zéros (jamais allouées).

#### Intérêt pour la sécurité

Ces PTE définissent les zones de mémoire hôte auxquelles l’A53 peut accéder. Reconstituer la carte complète des traductions à partir de ces entrées permet de déterminer :
- chaque PA hôte à laquelle l’A53 est autorisée à accéder
- les bits de permission de chaque mapping (lecture/écriture/exécution)
- quelles plages virtuelles G6 sont actives ou libérées
- la frontière d’isolation mémoire entre l’A53 et x86

#### Utilisation dans le rapport de bug bounty

Essentiel pour établir l’étendue des accès mémoire de l’A53 et déterminer si des régions sensibles du côté hôte sont atteignables via les mappings IOMMU.

---

### 4.2 Tables de pages IOMMU — ensemble secondaire (`a53-pt-pagetable2nd-*`)

**Fichiers :** 85 fragments, 170 MB  
**Plage PA :** 0x58000000-0x63FFFFFF (plage totale de 192 MB ; 20 MB + 2 MB non capturés)  
**Entropie :** mixte — zéros/poison/entrées de type PTE dans la plage basse, **entropie presque parfaite (H=7.996-8.000) dans une plage d’environ 60 MB dont l’identité reste non résolue**

#### Nature du contenu

L’ensemble secondaire de tables de pages occupe la plage PA immédiatement au-dessus de l’ensemble primaire. La partie basse (offsets 0x1400000-0x3200000) contient des données de type PTE ; un grand bloc contigu (offsets ~0x3400000-0x8600000, environ 60 MB) présente une entropie élevée, mais son contenu et son producteur ne sont pas identifiés. Aucun élément ne permet actuellement de l’identifier comme sortie AES-XTS ou comme données de pages.

#### Zones de contenu

| Plage d’offsets | Plage PA | Contenu | Entropie |
|---|---|---|---|
| 0x0000000-0x13FFFFF | 0x58000000-0x593FFFFF | **Non capturé** (premiers 20 MB) | Inconnu |
| 0x1400000-0x31FFFFF | 0x59400000-0x5B1FFFFF | PTE + poison + zéros | Faible-moyenne |
| 0x3200000-0x33FFFFF | 0x5B200000-0x5B3FFFFF | **Lacune** (non capturée) | Inconnu |
| 0x3400000-0x85FFFFF | 0x5B400000-0x603FFFFF | **Unclassified high-entropy span (~60 MB)** | H = 7.996-8.000 |
| 0x8600000-0xBFFFFFF | 0x60400000-0x63FFFFFF | mélange PTE-like/poison/haute entropie | Variable |

#### Plage à haute entropie (identité non résolue)

La plage de 60 MB présente une entropie de Shannon de 7.996-8.000 bits/octet, proche du maximum pour des données uniformes en octets. L’entropie ne permet pas de distinguer un chiffrement de données compressées puis chiffrées, d’un contenu aléatoire/non initialisé ou d’autres sources. Aucune adresse ni aucun flux de données vérifié ne la relie au pipeline ZCN AES-XTS ou au chemin IOC.

Propriétés principales :
- **Aucun schedule AES correspondant trouvé** dans le scan documenté ; cela ne détermine pas où résident les clés
- **Aucun en-tête ni octet magique** trouvé ; cela ne prouve pas qu’il s’agit de ciphertext
- aucune méthode de déchiffrement ne peut être prescrite avant l’identification de la plage et la détermination de son format/sa transformation

#### Intérêt pour la sécurité

Les éléments établissent uniquement la présence d’une plage capturée à haute entropie. Ils ne prouvent ni des E/S de stockage chiffrées, ni des clés liées au matériel, ni un lien avec des données FPKG/de jeu.

#### Utilisation dans le rapport de bug bounty

Documente les plages mesurées du dump et leur entropie, tout en laissant non résolues l’identité du contenu, son attribution cryptographique et les affirmations sur le stockage des clés.

---

### 4.3 Mémoire privée du contrôleur MMC (`a53-pt-mmprivate-*`)

**Fichiers :** 4 fragments, 6.31 MB  
**Plage PA :** 0x06A00000-0x0704FFFF (les premiers 2 MB à 0x06800000 ne sont pas capturés)  
**Entropie :** mixte — zéros/poison, compteurs actifs, puis une plage à haute entropie d’identité non résolue

#### Nature du contenu

L’étiquette du dump suggère une mémoire privée MMC, mais il faut distinguer la provenance d’acquisition et la propriété du contenu lui-même. La région contient des octets structurés ressemblant à des compteurs et une plage à haute entropie dont le producteur et l’identité ne sont pas résolus.

#### Zones de contenu

| Plage d’offsets | Plage PA | Contenu | Description |
|---|---|---|---|
| 0x200000-0x3FFFFF | 0x06A00000-0x06BFFFFF | Zéros + poison | Pages de contrôleur libérées/inutilisées |
| 0x400000-0x400FFF | 0x06C00000-0x06C00FFF | **Compteurs actifs du contrôleur** | 42 valeurs u64 non nulles dans un tableau de 512 entrées |
| 0x400000-0x5FFFFF | 0x06C00000-0x06DFFFFF | Mélange de zéros et région de compteurs | Ring actif d’enregistrements du contrôleur |
| 0x600000-0x84FFFF | 0x06E00000-0x0704FFFF | **Plage à haute entropie (~2,7 MB ; non classifiée)** | H ≈ 8 ; producteur non identifié |

#### Compteurs actifs du contrôleur

À l’offset 0x400000 (PA 0x06C00000), le dump a capturé un tableau de 512 valeurs u64 :
- **476 entrées** : nulles (emplacements inactifs/inutilisés)
- **42 entrées** : non nulles, avec des motifs de pas **+0xC0** et **+0x20**
- il s’agit d’un **ring actif d’enregistrements de contrôleur** — état opérationnel A53 actif

Cette mémoire est à la fois **lisible ET modifiable** depuis le côté x86 ; elle constitue donc un point de sonde potentiel pour surveiller ou influencer le comportement du contrôleur A53.

#### Intérêt pour la sécurité

Les compteurs actifs modifiables représentent une interface de lecture-écriture sur l’état capturé. La portion de 2,7 MB à haute entropie n’est pas classifiée ; il n’est pas établi qu’elle constitue un état du contrôleur ou une sortie ZCN AES-XTS.

#### Utilisation dans le rapport de bug bounty

Documente un canal actif de lecture-écriture vers l’état du contrôleur A53, avec des compteurs opérationnels pouvant être surveillés pour corréler l’activité et potentiellement modifiés afin de sonder l’état.

---

### 4.4 Enregistrements DRAM des contrôleurs (`a53-ctrl-*`)

**Fichiers :** 3 fichiers, 524 KB au total  
**Espace d’adressage :** base virtuelle G6 0x88400000+  
**Entropie :** faible à moyenne (enregistrements structurés avec chaînes ASCII)

#### Nature du contenu

Ces trois fichiers contiennent la **vue en direct des contrôleurs A53 sur la carte mémoire du jeu en cours d’exécution**. Malgré leur étiquette d’origine évoquant un « état mapper », il s’agit en réalité de tables d’enregistrements maintenues par les trois contrôleurs A53, qui montrent chaque région mémoire mappée par le processus de jeu actuel via le sous-système A53.

#### Détails des fichiers

| Fichier | Taille | Contrôleur |
|---|---|---|
| `a53-ctrl-ctrl_dram_text.bin` | 140 KB | Contrôleur principal |
| `a53-ctrl-io_ctrl_dram_text.bin` | 284 KB | Contrôleur d’E/S |
| `a53-ctrl-mm_ctrl_dram_text.bin` | 100 KB | Contrôleur de gestion mémoire |

#### Structure des enregistrements

Chaque enregistrement utilise un **pas de 0x178 octets** et contient :

| Offset du champ | Type | Contenu | Exemple |
|---|---|---|---|
| +0x00 | u32 | ID d’enregistrement | 0xD409, 0xD40E |
| +0x20 | char[] | chaîne de nom de région | "CompositorShmPooledMem", "SysCore.elf", "mono local heap" |
| +0x40 | u64 | masque | 0xFFFF000000000000 |
| +0x48 | u64 | VA noyau n° 1 | 0xFFFFfd0f84403db0 |
| +0x50 | u64 | VA noyau n° 2 | (variable) |
| divers | u64 | PA du budget jeu | plage 0x8xxxxxxxxx |

Environ **19,4 % des valeurs u64** de ces fichiers sont des adresses physiques du budget de jeu dans la plage 0x8xxxxxxxxx.

#### Duplication entre contrôleurs

Les trois contrôleurs partagent le **même jeu d’enregistrements** : les mêmes régions nommées apparaissent dans les trois fichiers. Cela confirme que les trois contrôleurs A53 ont une vue unifiée de la disposition mémoire du jeu.

#### Intérêt pour la sécurité

Expose la vue interne de l’A53 sur la carte mémoire d’un jeu en cours d’exécution, notamment les identifiants de régions nommées (CompositorShmPooledMem, SysCore.elf, etc.), les adresses virtuelles du noyau et les adresses physiques du budget de jeu.

#### Utilisation dans le rapport de bug bounty

Essentiel pour corréler les emplacements de tampons déchiffrés FPKG, cibler des lectures mapper précises et comprendre ce que le processus de jeu a mappé via le sous-système A53.

---

### 4.5 Allocation `mmdriverparam` (`a53-pt-mmdriverparam-*` ; contenu non classifié)

**Fichier :** 1 fichier, 320 KB  
**PA :** 0x47F200000  
**Entropie :** H ~ 8.000 (entropie élevée dès l’octet 0 ; classification non résolue)

#### Nature du contenu

Le nom `mmdriverparam` et la classe DWARF `A53::ZCN::MMDriverParam` sont évocateurs, mais aucun pointeur ni flux de données vérifié ne permet d’identifier cette capture comme une instance de cette classe ou comme une configuration ZCN. Le firmware ZCN expose des interfaces liées à AES-XTS ; leur lien avec toutes les E/S de stockage de l’A53 n’est pas établi ici.

#### Contenu

Le fichier présente une **entropie élevée dès l’octet 0**. Aucun en-tête standard ni structure en clair reconnaissable n’a été trouvé ; le chiffrement, la compression, le remplissage aléatoire et les autres interprétations restent indéterminés.

L’absence d’en-tête standard ou de structure reconnaissable ne permet pas de conclure à un chiffrement monolithique ; une compression, un remplissage aléatoire ou d’autres formats restent possibles.

#### Intérêt pour la sécurité

Si cette allocation est ultérieurement reliée à la classe `MMDriverParam`, elle pourrait décrire des paramètres de pilote ; son contenu et tout lien avec la politique de chiffrement ne sont pas établis à ce stade.

#### Conditions de déchiffrement

Aucune méthode de déchiffrement n’est établie pour cette région non classifiée. Des interfaces liées aux KMB existent dans le firmware, mais cela ne montre pas que la région est chiffrée avec une clé détenue par un KMB ni que les clés sont toujours invisibles aux logiciels.

---

### 4.6 Code firmware EL3 (`a53-el3-region.bin`)

**Fichier :** 1 fichier, 160 KB  
**Emplacement :** SRAM A53 (locale au processeur, pas une PA hôte)  
**Entropie :** faible à moyenne (code exécutable ARM64 + sections de données)

#### Nature du contenu

Firmware Exception Level 3 (EL3) de l’A53 — le **code aux privilèges les plus élevés** exécuté sur le coprocesseur sécurisé ARM Cortex-A53. C’est le **seul code exécutable** de tout le jeu de dumps ; tous les autres fichiers sont des régions de données.

Ce binaire est **identique octet pour octet** au contenu SRAM aux offsets [0:160K], soit le même code que celui chargé dans Ghidra sous le nom `a53-reconstructed.elf`.

#### Répartition du contenu

| Plage d’offsets | Contenu |
|---|---|
| 0x00000-0x16B17 | Code + données en lecture seule (identiques à la SRAM) |
| 0x16B18-0x16FFF | **Données d’exécution** (compteurs/journal — diffèrent de l’instantané SRAM) |
| 0x17000-0x27257 | Code + données en lecture seule (identiques à la SRAM) |
| 0x27258-0x27FFF | **Données d’exécution** (compteurs/journal — diffèrent de l’instantané SRAM) |

Les deux régions de données d’exécution (4 752 octets au total, à 0x16B18-0x16FFF et 0x27258-0x27FFF) contiennent des compteurs actifs et des entrées de journal qui diffèrent entre les captures, ce qui confirme qu’elles sont écrites par le firmware en cours d’exécution.

#### Cibles de branchement externes

Le code EL3 contient des instructions `BL` (Branch with Link) ciblant des adresses **situées en dehors** de la fenêtre SRAM :

| Adresse cible | Importance |
|---|---|
| 0x18145EC | Hors de la SRAM — appel vers un firmware non résident |
| 0x1871F58 | Hors de la SRAM — appel vers un firmware non résident |
| 0x1877038 | Hors de la SRAM — appel vers un firmware non résident |
| 0x41B09C | Hors de la SRAM — appel vers un firmware non résident |

Ces cibles de branchement indiquent que la capture SRAM de 160 KB ne contient pas tout le code atteint par ces références. Le support de destination et le fait que le code soit résident, chargé, chiffré ou capturé ailleurs restent non résolus.

#### État de l’analyse

Analyse Ghidra complète avec **plus de ~210 fonctions nommées**, dont :
- gestionnaires du protocole SDBGP
- initialisation du contrôleur MMC
- gestion des rings DMA
- configuration des tables de pages IOMMU
- configuration du moteur cryptographique ZCN
- application du contrôle d’accès fondé sur AUTHID

#### Intérêt pour la sécurité

Il s’agit de la racine de confiance — le code aux privilèges les plus élevés de l’A53. Son flot de contrôle, ses décisions de contrôle d’accès et sa gestion des clés cryptographiques définissent toute la posture de sécurité du sous-système A53.

---

### 4.7 Rings DMA (`a53-pt-rings-*`)

**Fichier :** 1 fichier, 64 KB  
**PA :** 0x7F800000  
**Entropie :** très faible (presque vide)

#### Nature du contenu

Descripteurs de ring buffer DMA pour le transport de commandes/réponses entre le contrôleur MMC et le noyau A53. Ces rings transportent les commandes d’E/S de stockage depuis le côté x86, à travers l’A53, puis en retour.

#### Contenu

La région de 64 KB est presque vide : seules **6 valeurs u64 non nulles** ont été trouvées :

| Valeur | Nombre | Signification |
|---|---|---|
| 0xC0000000 | 4 | pointeurs d’adresse de base des rings |
| 0xC0010000 | 1 | ring avec décalage (probablement ring de réponse) |
| 0x40000001 | 1 | mot d’état/de contrôle du ring |

Cela représente l’**état inactif** de l’infrastructure de ring de commandes. Les rings sont initialisés, mais aucune commande n’était en cours au moment de la capture.

#### Intérêt pour la sécurité

Les descripteurs de ring montrent le mécanisme de transport des commandes DMA. Une capture pendant des E/S de stockage révélerait les structures des commandes, pouvant inclure des tampons de données avant chiffrement ou des références de clés.

#### Utilisation dans le rapport de bug bounty

Documente l’architecture de transport des commandes. Une capture ciblée pendant des E/S actives (par exemple au chargement d’un jeu) fournirait des données nettement plus riches.

---

### 4.8 Registres MMIO IOMMU (`a53-pt-iommummio-*`)

**Fichier :** 1 fichier, 16 KB  
**PA :** 0xFDD88000  
**Entropie :** très faible (presque vide)

#### Nature du contenu

Espace de registres MMIO de l’IOMMU (Syshub) — registres matériels qui contrôlent l’unité de traduction d’adresses. C’est l’interface de configuration du même IOMMU dont les tables de pages sont capturées dans les fichiers `pagetable` et `pagetable2nd`.

#### Contenu

Seulement **2 valeurs non nulles** dans les 16 KB :

| Offset | Valeur | Signification probable |
|---|---|---|
| +0x0018 | 0x1000 | registre de base des tables de pages (alignement de 4 KB) |
| +0x2020 | 0x10 | registre de contrôle/d’état |

#### Intérêt pour la sécurité

Les registres MMIO IOMMU contrôlent la politique de traduction d’adresses. Le contenu clairsemé suggère que la majeure partie du contrôle de traduction passe par les tables de pages elles-mêmes plutôt que par la manipulation des registres MMIO.

---

### 4.9 Pointeur de fin du tampon de trace MMC (`a53-pt-mmtrctail-*`)

**Fichier :** 1 fichier, 16 KB  
**PA :** 0x0BA00000  
**Entropie :** très faible (une seule valeur non nulle)

#### Nature du contenu

Pointeur de fin du tampon de trace/débogage MMC. Le contrôleur MMC de l’A53 maintient un tampon circulaire de trace à des fins diagnostiques ; cette région contient le pointeur d’écriture indiquant l’emplacement de la prochaine entrée de trace.

#### Contenu

Une seule valeur à l’offset 0 :

| Offset | Valeur | Signification |
|---|---|---|
| +0x0000 | 0x40000000 | pointeur de fin du tampon de trace |

La valeur 0x40000000 (offset de 1 GB) suggère que le tampon de trace lui-même réside à une autre adresse physique et que cette région ne contient que le pointeur d’écriture.

#### Intérêt pour la sécurité

Élément de l’infrastructure de trace/débogage de l’A53. Le tampon de trace lui-même (à l’adresse pointée) contiendrait des journaux détaillés des opérations du contrôleur s’il était capturé.

---

### 4.10 Disposition de la mémoire physique côté x86 (`a53-physmap.txt`, `a53-physavail.txt`)

**Fichiers :** 2 fichiers texte, 256 octets au total  
**Format :** paires binaires u64 (base, end)

#### Nature du contenu

Vue de la mémoire physique par le côté x86 (FreeBSD), telle que rapportée par les tableaux noyau `physmap` et `physavail`. Il s’agit des mêmes structures de données que celles utilisées par le noyau FreeBSD pour gérer les allocations de mémoire physique.

#### physmap (160 octets = 10 plages)

Le tableau `physmap` répertorie toutes les régions mémoire physiques visibles par le noyau x86 :

| N° plage | Base | Fin | Taille |
|---|---|---|---|
| 1-10 | 0x40000 | 0x900000000 | plage totale d’environ 36 GB |

Cela couvre l’ensemble de l’espace d’adressage physique hôte, de 256 KB à 36 GB.

#### physavail (96 octets = 6 plages)

Le tableau `physavail` répertorie les plages mémoire disponibles pour allocation (mémoire libre) :

| N° plage | Limite haute | Note |
|---|---|---|
| 1-6 | 0x34C00000 | limite supérieure de mémoire libre à ~845 MB |

#### Résultat clé

**Toutes les allocations A53 que nous avons dumpées se trouvent dans les plages physmap** — c’est la raison fondamentale pour laquelle `kernel_copyout` fonctionne. Les régions mémoire de l’A53 sont des adresses physiques hôte que le noyau x86 peut voir et lire par copie.

Les zones réservées à **0x88100000** et **0x88400000** (où résident les enregistrements DRAM des contrôleurs) sont **absentes de physmap et de physavail**. Cela confirme le modèle d’exclusion côté x86 : ces adresses sont réservées à l’A53 et explicitement exclues de la gestion mémoire physique du noyau x86. Le noyau x86 peut néanmoins les lire via dmap, mais elles ne sont ni gérées ni allouées par FreeBSD.

---

## 5. Carte des adresses physiques

Le schéma suivant présente toutes les régions dumpées dans l’espace d’adressage physique hôte, de la plus basse à la plus élevée :

```
Espace d’adressage physique hôte
===========================

0x06800000 +--------------------------+
           | (non capturé — 2 MB)     |   Mémoire privée MMC
0x06A00000 +--------------------------+   PA de base : 0x06800000
           | fragments mmprivate     |   6.31 MB capturés
           | (zéros/poison/compteurs/|
           |  haute entropie ; inconnu)|
0x0704FFFF +--------------------------+

0x0BA00000 +--------------------------+
           | mmtrctail (16 KB)        |   Pointeur de fin de trace
0x0BA03FFF +--------------------------+

           ... (lacune) ...

0x54000000 +--------------------------+
           | pagetable (primaire)     |   Tables de pages IOMMU
           | 31 fragments, contigus    |   62 MB
           | (PTE + poison + zéros)  |
0x57DFFFFF +--------------------------+

0x58000000 +--------------------------+
           | (non capturé — 20 MB)   |   Tables de pages IOMMU (2e)
0x593FFFFF |                          |    + plage à haute entropie (non classifiée)
0x59400000 +--------------------------+   170 MB capturés
           | fragments pagetable2nd   |
           | (PTE, plage basse)       |
0x5B1FFFFF +--------------------------+
           | (lacune de 2 MB)         |
0x5B400000 +--------------------------+
           | PLAGE À HAUTE ENTROPIE (~60 MB)|
           | identité non résolue      |
0x603FFFFF +--------------------------+
           | mélange de PTE-like/haute entropie |
0x63FFFFFF +--------------------------+

0x7F800000 +--------------------------+
           | rings (64 KB)            |   Descripteurs de rings DMA
0x7F80FFFF +--------------------------+

           ... (lacune jusqu’à >4 GB) ...

0x47F200000+-------------------------+
           | mmdriverparam (320 KB)   |   étiquette d’allocation uniquement
           | haute entropie à 100 %   |   (inconnu)
0x47F24FFFF+-------------------------+

           ... (espace virtuel G6) ...

G6 0x88400000+                            DRAM des contrôleurs
           | ctrl-ctrl_dram_text      |   (adresses G6,
           | ctrl-io_ctrl_dram_text   |    pas des PA hôte)
           | ctrl-mm_ctrl_dram_text   |
           +-------------------------+

0xFDD88000 +--------------------------+
           | iommummio (16 KB)        |   Registres MMIO IOMMU
0xFDD8BFFF +--------------------------+

SRAM (local)+-------------------------+
           | el3-region (160 KB)      |   Code firmware EL3
           +-------------------------+   (local au processeur)
```

---

## 6. Résumé des régions à haute entropie (classification non résolue)

Trois régions importantes à haute entropie ont été repérées dans le jeu de dumps ; leur identité et leurs transformations ne sont pas résolues :

| Région | Taille | Classification | Entropie | Attribution |
|---|---|---|---|---|
| plage à haute entropie pagetable2nd | ~60 MB | Inconnue | H = 7.996-8.000 | Aucun lien établi vers un producteur/consommateur ou un emplacement de clé |
| plage à haute entropie mmprivate | ~2.7 MB | Inconnue | H ~ 8.000 | Aucun lien établi vers un producteur/consommateur ou un emplacement de clé |
| mmdriverparam (fichier entier) | 320 KB | Inconnue | H ~ 8.000 | Identité et transformation du contenu non résolues |

**Total des données à haute entropie dans ces plages :** ~63 MB (~26 % du jeu de dumps). L’entropie seule ne permet pas de les classer comme chiffrées.

### Mécanisme de chiffrement candidat : ZCN AES-XTS (non attribué à ces plages)

Le firmware expose un pipeline cryptographique ZCN qui comprend AES-XTS, mais les éléments disponibles ne relient pas ces plages capturées à son entrée ou à sa sortie. Le mécanisme ci-dessous est une hypothèse, pas une classification des données du dump :

1. Le **moteur cryptographique ZCN** (accélérateur matériel de l’A53) implémente le chiffrement AES-XTS
2. Des interfaces KMB (Key Management Block) apparaissent dans le firmware ; les éléments examinés n’établissent ni le stockage de chaque clé ni son comportement en lecture
3. Le chemin complet d’approvisionnement des clés et leur éventuelle visibilité par logiciel restent à déterminer
4. Le scan documenté n’a trouvé aucun schedule AES correspondant ; cela ne classe pas les plages à haute entropie et ne prouve pas que les clés soient toujours absentes de la mémoire accessible aux logiciels

### Ce qu’il faudrait pour déchiffrer

| Approche | Méthode | Faisabilité |
|---|---|---|
| Extraction KMB | Attaque matérielle des registres de stockage des clés | Nécessite un accès physique au niveau du silicium |
| Oracle ZCN | Utiliser le moteur cryptographique lui-même pour déchiffrer via une manipulation AUTHID | Nécessite l’obtention d’un AUTHID privilégié (axe de recherche actuel) |
| Dérivation de clé | Reconstituer les clés à partir de couples clair/chiffré connus | Aucun couple clair connu disponible ; AES-XTS résiste à cette approche |

Utiliser le moteur ZCN comme oracle de déchiffrement constitue une piste de recherche possible, à condition d’établir indépendamment l’accès aux commandes, la sélection de l’emplacement de clé et l’observabilité de la sortie. Le champ TMR cité ne suffit pas à établir ces conditions.

---

## 7. Références croisées

Cet inventaire renvoie à plusieurs documents d’analyse complémentaires :

| Document | Relation |
|---|---|
| [A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md](A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md) | Mesures d’entropie et limites de classification du contenu des régions dumpées |
| [A53_ZCN_CRYPTO_ENGINE_EN.md](A53_ZCN_CRYPTO_ENGINE_EN.md) | Interfaces cryptographiques ZCN et limites des preuves concernant l’attribution du contenu dumpé et le comportement des clés |
| [A53_FLASH_STORAGE_ARCHITECTURE_EN.md](A53_FLASH_STORAGE_ARCHITECTURE_EN.md) | Interfaces firmware IOC et hypothèses de flux de stockage ; aucun lien avéré avec un producteur des captures à haute entropie |
| [A53_KERNEL_INTERFACE_MAP_EN.md](A53_KERNEL_INTERFACE_MAP_EN.md) | Documentation du protocole SDBGP — couche de transport utilisée pour ces captures via /dev/mp4/dump |
| [A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md](A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md) | Carte maîtresse des adresses physiques côté x86 et A53, indiquant où se situe chaque région dans l’espace d’adressage unifié |
| [X86_A53_RAM_ACCESS_MODEL_EN.md](X86_A53_RAM_ACCESS_MODEL_EN.md) | Analyse des données physmap/physavail, expliquant le mécanisme kernel_copyout fondé sur dmap et le modèle d’exclusion côté x86 de la mémoire A53 |
| [A53_CAMPAIGN_STATE_20261116_EN.md](A53_CAMPAIGN_STATE_20261116_EN.md) | État actuel de la campagne, y compris la piste AUTHID/TMR qui pourrait ouvrir l’accès à un oracle cryptographique ZCN |
| [A53_SECURITY_FINDINGS_EN.md](A53_SECURITY_FINDINGS_EN.md) | Résultats de sécurité issus de l’analyse du firmware, notamment le contrôle d’accès fondé sur AUTHID et les mécanismes de contrôle DVM/SDP |

---

## 8. Annexe : référence des tailles de fichiers

Liste complète des 130 fichiers avec leurs tailles exactes en octets :

| Nom de fichier | Octets | Format lisible |
|---|---|---|
| `a53-ctrl-ctrl_dram_text.bin` | 143,360 | 140 KB |
| `a53-ctrl-io_ctrl_dram_text.bin` | 290,816 | 284 KB |
| `a53-ctrl-mm_ctrl_dram_text.bin` | 102,400 | 100 KB |
| `a53-el3-region.bin` | 163,840 | 160 KB |
| `a53-physavail.txt` | 96 | 96 B |
| `a53-physmap.txt` | 160 | 160 B |
| `a53-pt-iommummio-00000000.bin` | 16,384 | 16 KB |
| `a53-pt-mmdriverparam-00000000.bin` | 327,680 | 320 KB |
| `a53-pt-mmprivate-00200000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00400000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00600000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00800000.bin` | 327,680 | 320 KB |
| `a53-pt-mmtrctail-00000000.bin` | 16,384 | 16 KB |
| `a53-pt-pagetable-00000000.bin` .. `-03c00000.bin` | 2,097,152 each | 2 MB each (x31) |
| `a53-pt-pagetable2nd-01400000.bin` .. `-0be00000.bin` | 2,097,152 each | 2 MB each (x85) |
| `a53-pt-rings-00000000.bin` | 65,536 | 64 KB |
| **Total** | **251,015,424** | **239.39 MB** |

