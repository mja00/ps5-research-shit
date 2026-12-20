# Carte mémoire A53 / x86 des deux côtés — référence maîtresse

**Créé :** 2026-11-16 · **Mis à jour :** 2026-11-17 (audit des preuves de la carte mémoire, résultats de lecture mmu0, notes sur le sous-système IOC)  
**Périmètre :** référence hors ligne des adresses mémoire visibles dans le dump fourni côté x86 et dans le journal de démarrage A53 EL3/EL0. Ce document distingue les espaces d’adressage et indique le niveau de preuve ; il ne suppose pas que des adresses numériques identiques dans des espaces différents désignent le même stockage.

## 1. Résumé exécutif

Les éléments disponibles couvrent au moins quatre domaines d’adressage :

1. **Adresse physique hôte x86 (PA hôte) :** adresses de `physmap` et du manifeste d’allocations utilisé par le code de capture du noyau x86.
2. **Adresse virtuelle du noyau x86 (kernel VA / dmap) :** mapping de la mémoire physique hôte par le noyau hôte. La base d’exécution et certains parcours de tables de pages ont été mesurés lors du démarrage 13.60 capturé ; la base change d’un démarrage à l’autre.
3. **Adresse G6 A53 :** étiquettes d’adresse utilisées par le chargeur A53 / la disposition Syshub pour les régions du firmware et des contrôleurs.
4. **Adresse virtuelle CPU A53 (A53 VA) :** adresse virtuelle de niveau 1 utilisée par le code A53. Le journal EL3 indique explicitement certains mappings VA vers G6.

Le mapper/IOMMU ajoute un autre domaine d’adressage : **IOMA** (adresse fournie au mapper). Le journal donne la base IOMA des tables de pages du mapper, mais les éléments réunis ici n’établissent pas une traduction IOMA vers PA hôte générale pour chaque allocation.

**Éléments établis :** la carte mémoire côté x86 est disponible ici : tableaux bruts `physmap`/`physavail`, plages PA des allocations nommées, base dmap d’exécution mesurée et certains parcours dmap. Nous disposons aussi de certains mappings A53 VA → G6 pour les segments de contrôleur.

**Éléments non établis :** une chaîne complète `x86 PA hôte → mapper IOMA → A53 VA`, une conversion générale confirmée `G6 → PA hôte` ou la racine active des tables de traduction CPU A53. Une exécution matérielle en lecture seule a renvoyé des données non uniformes à une adresse PA hôte candidate élevée (`0x800000000`), mais cela prouve seulement que la PA hôte est lisible ; cela ne prouve pas que les octets sont un alias de la LMA A53 à `0x80000000`.

## 2. Modèle des espaces d’adressage

```text
x86 kernel VA (dmap) ──tables de pages x86 mesurées──> x86 PA hôte ──routage hôte/fabric──> octets DRAM
                                                               ▲
                                                               │ mapping non entièrement reconstitué
A53 CPU VA ──MMU A53 de niveau 1──> adresse A53 G6 ──Syshub/IOMMU───┘
                                      ▲
                                      │ domaine d’entrée mapper distinct
                                  mapper IOMA
```

Les flèches représentent des traductions distinctes. Ne déduisez pas l’une de l’autre uniquement parce que deux valeurs affichées sont identiques. En particulier, une adresse G6 n’est pas automatiquement une PA x86, et un pool de tables de pages du mapper n’est pas automatiquement celui des tables actives de niveau 1 du CPU A53.

## 3. Carte physique côté x86

Les fichiers fournis `a53-physmap.txt` et `a53-physavail.txt` sont des tableaux binaires de paires little-endian 64 bits `(base, end)`. Les intervalles ci-dessous sont semi-ouverts : `[base, end)`.

### 3.1 `physmap` — plages représentées dans la carte physique x86

| Intervalle PA hôte | Taille | Notes |
|---|---:|---|
| `[0x00040000, 0x0006c000)` | 0x2c000 | mémoire basse |
| `[0x00100000, 0x60800000)` | 0x60700000 | comprend les pools de tables de pages capturés et MMPrivate |
| `[0x60c00000, 0x64000000)` | 0x03400000 | |
| `[0x64829000, 0x7a200000)` | 0x159d7000 | |
| `[0x7f800000, 0x7f9d0000)` | 0x1d0000 | comprend l’allocation rings |
| `[0x474600000, 0x47f300000)` | 0x0ad00000 | comprend MMDriverParam |
| `[0x880000000, 0x894380000)` | 0x14380000 | plage physique élevée |
| `[0x895040000, 0x8e0000000)` | 0x4afc0000 | plage physique élevée |
| `[0x8e2000000, 0x8e3200000)` | 0x01200000 | plage physique élevée |
| `[0x8f4000000, 0x900000000)` | 0x0c000000 | plage physique élevée |

Il s’agit de la carte physique hôte brute. `physmap` n’est pas équivalent à `physavail`, et aucun des deux ne garantit à lui seul que les octets lus à une adresse contiendront les données A53 attendues.

### 3.1.1 dmap x86 mesuré pour le démarrage enregistré

Le rapport matériel `DMAP_FINDINGS_REPORT_EN.md` a mesuré la base dmap aléatoire pour ce démarrage :

```text
dmap_base = 0xffffc8e500000000
x86 dmap VA = dmap_base + PA hôte
```

La base est propre à chaque démarrage ; ne la réutilisez pas après un redémarrage. Les parcours de tables de pages enregistrés ont trouvé des mappings identité de 2 MiB pour les PA suivantes :

| PA hôte | dmap VA lors de ce démarrage | Parcours des tables de pages x86 | Résultat de lecture |
|---:|---:|---|---|
| `0x04000000` | `0xffffc8e504000000` | présente, page identité de 2 MiB | lecture réussie |
| `0x15e40000` | `0xffffc8e515e40000` | présente, page identité de 2 MiB | lecture réussie ; octets actifs du tampon de commandes IOMMU |
| `0x1c000000` | `0xffffc8e51c000000` | présente, page identité de 2 MiB | lecture réussie ; octets non nuls de DRAM privée |
| `0x88100000` | `0xffffc8e588100000` | présente, page identité de 2 MiB | lecture réussie, mais les octets renvoyés sont `0xff` |
| `0x88400000` | `0xffffc8e588400000` | présente, page identité de 2 MiB | lecture réussie, mais les octets renvoyés sont `0xff` |
| `0x88420000` | `0xffffc8e588420000` | couverte par la page mappée de 2 MiB | lecture réussie, mais les octets renvoyés sont `0xff` |
| `0x60000000`, `0x64000000` | `0xffffc8e560000000`, `0xffffc8e564000000` | PDE absentes | échec de lecture |

Cela établit le dmap côté CPU x86 pour ces sondes. Cela distingue également **réussite de la traduction** et **données utiles** : l’aperture G6 basse renvoie `0xff`. Une PTE x86 présente ne signifie donc pas que cette aperture contient les octets du firmware A53.

### 3.2 `physavail` — plages marquées comme disponibles par la capture

| Intervalle PA hôte | Taille |
|---|---:|
| `[0x00040000, 0x0006c000)` | 0x2c000 |
| `[0x00100000, 0x34c00000)` | 0x34b00000 |
| `[0x60c00000, 0x64000000)` | 0x03400000 |
| `[0x6482c000, 0x7a200000)` | 0x159d4000 |
| `[0x7f800000, 0x7f9d0000)` | 0x1d0000 |
| `[0x47f200000, 0x47f2e8000)` | 0x0e8000 |

`physavail` et `physmap` répondent à des questions différentes : une plage peut figurer dans `physmap` sans être répertoriée comme disponible. Par exemple, le pool de tables de pages à `0x54000000` figure dans `physmap`, mais se trouve en dehors des intervalles `physavail` listés.

## 4. Fichiers de dump x86 → PA hôte

Le manifeste de capture dans `a53_kernel_lib/main_pt1.c` définit la base et la taille de chaque allocation. Le nom d’un fragment `a53-pt-<name>-<offset>.bin` indique un décalage dans cette allocation ; par conséquent :

```text
PA hôte du fragment = PA de base de l’allocation + offset du nom de fichier
```

| Allocation / famille de fichiers | PA hôte de base | Taille allouée | Notes de capture |
|---|---:|---:|---|
| `pagetable` | `0x54000000` | 0x04000000 (64 MiB) | 31 fragments de 2 MiB présents ; le dernier fragment au décalage `0x03e00000` est absent (62 MiB capturés) |
| `pagetable2nd` | `0x58000000` | 0x0c000000 (192 MiB) | 85 fragments de 2 MiB présents ; les 20 premiers MiB et le fragment interne au décalage `0x03200000` sont absents (170 MiB capturés) |
| `rings` | `0x7f800000` | 0x10000 (64 KiB) | capturé |
| `mmprivate` | `0x06800000` | 0x850000 | capturé à partir du décalage `0x00200000` ; préfixe de l’allocation absent |
| `mmdriverparam` | `0x47f200000` | 0x50000 (320 KiB) | capturé ; entropie élevée, interprétation non résolue |
| `iommummio` | `0xfdd88000` | 0x4000 (16 KiB) | capturé |
| `iommurb` | `0x8a3420000` | 0x2000 (8 KiB) | présent dans le manifeste ; aucun fichier correspondant répertorié dans cet inventaire de dump |
| `sdma0mmio` | `0x027f8000` | 0x4000 (16 KiB) | présent dans le manifeste ; aucun fichier correspondant répertorié dans cet inventaire de dump |
| `sdma0rb` | `0x64844000` | 0x1000 (4 KiB) | présent dans le manifeste ; aucun fichier correspondant répertorié dans cet inventaire de dump |
| `admincmdbuf` | `0x0a200000` | 0x4000 (16 KiB) | présent dans le manifeste ; aucun fichier correspondant répertorié dans cet inventaire de dump |
| `mmtrctail` | `0x0ba00000` | 0x4000 (16 KiB) | capturé |

**Exemple détaillé :** `a53-pt-pagetable2nd-03400000.bin` commence à la PA hôte `0x58000000 + 0x03400000 = 0x5b400000`. Le fragment de 2 MiB occupe `[0x5b400000, 0x5b600000)`, à l’intérieur de l’intervalle `physmap` x86 `[0x00100000, 0x60800000)` répertorié.

### 4.1 Points d’ancrage du mapper/IOMA

Le journal EL3 indique :

| Paramètre | Valeur | Preuve / limite |
|---|---:|---|
| `mm4p_mapper_page_table_ioma` | `0x54000000` | même valeur numérique que la base PA hôte de l’allocation `pagetable` ; point d’ancrage notable, mais l’égalité numérique ne prouve pas la traduction IOMA vers PA hôte complète |
| `mm4p_mm_rings_ioma` | `0x50c00000` | adresse mapper/ring indiquée par EL3 ; ne pas l’assimiler à une PA x86 sans le mapping de pont |
| PA hôte du tampon de commandes IOMMU | `0x15e40000` | consignée comme mémoire hôte, taille 0x2000 dans les notes de campagne |

Les noms des pools et la valeur correspondante `0x54000000` étayent un lien entre le pool capturé et la configuration du mapper. La racine active réelle, le format des entrées et chaque cible traduite doivent encore être reliés avant d’affirmer qu’il s’agit d’une carte complète du mapper.

## 5. Carte des segments côté A53 issue du journal EL3

Les entrées de disposition du journal EL3 associent explicitement des **plages A53 VA** à des **bases G6**. Voici les segments de contrôleur consignés. Les tailles correspondent aux plages réservées/mappées du journal ; les contenus binaires peuvent être plus petits.

| Segment | Plage A53 VA | Plage G6 | Permissions dans la carte de niveau 1 |
|---|---|---|---|
| Texte contrôleur dev | `[0x06000000, 0x06010000)` | `[0x88400000, 0x88410000)` | R-X |
| Données contrôleur dev | `[0x06010000, 0x06020000)` | `[0x88410000, 0x88420000)` | RW- |
| Texte DRAM contrôleur MM | `[0x06400000, 0x06419000)` | `[0x88420000, 0x88439000)` | R-X |
| Texte DRAM contrôleur IO | `[0x06419000, 0x06460000)` | `[0x88440000, 0x88487000)` | R-X |
| Texte DRAM contrôleur | `[0x06460000, 0x06483000)` | `[0x88490000, 0x884b3000)` | R-X |
| Données DRAM contrôleur MM | `[0x06483000, 0x06484000)` | `[0x884c0000, 0x884c1000)` | RW- |
| Données DRAM contrôleur IO | `[0x06484000, 0x06485000)` | `[0x884d0000, 0x884d1000)` | RW- |
| Données DRAM contrôleur | `[0x06485000, 0x06495000)` | `[0x884e0000, 0x884f0000)` | RW- |

Pour ces entrées, la relation A53 VA vers G6 est linéaire dans chaque plage : `G6 = base G6 consignée + (A53 VA - base A53 VA consignée)`. Il s’agit d’une relation **dans le modèle d’adressage A53**. Elle ne fournit pas de PA hôte.

Autres points d’ancrage du journal :

| Région | A53 VA / adresse source | Cible G6 | Notes |
|---|---:|---:|---|
| Code fixe MM | `0x04c00000` | `0x00000000` | mapping de segment consigné ; n’affirme pas une PA x86 |
| Mapping croisé du code IO | `0x04e28000` | `0x885b7000` | consigné sous `IO_CODE CROSS MAPPING` |
| Code partagé | `0x0501b000` | `0x885aa000` | segment de code partagé consigné |
| Page Syshub EL3 | — | `0x88000000 + 0x00400000` | fenêtre de disposition |
| Page Syshub EL0 | — | `0x88400000 + 0x00400000` | fenêtre de disposition contenant les segments de contrôleur ci-dessus |
| Ancrage DRAM privée A53 | — | PA hôte `0x1c000000` | `m_offSyshubIfDramPriv4K = 0x18000` ; ancrage PA hôte explicite, pas une règle générale de traduction G6 |

## 6. Ce que les fichiers `a53-ctrl-*` nous apprennent — et ne nous apprennent pas

L’analyse d’entropie identifie les trois contenus `a53-ctrl-*` comme des enregistrements répétés d’allocations de processus de jeu actifs (pas d’enregistrement `0x178`), contenant des noms et des champs d’adresse, notamment des VA noyau et des valeurs de type PA. Ils sont donc utiles comme **index d’allocations de processus** : ils peuvent associer des noms tels que des heaps/modules aux adresses consignées.

À eux seuls, ils ne constituent pas les tables de pages de niveau 1 du CPU A53, et leurs noms de fichier ne prouvent pas que les octets ont été lus dans le segment G6 portant le nom correspondant. L’exécution distincte `a53-dump-1360.txt` consigne des échecs de lecture directe (`st=0x20`) aux adresses G6 `0x88100000` et `0x88400000+`. Tant que la provenance d’acquisition des trois fichiers n’est pas reliée à un chemin de lecture réussi, il faut traiter leur contenu et la disposition G6 consignée comme des éléments distincts.

Traitez les noms de processus de jeu et les enregistrements d’adresses comme du contenu sensible de la capture ; cette référence ne reproduit volontairement pas la liste complète des enregistrements.

## 7. Résumé du contenu du dump fourni

| Famille de données | Contenu observé | État du mapping |
|---|---|---|
| `pagetable` | pages clairsemées de type mapper/table de pages, zéros et régions empoisonnées par `0x12` | PA hôte connue ; racine CPU active non établie |
| `pagetable2nd` | pages clairsemées mixtes et grande région à haute entropie | PA hôte connue ; la région à haute entropie n’est pas identifiée comme du texte brut compressé |
| `mmprivate` | zones nulles/clairsemées, compteurs de contrôleur changeants et données à haute entropie | PA hôte connue ; structures internes partiellement classifiées seulement |
| `mmdriverparam` | 320 KiB, haute entropie sur toute la plage ; aucun en-tête de compression standard trouvé | PA hôte connue ; identité et transformation du contenu non résolues ; compression/chiffrement/scrambling non prouvés |
| `rings`, `iommummio`, `mmtrctail` | essentiellement inactifs/presque vides au moment de la capture | PA hôte connue là où la capture existe |
| `a53-el3-region.bin` | 160 KiB correspondant largement octet pour octet au début de la capture SRAM, avec de petites différences dans les données d’exécution | chevauchement image SRAM/EL3 ; ne constitue pas un résultat de décompression DRAM-vers-SRAM |
| `a53-ctrl-*` | enregistrements d’allocations répétés selon l’analyse d’entropie | index d’allocations de processus ; pas une racine MMU A53 |

L’entropie mesurée ne permet pas de distinguer le chiffrement d’un flux compressé codé entropiquement. Aucun conteneur/en-tête standard n’a été trouvé, et une taille d’allocation de 320 KiB ne prouve ni un ratio de compression ni une taille de sortie. Le candidat doit rester **non classifié** tant qu’un format n’est pas vérifié ou qu’un décodage n’est pas validé indépendamment.

## 8. Références SRAM → DRAM 13.60 trouvées dans Ghidra

La reconstruction SRAM 13.60 `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf` a été analysée séparément de la référence 1.00 avec symboles. Ghidra signale **508 références** du code SRAM chargé vers l’intervalle A53 VA `[0x06400000, 0x06495000)`, que le journal EL3 13.60 répartit sur les segments DRAM des contrôleurs :

| Plage A53 VA cible | Région consignée | Références Ghidra depuis la SRAM |
|---|---|---:|
| `[0x06400000, 0x06419000)` | texte DRAM contrôleur MM | 71 (53 appels, 6 sauts, 11 références de données, 1 appel calculé) |
| `[0x06419000, 0x06460000)` | texte DRAM contrôleur IO | 118 (107 appels, 7 sauts, 4 lectures) |
| `[0x06460000, 0x06483000)` | texte DRAM contrôleur | 310 (307 appels, 3 sauts) |
| `[0x06483000, 0x06484000)` | données DRAM contrôleur MM | 0 |
| `[0x06484000, 0x06485000)` | données DRAM contrôleur IO | 9 lectures |
| `[0x06485000, 0x06495000)` | données DRAM contrôleur | 0 |

Il s’agit de références directes du code vers les mappings **A53 VA** consignés au démarrage. Par exemple, `FUN_04c010f0` en SRAM contient des appels directs vers `0x0647xxxx` et `0x06402xxx` ; ils aboutissent dans les plages VA consignées du texte contrôleur et du texte contrôleur MM. Cela constitue un lien d’**adresse** SRAM-vers-DRAM concret, indépendant de l’hypothèse PA hôte ×16.

### 8.1 Fichiers DRAM candidats chargés dans un projet Ghidra distinct

Les trois fichiers `a53-ctrl-mm_ctrl_dram_text.bin`, `a53-ctrl-io_ctrl_dram_text.bin` et `a53-ctrl-ctrl_dram_text.bin` ont exactement les tailles des plages consignées (`0x19000`, `0x47000` et `0x23000`). `main_firmware6.c` indique leurs adresses de lecture x86 candidates : `0x884200000`, `0x884400000` et `0x884900000`. Un projet Ghidra distinct a été créé dans `C:\tmp\ghidra_projects\A53_LINK_GHIDRA.gpr` ; il contient des blocs mémoire séparés à ces PA hôte candidates et des copies diagnostiques aux adresses A53 VA. Les blocs A53 VA sont nommés `A53VA_X16_CAND_*` et explicitement marqués comme des **alias ×16 non vérifiés**.

Il existe un avertissement important de cohérence : les trois fichiers candidats contiennent des données de tables/enregistrements d’allocation, et non du texte de contrôleur AArch64 reconnaissable (le recensement existant n’a trouvé aucun prologue `STP x29,x30`). Par exemple, des branches SRAM ciblent `0x06471f58` et `0x0647bd48`, qui se trouvent dans la plage VA consignée du texte contrôleur. Cette dernière adresse correspond au décalage de fichier `0x1bd48` ; les octets commencent par `28 00 00 4c 40 00 00 00 48 bb 94 00 f0 ee bf 00`, ce qui ressemble à un enregistrement, pas au corps d’une fonction AArch64. Les longueurs de fichiers et plages numériques concordent donc, mais les octets **ne valident pas encore** que ces fichiers soient les octets sous-jacents exécutés à ces A53 VA. Conservez l’alias VA à titre diagnostique ; ne l’affirmez pas comme le mapping CPU réel.

### 8.2 Apport des symboles 1.00

L’ELF 1.00 symbolisé nomme la famille de code correspondante (`mm_controller_dram_entry`, `io_controller_dram_entry`, `controller_dram`, `mmu_el0_common_phase2` et des fonctions auxiliaires page-table/Syshub). Ces noms aident à interpréter les appels SRAM 13.60, mais les adresses 1.00 ne doivent pas être reportées sur 13.60 au moyen d’un décalage fixe. L’image SRAM 13.60 a des adresses/agencements de fonctions différents ; seules trois fonctions avaient une correspondance exacte de tous leurs octets lors du premier scan inter-images. Un transfert général de symboles n’est donc pas établi.

## 9. Correspondances entre cartes et liens non résolus

| Lien | État | Pourquoi |
|---|---|---|
| nom de fichier dump + décalage → PA hôte x86 | **Établi pour les allocations listées dans le manifeste** | manifeste base/taille dans `main_pt1.c` et convention de nommage des fichiers |
| PA hôte → couverture `physmap` x86 brute | **Établi pour les intervalles répertoriés** | tableaux binaires d’intervalles décodés dans le rapport d’entropie |
| PA hôte → dmap VA / PTE x86 | **Établi pour les sondes mesurées lors du démarrage enregistré** | base d’exécution et parcours sélectionnés dans `DMAP_FINDINGS_REPORT_EN.md` ; base aléatoire à chaque démarrage |
| lecture dmap x86 → octets A53 attendus | **Non impliqué par la présence d’une PTE** | plusieurs sondes dans l’aperture G6 basse mappée n’ont renvoyé que `0xff` |
| A53 VA → G6 pour les segments de contrôleur listés | **Établi par le journal EL3** | disposition explicite des segments et entrées de mapping de niveau 1 |
| code SRAM 13.60 → plages VA DRAM des contrôleurs A53 | **Établi comme références statiques** | 508 références Ghidra dans les plages de contrôleur consignées ; octets cibles absents de l’ELF SRAM |
| G6 → PA hôte, en général | **Inconnu** | aucune table de traduction Syshub complète dans ces éléments ; `GET_SYSHUB_TLB` était vide lors de l’exécution de production consignée |
| PA hôte candidate `0x800000000` pour LMA A53 `0x80000000` | **Lecture confirmée ; alias non résolu** | le dmap x86 a renvoyé 64 KiB d’octets mixtes (4 KiB nuls, le reste à haute entropie) ; cela ne prouve pas qu’il s’agit du support de la LMA A53 ou de ciphertext. Lectures des candidates voisines : tout-FF à `0x880000000` et tout-00 à `0x802000000` |
| mapper IOMA → PA hôte pour chaque allocation | **Inconnu / seuls certains points d’ancrage** | points d’ancrage IOMA présents, mais aucun parcours complet et validé des tables de pages mapper actives n’est fourni ici |
| pages `pagetable` capturées → racine active des tables de traduction CPU A53 | **Inconnu** | TTBR/racine active et propriété des tables non démontrés |
| enregistrement d’allocation x86 → alias A53 VA | **Inconnu pour chaque enregistrement** | les enregistrements d’allocations de jeu et les mappings VA des contrôleurs sont des structures différentes |

L’arithmétique ×16 produit les PA hôte candidates suivantes (hypothèses diagnostiques, pas des traductions retenues) :

| A53 VA | G6 consignée | PA hôte candidate (valeur numérique `G6 × 16`) | État |
|---:|---:|---:|---|
| `0x06400000` | `0x88420000` | `0x884200000` | numériquement dans la `physmap` x86 haute ; alias non vérifié |
| `0x06000000` | `0x88400000` | `0x884000000` | numériquement dans la `physmap` x86 haute ; alias non vérifié |
| — | `0x88100000` (adresse de chargement ELF A53) | `0x881000000` | numériquement dans la `physmap` x86 haute ; alias non vérifié |

Ce mapping reste non résolu. Les sondes x86 non mises à l’échelle à `0x88100000`/`0x88400000` ont renvoyé `0xff` ; une candidate numérique ×16 a renvoyé des données, mais leur contenu et leur relation de support avec l’A53 ne sont pas identifiés. Les captures `a53-ctrl-*` contiennent des enregistrements d’allocation structurés, pas des instructions de contrôleur reconnaissables ; ni ce constat ni l’absence d’un motif de prologue commun `STP x29,x30` ne prouvent un scrambling matériel ou un chiffrement.

**Mise à jour matérielle (STRIKE 4 / `a53_mmu0`, 2026-11-17, testeur Axelv) :** la sonde dmap de six PA candidates a renvoyé :
- `0x800000000` (candidate numérique ×16 pour la LMA `0x80000000`) : **lisible** — capture de 64 KiB (`a53-mmu0-el3loader_x16.bin`) : 4 KiB de zéros, puis 60 KiB de données à haute entropie, sans correspondance `STP x29,x30`. C’est la première lecture d’octets autres que FF à cette PA candidate. Les octets n’ont pas été identifiés comme firmware, ciphertext ou alias A53 ; un simple comptage de motifs de prologue ne permet pas de les classifier.
- `0x88000000` et `0x880000000` (racine TTBR0_EL3 du code de reset 1.00, deux vues) : mappées mais tout-FF — la racine reste illisible depuis x86.
- `0x80000000` (directe) : tout-FF ; `0x802000000` (×16 de la LMA ctrl.dev) : tout-00 (mappée, vide) ; `0x80200000` (directe) : tout-FF.
- Registres TLB Syshub `0x03230000` via le transport de débogage : **refusés pour les trois mem_types testés** (0x020000/0x020200/0x020100, statut 0xffffffff) — les fenêtres de débogage testées n’atteignent pas la MMIO A53.
- SRAM `0x2180..0x21e0` sur 13.60 : code d’exécution, PAS le codage de configuration MMU du reset 1.00 (`mov x1,#0x88000000` absent) — la disposition des sections 1.00 ne se transpose pas aux décalages de fenêtre SRAM 13.60.

À noter également : la tête de section `.text.el3.loader` de la référence 1.00 (offset fichier 0x40000) contient elle-même des **données de tables de pages** — des descripteurs `0x88001003…0x88005003` (tables → `0x88001000..0x88005000`), ainsi que des entrées de blocs `0x80000001` (→ PA `0x80000000`) et `0xc0000001` — autrement dit, le chargeur embarque sa propre image de tables de niveau 1 pour installation à la racine TTBR0 `0x88000000`. Cela relie dans une même structure la racine, les sous-tables et le bloc de l’image firmware `0x80000000`.

**Note d’audit sur les artefacts cross-reference de Claude (2026-11-17) :** `workbench/a53_crossref.py::map_g6_to_host_pa()` renvoie explicitement `None` jusqu’au décodage des champs Syshub actifs et de leur granularité. Une version antérieure du rapport généré étiquetait à tort une relation G6-vers-PA-hôte « CONFIRMED » ; le rapport et son générateur ont été corrigés pour marquer la chaîne comme non résolue. Les valeurs ×16 de `main_firmware6.c` restent des hypothèses de capture ; `a53_mmu0` établit des résultats de lecture à des PA hôte candidates, pas une traduction générale. La transformation d’adresse bit 19 de l’assistant DMA du firmware ne prouve pas non plus que la sortie de `kernel_copyout()` x86 soit scramblée matériellement.

## 10. Transmission à Claude : plan d’investigation hors ligne (2026-11-17)

**État de la transmission (2026-11-17) :** Claude a produit `workbench/A53_CROSSREF_EVIDENCE.md` et ajouté l’analyse IOC/ZCN. Cet audit a repris la classification utile des enregistrements d’allocation et les étiquettes de fonctions, tout en rétrogradant les affirmations non étayées sur une règle générale G6→PA-hôte/×16 et sur le scrambling matériel. Une PA hôte candidate a été lue avec succès, mais l’alias reste non vérifié.

### Objectif

Déterminer quels fichiers capturés côté x86, le cas échéant, correspondent aux plages VA DRAM des contrôleurs A53 13.60 référencées par l’image SRAM. Utiliser l’ELF `a53_dwarf`, riche en symboles, pour comprendre le chemin du chargeur et repérer le code pertinent, puis valider toute correspondance d’adresse 13.60 proposée par rapport aux octets réels et à la provenance de capture. Une question secondaire est de savoir si le blob `mmdriverparam` de 320 KiB est une image compressée, des données chiffrées ou une autre allocation ; sa taille et son entropie ne suffisent pas à trancher.

### Éléments de départ dans cet espace de travail

| Artefact | Emplacement | Rôle / limite |
|---|---|---|
| Référence A53 riche en symboles | `a53_dwarf` | image de référence ELF64 little-endian AArch64 ; chaînes contenant `Install Image from SRAM to G6`, `boot_config_dram_entry`, `mm_controller_dram_entry`, `io_controller_dram_entry` et `controller_dram`. À traiter comme référence de symboles/noms et de comportement, pas comme image 13.60 ni comme preuve de report d’adresses. |
| Reconstruction SRAM 13.60 | `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf` (également snapshot B) | image SRAM de la version ciblée ; l’analyse statique a trouvé 508 références dans les plages VA DRAM des contrôleurs A53 indiquées dans le journal. |
| Allocations capturées côté x86 | `E:\Download\Nouveau dossier\dump\` | comprend `a53-ctrl-{mm,io,ctrl}_dram_text.bin`, `a53-el3-region.bin` et `a53-pt-mmdriverparam-00000000.bin` ; vérifier tailles, hashes, métadonnées de capture et intégrité des fichiers avant de considérer leur contenu comme du firmware. |
| Source de capture et hypothèses d’adresses | `a53_kernel_lib/main_firmware6.c`, `a53_kernel_lib/main_firmware3.c` | montre que les plages `a53-ctrl-*` ont été lues à des PA hôte candidates calculées en multipliant les adresses G6 consignées par 16. C’est l’hypothèse à étudier, pas une traduction validée. |
| Journal de démarrage et disposition des segments 13.60 | `workbench/hw-capture/a53-el3-log.txt` | source des plages de segments A53 VA/G6 et des mappings au démarrage. |
| Résultats de cross-reference Ghidra | `C:\tmp\a53_1360_refs.csv`, `C:\tmp\a53_1360_functions.jsonl` ; projet `C:\tmp\ghidra_projects\A53_LINK_GHIDRA.gpr` | artefacts d’analyse antérieurs, s’ils existent toujours. Le projet contient des blocs candidats diagnostiques ; `A53VA_X16_CAND_*` est explicitement non vérifié et ne doit pas être cité comme un mapping réel. |

### Séquence d’analyse recommandée

1. **Inventorier et préserver la provenance.** Consigner taille et SHA-256 de chaque dump et ELF pertinent. Relire le manifeste/le code de capture pour calculer la PA source exacte de chaque fichier, la longueur demandée, la longueur réellement transférée et le type mémoire. Distinguer les captures réussies des sorties remplies de zéros ou issues d’une lecture échouée.
2. **Analyser le chemin de chargement/décodage dans `a53_dwarf`.** Examiner sections ELF, symboles, relocalisations et références croisées dans Ghidra. Partir de la chaîne `Install Image from SRAM to G6` et des symboles de chargeur/démarrage ci-dessus ; trouver les fonctions qui y font référence puis suivre pointeurs de tampons, plages source/cible, longueurs et appels de copie, relocalisation, chiffrement ou décompression. Consigner ce que le code prouve pour cette image de référence et ce qui doit encore être confirmé en 13.60. Ne chercher les chemins Kraken/ZDE/A53IO que si les appelants et arguments appuient cette interprétation.
3. **Utiliser les symboles de référence pour nommer le comportement, pas pour transplanter les adresses.** Faire correspondre les fonctions 1.00 avec la SRAM 13.60 selon la similarité des instructions/fonctions, la structure du flot de contrôle, les constantes et les relations d’appel. Ne pas appliquer de décalage global ou fixe. Rapporter séparément les correspondances exactes et les correspondances sémantiques provisoires.
4. **Résoudre les 508 références sortantes.** Regrouper les références SRAM d’appel/saut/données par cible et appelant. Pour les cibles de branche directe dans `[0x06400000, 0x06495000)`, extraire les décalages attendus relatifs à la cible et déterminer si chaque cible est un point d’entrée, une cible d’appel interne ou une donnée. Vérifier les octets candidats à l’offset de segment correspondant comme instructions AArch64 et suivre leur flot de contrôle. L’exemple actuel `0x0647bd48` → offset fichier `0x1bd48` pointe sur des octets ressemblant à un enregistrement ; déterminer si cela réfute la capture candidate, indique un mauvais segment/fichier/décalage ou révèle une corruption/obsolescence de la capture.
5. **Réconcilier les captures de données avec les domaines d’adressage.** Analyser les enregistrements d’allocation et les données capturées des tables mapper/page en utilisant les définitions de structures récupérées dans le code. Garder distincts PA hôte, x86 dmap VA, A53 VA, G6 et mapper IOMA. N’accepter un alias PA-hôte↔G6 qu’après une traduction validée ou des éléments octet pour octet/sémantiques reliés au même démarrage et à la même capture.
6. **Évaluer séparément le blob de 320 KiB.** Le comparer aux régions SRAM/ELF connues et aux plages source/cible du chargeur. Ne tester des décodeurs candidats que si le code permet d’identifier un format ou un chemin matériel. Une entropie élevée, la taille exacte de l’allocation et des ratios approximatifs de 2:1 ne prouvent pas la compression. Distinguer compression brute, compression suivie de chiffrement et données sans rapport.

### Résultat requis

Fournir un tableau de preuves concis comprenant : affirmation, fichier source et offset/adresse, méthode, résultat, confiance et dépendance suivante. Indiquer explicitement si un fichier candidat peut être chargé dans Ghidra à son A53 VA consigné avec ses octets sous-jacents. Dans le cas contraire, identifier la première contradiction et l’étape de capture ou de traduction manquante la plus probable. Étiqueter explicitement les hypothèses ; ne pas modifier les images firmware ni produire/exécuter de payload matériel dans le cadre de cette tâche hors ligne.

### Tâche prête à transmettre à Claude

> Poursuivre l’investigation hors ligne de la carte mémoire SRAM-vers-DRAM A53 13.60 dans `E:\Projects\github\secret`. Lire d’abord `docs/A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md`. Utiliser `a53_dwarf`, référence AArch64 riche en symboles, pour suivre le chemin du chargeur « Install Image from SRAM to G6 » et la configuration DRAM des contrôleurs pertinente, puis comparer le comportement à `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf`. Étudier les 508 références SRAM dans la VA A53 `[0x06400000,0x06495000)` et les captures candidates dans `E:\Download\Nouveau dossier\dump\`. En particulier, expliquer pourquoi l’offset candidat x16 `0x1bd48` contient des octets ressemblant à un enregistrement alors qu’une cible d’appel SRAM directe à VA `0x0647bd48` semble devoir contenir du code. Vérifier la provenance de capture et les traductions réelles ; ne pas supposer G6×16, ne pas transférer les symboles 1.00 par décalage fixe et ne pas classer `mmdriverparam` comme compressé à partir de l’entropie/taille seules. Fournir un tableau de preuves avec sources et offsets, niveaux de confiance et prochaine étape la plus utile. Travailler hors ligne ; ne pas modifier les images firmware ni exécuter un payload console. Mettre le document à jour avec les résultats et conserver comme non résolues les affirmations qui le restent.

## 11. Carte mémoire du sous-système IOC et registres matériels (2026-11-17)

### 11.1 Segment texte DRAM IOC — identification des fonctions confirmée

Le sous-système IOC (contrôleur IO / flash NVMe) occupe le deuxième segment de texte DRAM :

| Segment | Plage A53 VA | Plage G6 | Taille | Nombre de fonctions |
|---|---|---|---|---|
| Texte DRAM contrôleur IO | `[0x06419000, 0x06460000)` | `[0x88440000, 0x88487000)` | 0x47000 (284 KiB) | 118 références depuis la SRAM |

Les fonctions SRAM dans `[0x04C16000, 0x04C1BFFF]` contiennent le code du contrôleur IOC. Le dump matériel à `[0x04E28000, 0x04E28FFF]` contient des fonctions auxiliaires IOC chargées via le `IO_CODE CROSS MAPPING` à G6 `0x885B7000`.

### 11.2 Registres matériels du contrôleur NVMe

Identifiés par décompilation des fonctions IOC dans la SRAM 13.60 :

| Adresse registre | Largeur | Fonction | Identifié dans |
|---|---|---|---|
| `0x04468800` | 32 bits | Config. contrôleur NVMe 1 | `IOC_nvmControllerEnable` (0x04C16994) |
| `0x04468804` | 32 bits | Config. contrôleur NVMe 2 (désactivation) | `IOC_nvmControllerEnable` |
| `0x04468808` | 32 bits | Config. contrôleur NVMe 3 | `IOC_nvmControllerEnable` |
| `0x0446880C` | 32 bits | Config. contrôleur NVMe 4 | `IOC_nvmControllerEnable` |
| `0x04468810` | 32 bits | État du contrôleur NVMe | `IOC_execute` (0x04C18710) |
| `0x04468814` | 32 bits | Config. contrôleur NVMe 5 | `IOC_nvmControllerEnable` |

Ces registres se trouvent dans l’espace MMIO mappé par Syshub. La base `0x04468800` n’apparaît pas dans la table Syshub TLB existante (section 1 du rapport cross-reference), ce qui suggère qu’elle est mappée par une entrée TLB absente de la décompilation de `syshub_init_all`, ou par une aperture matérielle fixe.

### 11.3 Registres matériels du moteur MMC/IOMMU (mis à jour)

Registres identifiés précédemment, avec attribution de fonction désormais confirmée :

| Adresse registre | Largeur | Fonction | Identifié dans |
|---|---|---|---|
| `0x02010058` | 32 bits | Minuterie 64 bits (mot faible) | `hw_timer_read_64` (0x04C014AC), `IOC_hwTimerRead64` (0x04C184AC) |
| `0x0201005C` | 32 bits | Minuterie 64 bits (mot fort) | Même chose |
| `0x02001000` | 32 bits | État DMA (bit 1 = terminé) | `engine_polling_loop` (0x04C0C9B8) |
| `0x02002000` | 32 bits | État moteur (bit 1 = service requis) | `engine_polling_loop` |
| `0x02060010` | 32 bits | Compteur de complétion 2 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x02060018` | 32 bits | Doorbell / index de tête CQ | `engine_polling_loop`, `IOC_processNvmCompletions` |
| `0x020C1000` | 32 bits | Registre de configuration (bit 31) | `hw_register_setup` (0x04C02044) |
| `0x020C7000` | 32 bits | Compteur de complétion 1 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x02290298` | 32 bits | Compteur de complétion 3 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x022902F8` | 32 bits | Indicateurs d’erreur (motif 0x800C0000) | `engine_polling_loop` |
| `0x10271880` | 32 bits | Registre de base | `hw_register_setup`, `IOC_execute`, `IOC_executeCommands` |

**Remarque :** trois compteurs de complétion (`0x020C7000`, `0x02060010`, `0x02290298`) sont partagés entre la boucle de scrutation du moteur MMC et le traitement des complétions IO NVMe IOC. Le `min()` des trois détermine l’index de complétion réel. Cela confirme que les deux sous-systèmes partagent le même mécanisme matériel de complétion.

### 11.4 Autorisation AUTHID — disposition mémoire de la structure `softc`

La structure `softc`, partagée entre les sous-systèmes MMC et IOC, contient l’état d’autorisation de sécurité par processus :

| Décalage | Taille | Champ | Utilisation |
|---|---|---|---|
| `+0x4A8` | 4 | Bitmap des commandes en cours d’exécution | champ de 11 bits (masque 0x7FF) |
| `+0x4B0` | 8 | Bitmap des permissions de canal | masque de 26 bits (& 0x3FFFFFF) — contrôle d’accès par canal |
| `+0x4B8` | 8 | AUTHID / indicateurs de capacité | MMC : AUTHID depuis ucred+0xBC à l’ouverture ; IOC : 0x1000=lecture, 0x2000=écriture |
| `+0x4D0` | 8 | Bitmap des canaux actifs | suit les canaux ayant des tâches en attente |
| `+0x4D8` | 8 | État du ring de complétion NVMe | utilisé par IOC_processNvmCompletions |
| `+0x4EC` | 4 | Adresse de base de complétion NVMe | base physique de la CQ NVMe |
| `+0x4FC` | 8 | Paramètre de configuration | transmis au contexte d’exécution IOC |
| `+0x504` | 4 | Paramètre de configuration 2 | transmis au contexte d’exécution IOC |

Le contrôle d’autorisation à `softc+0x4B0`/`+0x4B8` est vérifié par **4 contrôles AUTHID** (confirmés le 2026-11-17) :
- Dispatch MMC : `authid_gate_cmd_dispatch` (0x04C02458) — contrôle map/unmap/remap IOMMU
- Complétion MMC : `MMC_completionAuthidGate` (0x04C02328) — contrôle le chemin de complétion (risque TOCTOU : même `softc` non protégé, sans verrou entre dispatch et complétion)
- Dispatch IOC : `IOC_authidGatedFlashDispatch` (0x04C19124) — contrôle lecture/écriture flash NVMe
- Pipeline IOC : `IOC_executePipelineLoop` (0x04C19254) — contrôle au niveau du pipeline

Cette structure réside dans une mémoire accessible à l’A53 en EL3. Aucun mécanisme d’intégrité (HMAC, checksum) n’a été observé dans le code décompilé.

### 11.5 Disposition mémoire de l’objet contrôleur IOC (d’après la décompilation du dump matériel DRAM)

L’objet IoController s’étend sur au moins `0x3EDC+` octets :

| Plage d’offsets | Contenu |
|---|---|
| `+0x0140 — +0x02C0` | champs de contexte référencés par IOC_execute |
| `+0x02C0 — +0x02E4` | entrée d’état du contrôleur NVMe |
| `+0x0300 — +0x03B0` | structures de contrôle des rings, rings de commandes, tableaux d’état du pipeline |
| `+0x03B0 — +0x0410` | contextes des rings (A, B, C) |
| `+0x0410 — +0x0480` | transfert DMA, ring de complétion, indicateurs de contrôle, ring auxiliaire |
| `+0x0480 — +0x0508` | contexte d’autorisation, bitmap AUTHID, indicateurs de capacité, état du pipeline |
| `+0x0508 — +0x076C` | contexte d’erreur/audit |
| `+0x076C` | état d’arrêt du pipeline (& 7, valeur 5 arrête la boucle) |
| `+0x11BF — +0x11E0` | configuration de file NVMe, bitmap de partition NSID |
| `+0x1304 — +0x1556` | données de compteur de bande passante (pas 0xC) et index (pas 2) |
| `+0x3C8C — +0x3C96` | paires de capacité de file NVMe |
| `+0x3EDC` | indicateurs de validation de plage flash (bit 2 = activation) |

### 11.6 Carte des fonctions SRAM — sous-système IOC (36 fonctions)

| Adresse SRAM | Overlay el3_dump | Symbole nommé | Sous-système |
|---|---|---|---|
| `0x04C16994` | `0x116994` | IOC_nvmControllerEnable | Init NVMe |
| `0x04C169F0` | `0x1169F0` | io_controller_dram_entry | Démarrage |
| `0x04C17098` | `0x117098` | IOC_ringInit | Ring buffer |
| `0x04C1712C` | `0x11712C` | IOC_ringInsertFreeElement | Ring buffer |
| `0x04C17168` | `0x117168` | IOC_hashTableInsert | Table de hachage |
| `0x04C17244` | `0x117244` | IOC_ringRemoveFreeElement | Ring buffer |
| `0x04C17280` | `0x117280` | IOC_hashTableLookup | Table de hachage |
| `0x04C172F4` | `0x1172F4` | IOC_hashTableFind | Table de hachage |
| `0x04C173B0` | `0x1173B0` | IOC_hashTableRemove | Table de hachage |
| `0x04C184AC` | `0x1184AC` | IOC_hwTimerRead64 | Minuterie |
| `0x04C184D0` | `0x1184D0` | IOC_processNvmCompletions | CQ NVMe |
| `0x04C185F0` | `0x1185F0` | IOC_updateForNvmIoCompletions | CQ NVMe |
| `0x04C18710` | `0x118710` | IOC_execute | **Tick principal** |
| `0x04C1882C` | `0x11882C` | IOC_executeCommands | **Boucle de commandes** |
| `0x04C18FFC` | `0x118FFC` | IOC_ringReadEntry | Ring buffer |
| `0x04C19028` | `0x119028` | IOC_ptdmaVqProcessCompletions | PTDMA |
| `0x04C19124` | `0x119124` | IOC_authidGatedFlashDispatch | **Sécurité** |
| `0x04C19254` | `0x119254` | IOC_executePipelineLoop | Pipeline |
| `0x04C1ABA4` | `0x11ABA4` | IOC_commandDispatch10way | Dispatch |
| `0x04E28110` | (dump matériel) | IOC_nvmDriverIsSqSpaceAvailable | SQ NVMe |
| `0x04E281C4` | (dump matériel) | IOC_ptdmaPutCommandCopy | PTDMA |
| `0x04E28264` | (dump matériel) | IOC_clearNsidPartitionBit | Partition |
| `0x04E2829C` | (dump matériel) | IOC_dmaReadCmdDiscard | DMA |
| `0x04E282C4` | (dump matériel) | IOC_NvmSubmissionQueue_putSqe | SQ NVMe |
| `0x04E282D0` | (dump matériel) | IOC_setCommandRingExecutingCommandCompleted | Commande |
| `0x04E28334` | (dump matériel) | IOC_setPipelineCommandDataHeaderState | Pipeline |
| `0x04E28398` | (dump matériel) | IOC_validateFlashRange | **Sécurité** |
| `0x04E28444` | (dump matériel) | IOC_setIoDeviceOpBitmap | Opérations périphérique |
| `0x04E284C8` | (dump matériel) | IOC_sramCacheRefDecrement | Cache |
| `0x04E28510` | (dump matériel) | IOC_ringElementAddress | Ring buffer |
| `0x04E28540` | (dump matériel) | IOC_flashBlockSizeDecode | Flash |
| `0x04E285B8` | (dump matériel) | IOC_isNvmQueueSpaceAvailable | File d’attente NVMe |
| `0x04E28618` | (dump matériel) | IOC_isDeviceChannelReady | Périphérique |
| `0x04E28658` | (dump matériel) | IOC_getCommandRingEntryPipelineId | Pipeline |
| `0x04E28688` | (dump matériel) | IOC_allocateFlashCommand | Flash |
| `0x04E286CC` | (dump matériel) | IOC_bandwidthCounterUpdate | Bande passante |

## 12. Suite hors ligne recommandée

1. Réconcilier les offsets de fichiers réels et les fragments manquants avec le manifeste d’allocations, puis annoter chaque fichier avec son intervalle PA hôte.
2. Analyser les tables mapper capturées au moyen d’un format confirmé par le code firmware correspondant ; identifier la racine/le contexte actif avant d’interpréter les entrées comme des mappings.
3. Corréler chaque entrée mapper décodée avec les enregistrements d’allocation des contrôleurs et les intervalles physiques x86.
4. Garder à part les parcours de niveau 1 CPU A53 ; identifier le TTBR/la racine et le contexte concernés au lieu de supposer que le pool mapper est cette racine.
5. Résoudre la contradiction entre les appels directs SRAM vers les plages VA des contrôleurs et les octets ressemblant à des tables dans les fichiers candidats x16 avant d’attribuer ces octets comme contenu sous-jacent des segments VA A53.

Aucune action matérielle n’est nécessaire pour cette référence. Le document est une synthèse hors ligne des captures et journaux existants.

## 13. Éléments de preuve sources

- `E:\Download\Nouveau dossier\dump\a53-physmap.txt` et `a53-physavail.txt` — paires d’intervalles physiques x86.
- `E:\Download\Nouveau dossier\dump\a53-pt-*.bin` — fragments d’allocations capturés.
- `a53_kernel_lib/main_pt1.c` — bases d’allocation, tailles et convention de nommage des fragments.
- `a53_kernel_lib/main_firmware6.c` — plages PA hôte élevées candidates x16 utilisées pour les trois captures `a53-ctrl-*`.
- `a53_dwarf` — ELF de référence AArch64 riche en symboles utilisé pour suivre le comportement de chargement/installation ; ce n’est pas l’image cible 13.60.
- `workbench/hw-capture/a53-el3-log.txt` — paramètres EL3, disposition des segments et certains mappings MMU.
- `workbench/hw-capture/a53-dump-1360.txt` — échecs de lectures G6 directes observés lors de cette exécution.
- `docs/DMAP_FINDINGS_REPORT_EN.md` — base dmap x86 mesurée par démarrage, parcours PTE sélectionnés et résultats des sondes.
- `A53_RECONSTRUCTED/README.md` et `workbench/entropy_keyhunt/report.txt` — limites de la reconstruction SRAM 13.60 et recensement du contenu `a53-ctrl-*`.
- `docs/A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` — inventaire des dumps et classification du contenu.
- `docs/TEST_LOG_13.60_EN.md` et `docs/X86_A53_RAM_ACCESS_MODEL_EN.md` — observations d’accès hôte/A53 et limites de traduction non résolues.
- `E:\Download\Nouveau dossier\Nueva carpeta\a53-mmu0-el3loader_x16.bin` et `docs/TEST_LOG_13.60_EN.md` §S6 — lecture consignée de 64 KiB à la PA hôte candidate `0x800000000` ; la lisibilité est établie, l’identité d’alias ne l’est pas.

**Étiquettes de preuve :** « établi » signifie explicitement encodé dans une capture/source ou mesuré directement dans le journal cité ; « inconnu » signifie que les éléments présents ne résolvent pas la traduction ; les hypothèses ne sont pas promues au rang de mappings dans ce document.



