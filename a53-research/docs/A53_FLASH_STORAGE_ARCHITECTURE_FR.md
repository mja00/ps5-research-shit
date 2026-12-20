# Architecture du stockage flash A53 — sous-système IOC et contrôleur NVMe

**Cible** : coprocesseur sécurisé A53 de la PlayStation 5 (Aeolia/Belize), firmware 13.60  
**Base de l’analyse** : dump SRAM EL3 en direct + dump matériel DRAM + symboles DWARF (FW 01.00)  
**Date** : 2026-11-17  
**Classification** : rapport de bug bounty — analyse de sécurité

---

## Table des matières

1. [Résumé](#1-résumé)
2. [Matériel du contrôleur NVMe](#2-matériel-du-contrôleur-nvme)
3. [Vue d’ensemble du sous-système IOC](#3-vue-densemble-du-sous-système-ioc)
4. [Pipeline de commandes](#4-pipeline-de-commandes)
5. [Aiguillage des commandes à 10 voies](#5-aiguillage-des-commandes-à-10-voies)
6. [Chemin de lecture flash](#6-chemin-de-lecture-flash)
7. [Chemin d’écriture flash](#7-chemin-décriture-flash)
8. [Files de soumission/achèvement NVMe](#8-files-de-soumissionachèvement-nvme)
9. [Infrastructure des tampons circulaires](#9-infrastructure-des-tampons-circulaires)
10. [Infrastructure des tables de hachage](#10-infrastructure-des-tables-de-hachage)
11. [Couche de cache SRAM](#11-couche-de-cache-sram)
12. [Validation des plages flash](#12-validation-des-plages-flash)
13. [Autorisation AUTHID pour la flash](#13-autorisation-authid-pour-la-flash)
14. [Bande passante et performances](#14-bande-passante-et-performances)
15. [Constats de sécurité](#15-constats-de-sécurité)
16. [Références croisées](#16-références-croisées)

---

## 1. Résumé

Le coprocesseur sécurisé A53 de la PS5 (ARM Cortex-A53, exécuté en EL3) gère toutes les opérations de stockage flash NVMe par l’intermédiaire du sous-système **IOC** (contrôleur d’E/S). L’IOC est l’un des trois principaux sous-systèmes A53 :

- **MMC** (contrôleur de gestion mémoire) — IOMMU / tables de pages GPU
- **IOC** (contrôleur d’E/S) — lecture/écriture flash NVMe
- **ZCN** (Zcrypt/Compression) — moteur de cryptographie et de compression

L’IOC sert de gardien de sécurité entre le processeur hôte x86 et le stockage flash interne. Chaque lecture et écriture flash provenant du noyau FreeBSD transite par l’A53, où des contrôles d’autorisation fondés sur AUTHID déterminent si le processus demandeur est autorisé à accéder à la flash. Le sous-système IOC gère :

- Initialisation et cycle de vie du contrôleur NVMe
- Mise en file des commandes au moyen de tampons circulaires et de tables de hachage pour suivre les commandes en cours
- Mise en cache SRAM des données flash avec comptage des références des entrées
- Exécution d’un pipeline à plusieurs étapes (aiguillage, allocation, soumission, achèvement)
- Validation des plages flash (alignement des pages, limites de taille, contrôle par configuration)
- Surveillance de la bande passante et instrumentation par minuterie matérielle

La classe `A53::IOC::IoController` (confirmée par les symboles DWARF) possède l’objet contrôleur IOC, une structure de plus de 0x3EDC octets comprenant des sous-structures pour les anneaux, les tables de hachage, les files NVMe, les bitmaps de canaux et les champs de capacité AUTHID.

**Chiffres clés** : 36 fonctions SRAM, 17 fonctions DRAM, 118 références à la DRAM depuis le code SRAM. La séparation SRAM/DRAM crée une architecture à deux niveaux : l’aiguillage du chemin critique s’exécute depuis la SRAM étroitement couplée, tandis que le code de traitement massif des données et la logique de validation résident dans la DRAM plus lente.

**Limite des éléments probants concernant la carte mémoire (2026-11-17) :** ces étiquettes de fonctions/plages
proviennent de l’analyse du firmware et de l’organisation EL3. Elles ne prouvent pas que les fichiers de capture
de capture x86 `a53-ctrl-*` contiennent les octets sous-jacents de ces fonctions DRAM. Ces fichiers se décodent
actuellement comme des données d’enregistrements d’allocation, et la traduction candidate entre PA hôte et G6
n’est pas résolue (voir le registre de la carte mémoire des deux côtés).

---

## 2. Matériel du contrôleur NVMe

### 2.1 Carte des registres

L’IOC accède au matériel du contrôleur NVMe par des registres d’E/S mappés en mémoire. Ils se trouvent dans l’espace mappé par le TLB Syshub, accessible uniquement depuis l’A53 en EL3.

| Adresse | Largeur | Registre | Nom NVMe standard | Accès |
|---------|-------|----------|--------------------|--------|
| `0x04468800` | 32 bits | Configuration du contrôleur NVMe | CC (configuration du contrôleur) | L/E |
| `0x04468804` | 32 bits | État du contrôleur NVMe | CSTS (état du contrôleur) | L |
| `0x04468808` | 32 bits | Attributs de la file d’administration | AQA (attributs de la file d’administration) | L/E |
| `0x0446880C` | 32 bits | Adresse de base basse de la SQ d’administration | 32 bits de poids faible de l’ASQ | L/E |
| `0x04468810` | 32 bits | Adresse de base haute de la SQ d’administration | 32 bits de poids fort de l’ASQ | L/E |
| `0x04468814` | 32 bits | Adresse de base de la CQ d’administration | Base de l’ACQ | L/E |
| `0x02060018` | 32 bits | Pointeur de tête de la file d’achèvement | Index de tête de la CQ | L |
| `0x020C7000` | 32 bits | Compteur d’achèvements E/S 1 | Spécifique au fabricant | L |
| `0x02060010` | 32 bits | Compteur d’achèvements E/S 2 | Spécifique au fabricant | L |
| `0x02290298` | 32 bits | Compteur d’achèvements E/S 3 | Spécifique au fabricant | L |

### 2.2 Minuterie matérielle

| Adresse | Largeur | Fonction |
|---------|-------|----------|
| `0x0201005C` | 32 bits | 32 bits de poids faible de la minuterie |
| `0x02010058` | 32 bits | 32 bits de poids fort de la minuterie |

La minuterie est lue sous forme de valeur 64 bits par `IOC_hwTimerRead64` :

```c
// IOC_hwTimerRead64 (0x04C184AC)
undefined8 IOC_hwTimerRead64(void) {
    return CONCAT44(DAT_02010058, DAT_0201005C);  // {high, low}
}
```

Cette minuterie est échantillonnée à l’entrée de `IOC_commandDispatch10way` afin d’horodater chaque aiguillage de commande.

### 2.3 Séquence d’activation du contrôleur NVMe

La fonction `IOC_nvmControllerEnable` (0x04C16994) gère l’activation/la désactivation du contrôleur :

```c
void IOC_nvmControllerEnable(undefined8 param_1, uint param_2) {
    if ((param_2 & 1) == 0) {
        // DISABLE path: set AQA high bits (0xC0000000 = SQ/CQ size fields)
        func_0x00122c68(0x641861e);       // trace/log call
        DAT_04468808 = DAT_04468808 | 0xC0000000;
    } else {
        // ENABLE path: zero all controller registers (full reset)
        func_0x00122c68(0x6418119);       // trace/log call
        DAT_04468800 = 0;   // CC = 0 (controller disable)
        DAT_04468808 = 0;   // AQA = 0
        DAT_04468810 = 0;   // ASQ high = 0
        DAT_04468814 = 0;   // ACQ = 0
    }
}
```

**Observation** : le chemin d’activation met tous les registres à zéro, puis un autre code d’initialisation (non présenté ici) écrit les valeurs de configuration appropriées. Le chemin de désactivation définit les bits [31:30] du registre AQA. Cette activation en deux phases (mise à zéro puis configuration) est un schéma courant de mise en service NVMe. Le paramètre `param_2 & 1` sert de commutateur activation/désactivation : `1` déclenche une réinitialisation complète, `0` ne modifie que AQA.

---

## 3. Vue d’ensemble du sous-système IOC

### 3.1 Organisation de l’objet contrôleur

L’objet contrôleur IOC (transmis sous le nom `param_1` dans la plupart des fonctions) est une structure de plus de `0x3EDC` octets. Principaux offsets déduits de la décompilation :

| Décalage | Taille | Champ | Fonction |
|--------|------|-------|---------|
| `+0x0017` | octet | Indicateurs de canal | Bits d’état du canal du périphérique |
| `+0x001A` | octet | Masque de canaux | Masque attendu de disponibilité des canaux |
| `+0x0140` | struct | Structure d’anneau 1 | Anneau du pipeline (sous-structure) |
| `+0x0200` | struct | Structure d’anneau 2 | Anneau d’E/S (sous-structure) |
| `+0x02C0` | struct | État de la SQ NVMe | Suivi de la file de soumission |
| `+0x02E4` | u32 | Pointeur de queue de la SQ | Dernière position de queue connue de la SQ |
| `+0x0300` | struct | Anneau de commandes A | Source des commandes du pipeline |
| `+0x0310` | struct | Anneau de commandes B | Source secondaire des commandes |
| `+0x0344` | tableau | Statistiques par canal (12 octets chacune) | Indexées par canal, jusqu’à 26 canaux |
| `+0x0380` | struct | Table de hachage A | Suivi des commandes |
| `+0x038C` | struct | Table de hachage B | Suivi secondaire |
| `+0x0390` | struct | Anneau de commandes C | Anneau principal des commandes à aiguiller |
| `+0x0394` | u64 | Métadonnées de l’anneau | Champs empaquetés tête/queue/compteur |
| `+0x039C` | struct | Anneau de commandes flash | Anneau de commandes propre à la flash |
| `+0x03A8` | struct | État d’achèvement A | Suivi des achèvements |
| `+0x03B0` | struct | État d’achèvement B | État secondaire des achèvements |
| `+0x0410` | struct | État de la VQ PTDMA | File virtuelle PT-DMA |
| `+0x0468` | struct | Configuration NVMe A | Bloc de configuration NVMe |
| `+0x0474` | u32 | Indicateurs de contrôle | Contrôle de l’exécution (bit 11 = arrêt) |
| `+0x0475` | octet | Indicateurs du pipeline | Bit 3 = pipeline désactivé |
| `+0x0478` | struct | Configuration NVMe B | Configuration NVMe supplémentaire |
| `+0x0480` | struct | Anneau maître | Structure de l’anneau principal d’aiguillage |
| `+0x04A3` | octet | Indicateurs d’audit | Bit 2 = suppression des détails (S-13) |
| `+0x04A8` | u64 | Bitmap des commandes en cours | Un bit par emplacement de commande actif |
| `+0x04B0` | u64 | Bitmap des autorisations de canal | Masque sur 26 bits (`& 0x3FFFFFF`) |
| `+0x04B8` | u64 | Indicateurs AUTHID / capacités | 0x1000=lecture, 0x2000=écriture, bit5=audit |
| `+0x04C0` | tableau | État des étapes du pipeline | État empaqueté sur 4 bits par étape |
| `+0x04D0` | u64 | Masque d’activité du pipeline | Un bit par canal actif du pipeline |
| `+0x04D8` | u64 | État de la CQ NVMe | Tête/queue/phase de la file d’achèvement |
| `+0x04EC` | u32 | Adresse de base de la CQ | Base mémoire de la file d’achèvement |
| `+0x04FC` | u64 | Configuration NVMe C | Paramètres NVMe supplémentaires |
| `+0x0504` | u32 | Configuration NVMe D | Mot de configuration NVMe |
| `+0x0508` | struct | Contexte d’exécution | État de lot par exécution |
| `+0x076C` | u32 | Niveau de priorité | Les 3 bits de poids faible indiquent la priorité actuelle |
| `+0x11BF` | octet | Indicateurs de fonctionnalité de file | Bit 1 = mode file activé |
| `+0x1304` | tableau | Limites de bande passante | Plafonds par canal (pas de 12 octets) |
| `+0x1556` | tableau | Compteurs de bande passante | Compteurs 16 bits par canal (pas de 2 octets) |
| `+0x3C8C` | u32 | Mode de file | 0 = file unique, non nul = files multiples |
| `+0x3C90` | u16 | Compteur de file A | Suivi de l’espace dans la SQ |
| `+0x3C92` | u16 | Compteur de file B | Suivi de l’espace dans la CQ |
| `+0x3C94` | u16 | Compteur de file C | Seuil de la SQ |
| `+0x3C96` | u16 | Compteur de file D | Seuil de la CQ |
| `+0x3EDC` | octet | Configuration flash | Bit 2 = validation flash activée |

### 3.2 Répartition des fonctions entre SRAM et DRAM

Le code IOC est réparti entre deux régions mémoire :

| Région | Plage d’adresses | Nombre de fonctions | Rôle |
|--------|--------------|----------------|------|
| SRAM | `0x04C16994`--`0x04C1D288` | 36 | Chemin critique : aiguillage, pipeline, opérations anneau/hachage, achèvements NVMe |
| DRAM | `0x04E28110`--`0x04E5C51C` | 17 | Traitement massif : validation, allocation, décodage des blocs, bande passante, gestion du cache |

Les **fonctions SRAM** sont critiques en temps : l’aiguillage des commandes, les opérations sur la table de hachage, la gestion des tampons circulaires, le traitement des achèvements NVMe et la boucle du pipeline s’exécutent en SRAM étroitement couplée pour réduire la latence.

Les **fonctions DRAM** gèrent les opérations moins sensibles au temps : validation des plages flash, décodage de la taille des blocs, vérification de l’espace dans les files NVMe, allocation des commandes, vérification de disponibilité des périphériques, comptage des références du cache SRAM et comptabilisation de la bande passante.

### 3.3 Catalogue des fonctions IOC

#### Fonctions SRAM (chemin critique)

| Adresse | Nom | Fonction |
|---------|------|---------|
| `0x04C16994` | `IOC_nvmControllerEnable` | Activation/désactivation du contrôleur NVMe |
| `0x04C169F0` | `io_controller_dram_entry` | Point d’entrée d’initialisation IOC en DRAM |
| `0x04C17098` | `IOC_ringInit` | Initialisation du tampon circulaire |
| `0x04C1712C` | `IOC_ringInsertFreeElement` | Rend un élément à la liste libre de l’anneau |
| `0x04C17168` | `IOC_hashTableInsert` | Insère une paire clé-valeur dans la table de hachage |
| `0x04C17244` | `IOC_ringRemoveFreeElement` | Retire un élément de la liste libre de l’anneau |
| `0x04C17280` | `IOC_hashTableLookup` | Recherche une valeur par clé |
| `0x04C172F4` | `IOC_hashTableFind` | Recherche une entrée avec l’état d’itérateur |
| `0x04C173B0` | `IOC_hashTableRemove` | Supprime une entrée par clé et valeur |
| `0x04C184AC` | `IOC_hwTimerRead64` | Lit la minuterie matérielle 64 bits |
| `0x04C184D0` | `IOC_processNvmCompletions` | Traite les entrées de la file d’achèvement NVMe |
| `0x04C18710` | `IOC_execute` | Point d’entrée principal de l’exécution |
| `0x04C1882C` | `IOC_executeCommands` | Boucle d’exécution groupée des commandes |
| `0x04C19124` | `IOC_authidGatedFlashDispatch` | Contrôle AUTHID pour les opérations flash |
| `0x04C19254` | `IOC_executePipelineLoop` | Boucle d’exécution des étapes du pipeline |
| `0x04C1ABA4` | `IOC_commandDispatch10way` | Aiguilleur de commandes à 10 voies |

#### Fonctions DRAM (validation/allocation)

| Adresse | Nom | Rôle |
|---------|------|---------|
| `0x04E28110` | `IOC_nvmDriverIsSqSpaceAvailable` | Vérifie l’espace disponible dans la SQ NVMe |
| `0x04E282D0` | `IOC_setCommandRingExecutingCommandCompleted` | Marque le slot de commande comme terminé |
| `0x04E28398` | `IOC_validateFlashRange` | Valide l’offset et la taille flash |
| `0x04E284C8` | `IOC_sramCacheRefDecrement` | Décrémente le compteur de références du cache SRAM |
| `0x04E28510` | `IOC_ringElementAddress` | Calcule l’adresse physique d’un élément d’anneau |
| `0x04E28540` | `IOC_flashBlockSizeDecode` | Décode la taille de bloc flash depuis un champ compacté |
| `0x04E285B8` | `IOC_isNvmQueueSpaceAvailable` | Vérifie la capacité de la file NVMe |
| `0x04E28618` | `IOC_isDeviceChannelReady` | Vérifie si le canal du périphérique est prêt |
| `0x04E28688` | `IOC_allocateFlashCommand` | Alloue et initialise une commande flash |
| `0x04E286CC` | `IOC_bandwidthCounterUpdate` | Met à jour le compteur de bande passante par canal |

---

## 4. Pipeline de commandes

### 4.1 Flux de bout en bout

Une requête d’E/S flash suit le chemin suivant, du noyau x86 jusqu’à la mémoire flash physique :

```
x86 FreeBSD kernel
    |
    |-- ioctl(0xC030AC03) on /dev/a53mm
    |   (call_indirect: kernel -> shared ring buffer)
    |
    v
Shared command ring buffer (host PA, e.g. 0x15E40000)
    |
    |-- A53 polls or is notified via ZCN BAR2 doorbell
    |
    v
A53 EL3: IOC_execute (0x04C18710)
    |-- Reads SQ base address from DAT_04468810
    |-- Detects new commands (SQ tail pointer changed)
    |-- Sets up execution context (12+ ring/config references)
    |
    v
IOC_executeCommands (0x04C1882C)
    |-- Processes PTDMA VQ completions (channels 1-4)
    |-- Walks command ring entries
    |-- Decodes command opcode (7-bit field, bits 0-6)
    |-- Routes to appropriate handler
    |
    +-- [opcode 0x21-0x43] -> IOC pipeline commands
    |       |
    |       v
    |   IOC_executePipelineLoop (0x04C19254)
    |       |-- Checks AUTHID capability (obj+0x4B8)
    |       |-- Checks channel permission bitmap (obj+0x4B0)
    |       |-- Verifies pipeline stage readiness
    |       |-- Dispatches through function pointer table
    |       |-- On error: IOC_authidGatedAuditTrace
    |       |-- Pipeline stage transitions via 4-bit state machine
    |       |
    |       v
    |   IOC_authidGatedFlashDispatch (0x04C19124)
    |       |-- Extracts channel (bits 27-31)
    |       |-- Checks capability flags: 0x1000=read, 0x2000=write
    |       |-- Checks channel bitmap at obj+0x4B0
    |       |-- Traces event if authorized
    |       |
    |       v
    |   [DRAM] IOC_validateFlashRange (0x04E28398)
    |       |-- Checks master enable (obj+0x3EDC bit 2)
    |       |-- Validates 18-bit page alignment
    |       |-- Validates range does not cross 256 KiB boundary
    |       |
    |       v
    |   [DRAM] IOC_allocateFlashCommand (0x04E28688)
    |       |-- Allocates NVMe command descriptor
    |       |-- Sets up DMA addresses, sizes, flags
    |       |
    |       v
    |   [DRAM] IOC_isNvmQueueSpaceAvailable (0x04E285B8)
    |       |-- Checks SQ/CQ have room
    |       |
    |       v
    |   NVMe Submission Queue (SQ) write
    |       |-- SQE written to SQ memory
    |       |-- Doorbell ring (SQ tail update)
    |
    +-- [opcode 0x75] -> Direct NVMe path
    |
    +-- [opcode 0x05-0x06] -> No-op / acknowledge
    |
    +-- [opcode 0x08] -> Conditional on direction bit
    |
    +-- [opcode 0x04] -> Direction-gated status
    |
    v
NVMe Controller (hardware)
    |-- Processes SQE (read or write flash)
    |-- Posts CQE (Completion Queue Entry)
    |
    v
IOC_processNvmCompletions (0x04C184D0)
    |-- Reads CQ head from DAT_02060018
    |-- Walks CQ entries
    |-- Extracts status and command ID
    |-- Calls completion handler
    |-- Updates CQ consumer index
    |
    v
Response propagated back to x86 kernel
```

### 4.2 Point d’entrée de l’exécution

`IOC_execute` (0x04C18710) est le point d’entrée principal, appelé lorsque l’A53 détecte de nouvelles commandes :

```c
void IOC_execute(long param_1) {
    int prev_tail = *(int *)(param_1 + 0x2E4);     // saved SQ tail
    
    // Read current SQ base address from NVMe hardware
    func_0x04fbdefc(param_1 + 0x2C0, DAT_04468810 & 0x3FFFFFFF);
    
    // Check if tail pointer changed (new commands arrived)
    if (prev_tail != *(int *)(param_1 + 0x2E4)) {
        // Set up execution context: 12+ structure references
        // from the IOC controller object at known offsets
        long ctx = func_0x04fba530(
            param_1 + 0x480,    // master ring
            param_1 + 0x3B0,    // completion state
            param_1 + 0x2C0,    // SQ state
            2                    // mode
        );
        if (ctx != 0) {
            // Build local execution frame with all ring/config pointers
            // then dispatch to command processing
            func_0x04fb6a3c(&config, &context, ctx);
        }
    }
}
```

Le masque `& 0x3FFFFFFF` appliqué à `DAT_04468810` supprime les 2 bits de poids fort de l’adresse de base SQ, ce qui suggère un espace d’adresses physiques de 30 bits du point de vue du contrôleur NVMe.

### 4.3 Exécution par lots

`IOC_executeCommands` (0x04C1882C) est la boucle principale de traitement :

1. Traite d’abord les achèvements des files virtuelles PTDMA pour les canaux 1 à 4
2. Parcourt l’anneau de commandes à `param_1 + 0x390`
3. Pour chaque entrée de l’anneau :
   - Lit les indicateurs et l’opcode de l’entrée
   - Compare le niveau de priorité à `obj+0x76C` (priorité sur 3 bits, 0 à 7)
   - Décode l’opcode sur 7 bits depuis les bits [6:0] de l’entrée
   - Aiguille vers le gestionnaire approprié
4. Après le traitement de toutes les commandes prêtes :
   - Exécute la boucle du pipeline pour chaque canal (1 à 4)
   - Traite les commandes flash via `IOC_authidGatedFlashDispatch`
   - Exécute la dernière étape du pipeline pour le canal 0

---

## 5. Aiguillage des commandes à 10 voies

`IOC_commandDispatch10way` (0x04C1ABA4) aiguille les commandes au moyen d’une table de saut à 10 entrées :

```c
undefined8 IOC_commandDispatch10way(void) {
    IOC_hwTimerRead64();                // timestamp the dispatch
    
    if (((in_w3 < 2) || (in_w3 < 5)) && (in_w4 - 4U < 10)) {
        // Jump table at 0x640DBC8, indexed by (command_type - 4)
        // 10 valid entries: command types 4 through 13
        return jump_table[in_w4 - 4]();
    }
    return 1;   // invalid command type
}
```

La table de saut à `0x640DBC8` contient 10 offsets en octets qui indexent le code à partir de `0x04C1AC4C`. Le paramètre `in_w3` semble coder une valeur de priorité/classe (elle doit être < 5, avec un traitement particulier si elle est < 2). Les types de commande 4 à 13 sont valides ; les autres renvoient le code d’erreur 1.

**Types de commande déduits** (10 voies, indices 0 à 9 correspondant aux codes de commande 4 à 13) :

| Indice | Code | Fonction probable |
|-------|------|-----------------|
| 0 | 4 | État/requête |
| 1 | 5 | Sans effet/accusé de réception |
| 2 | 6 | Sans effet/accusé de réception |
| 3 | 7 | Contrôle/configuration |
| 4 | 8 | Opération conditionnée par la direction |
| 5 | 9 | Opération de pipeline |
| 6 | 10 | Lecture flash |
| 7 | 11 | Écriture flash |
| 8 | 12 | Effacement/trim flash |
| 9 | 13 | Administration/contrôle flash |

La sémantique exacte de chaque slot nécessite une analyse de trace supplémentaire. L’aiguillage à 10 voies mène à la boucle du pipeline, où interviennent les contrôles AUTHID et la validation des plages flash.

---

## 6. Chemin de lecture flash

### 6.1 Étapes détaillées

Une requête de lecture flash suit les étapes suivantes :

1. **Requête du noyau** : le noyau x86 émet un ioctl sur `/dev/a53mm` et place une commande de lecture dans le tampon circulaire partagé.

2. **Détection de commande** : `IOC_execute` lit le registre d’adresse de base SQ NVMe (`0x04468810 & 0x3FFFFFFF`) et détecte le changement du pointeur de queue SQ à `obj+0x2E4`.

3. **Décodage de commande** : `IOC_executeCommands` extrait l’opcode sur 7 bits. Les commandes de lecture flash ont des opcodes compris entre `0x21` et `0x43`.

4. **Vérification de priorité** : la priorité de la commande (bits de l’entrée) est comparée à `obj+0x76C & 7`. Les commandes sous le seuil de priorité actuel sont différées.

5. **Vérification AUTHID — contrôle d’aiguillage** : `IOC_authidGatedFlashDispatch` extrait :
   - L’index du canal : bits [31:27] du paramètre de commande (5 bits, jusqu’à 26 canaux)
   - La direction : bit 9 du paramètre de commande (0 = lecture)
   - La capacité requise : `0x1000` pour les lectures
   - Vérifie `(0x1000 & *(obj+0x4B8)) != 0` — l’indicateur de capacité doit être défini
   - Vérifie `(1 << channel) & *(obj+0x4B0) & 0x3FFFFFF` — le canal doit être autorisé

6. **Vérification AUTHID — contrôle du pipeline** : `IOC_executePipelineLoop` effectue une seconde vérification d’autorisation :
   - Lit `*(obj+0x4B8)` — si la valeur est nulle, aucune opération de pipeline n’est autorisée
   - Vérifie `(1 << channel) & *(obj+0x4B0) & 0x3FFFFFF` — bitmap des canaux
   - Si l’accès est autorisé, définit le gestionnaire de trace à `0x04C1A234`

7. **Validation de la plage flash** : `IOC_validateFlashRange` (DRAM) :
   - Vérification de l’activation principale : le bit 2 de `obj+0x3EDC` doit être défini
   - Alignement des pages : les bits [17:14] de l’offset [17:0] doivent être effacés (vérification de granularité des pages)
   - Vérification de plage : `(offset & 0x3FFFF) + (size - 1) < 0x40000` — ne doit pas dépasser 256 Kio
   - Franchissement de limite : si la plage traverse une limite de 256 Kio, les deux côtés sont validés

8. **Vérification de l’espace dans les files** : `IOC_isNvmQueueSpaceAvailable` vérifie les compteurs SQ/CQ NVMe pour s’assurer qu’il reste de la place. En mode multi-file (`obj+0x3C8C != 0`), la vérification choisit les compteurs SQ ou CQ selon la direction de la commande.

9. **Allocation de commande** : `IOC_allocateFlashCommand` alloue un descripteur SQE NVMe et renseigne l’adresse LBA, la longueur du transfert et les indicateurs (direction lecture = indicateur de base `0x10000`).

10. **Soumission NVMe** : le SQE est écrit dans la file de soumission NVMe, puis la sonnette est déclenchée (mise à jour de la queue SQ).

11. **Exécution matérielle** : le contrôleur NVMe lit les données flash.

12. **Achèvement** : `IOC_processNvmCompletions` lit la tête CQ depuis `DAT_02060018`, parcourt les entrées d’achèvement, extrait l’ID de commande et l’état, puis aiguille vers le gestionnaire d’achèvement. Les données sont transférées par DMA vers le tampon de destination.

13. **Réponse** : l’achèvement remonte par le pipeline et l’infrastructure d’anneaux jusqu’au noyau x86.

### 6.2 Caractéristiques du chemin de données

- **Granularité des pages** : alignement de 16 Kio (0x4000) imposé par la validation
- **Transfert individuel maximal** : 256 Kio (0x40000)
- **Mise en cache** : les données lues peuvent être mises en cache dans la couche de cache SRAM (section 11)
- **Limitation de bande passante** : les compteurs par canal (section 14) peuvent limiter les lectures

---

## 7. Chemin d’écriture flash

### 7.1 Étapes détaillées

Le chemin d’écriture suit les mêmes étapes du pipeline que celui de lecture, avec les différences suivantes :

1. **Bit de direction** : le bit 9 du paramètre de commande est défini (`param & 0x200 != 0`), ce qui indique une opération d’écriture.

2. **Vérification de capacité** : l’indicateur de capacité requis est `0x2000` (écriture flash), au lieu de `0x1000` (lecture flash) :

```c
// From IOC_authidGatedFlashDispatch:
uVar2 = 0x1000;                      // default = read
if ((param_5 & 0x200) != 0) {
    uVar2 = 0x2000;                   // write flag
}
if (((uVar2 & *(ulong *)(param_1 + 0x4B8)) != 0) && ...)
```

3. **Validation de la plage flash** : identique au chemin de lecture — même alignement de page et même limite de 256 Kio.

4. **Allocation de commande** : `IOC_allocateFlashCommand` est appelée avec les indicateurs de direction écriture. Le sens du DMA est inversé : les données vont de la mémoire hôte vers la flash.

5. **Commande d’écriture NVMe** : le SQE encode un opcode d’écriture. Le contrôleur NVMe écrit dans la flash.

6. **Achèvement** : l’achèvement d’écriture comprend un état indiquant la réussite/l’échec et les éventuels codes d’erreur du contrôleur flash.

### 7.2 Contrôles de sécurité propres à l’écriture

- **Indicateur de capacité distinct** : l’écriture exige `0x2000` à `obj+0x4B8`, distinct de l’indicateur de lecture `0x1000`. Un processus autorisé à lire n’est pas nécessairement autorisé à écrire.
- **Même bitmap de canaux** : le bitmap de canaux sur 26 bits à `obj+0x4B0` est partagé par l’autorisation de lecture et d’écriture.
- **Même validation** : la validation des plages flash ne dépend pas de la direction — lectures et écritures passent par `IOC_validateFlashRange`.

---

## 8. Files de soumission/achèvement NVMe

### 8.1 Architecture de la file de soumission

L’état de la SQ NVMe se trouve à `obj+0x2C0`, avec le pointeur de queue à `obj+0x2E4`. L’adresse de base SQ est lue depuis le registre matériel `0x04468810`.

```c
// From IOC_execute:
func_0x04fbdefc(param_1 + 0x2C0, DAT_04468810 & 0x3FFFFFFF);
```

Le masque `& 0x3FFFFFFF` indique une adresse physique de 30 bits (plage adressable de 1 Gio du point de vue du contrôleur NVMe).

**Vérification de l’espace SQ** (`IOC_nvmDriverIsSqSpaceAvailable`, 0x04E28110) :

```c
undefined4 IOC_nvmDriverIsSqSpaceAvailable(uint *param_1, uint param_2) {
    uVar1 = FUN_0501b118(param_1, param_2 & 0xFFFF, 2, &local_14);
    if ((int)uVar1 != 1) {
        local_14 = 0xFFFFFFFF;    // no space available
    }
    return local_14;
}
```

La vérification d’espace SQ délègue à `FUN_0501b118` en demandant 2 slots. Si l’espace manque, elle renvoie `0xFFFFFFFF` (sentinelle « espace insuffisant »).

### 8.2 Traitement de la file d’achèvement

`IOC_processNvmCompletions` (0x04C184D0) traite les entrées CQ NVMe :

```c
void IOC_processNvmCompletions(long param_1) {
    uVar4 = *(ulong *)(param_1 + 0x4D8);     // CQ state: phase/head/tail packed
    uVar3 = (uint)uVar4;
    
    // Phase bit check: (head ^ (head >> 8)) & 0xFF != 0 means entries pending
    if (((uVar3 ^ uVar3 >> 8) & 0xFF) != 0) {
        uVar8 = uVar4 >> 0x30;               // consumer index (upper 16 bits)
        uVar5 = (ulong)DAT_02060018;         // hardware CQ head pointer
        uVar6 = DAT_02060018 & 0xFFFF;
        
        if (uVar6 != (ushort)(uVar4 >> 0x30)) {
            // Walk CQ entries from software head to hardware head
            while (true) {
                uVar1 = (uint)uVar4 & 0xFF;      // current index
                if (uVar1 == (uVar3 & 0xFF) || uVar7 == uVar6) break;
                
                // Read CQE: base + (index * entry_size) + 0x10
                // entry_size = (2 << (queue_depth_bits)) * 4
                uVar2 = *(uint *)(CQ_base + index_offset + 0x10);
                
                if ((2 < uVar2 >> 0x1E)) {       // status check (upper 2 bits)
                    // Process completion
                    func_0x04c1d090(param_1 + 0x508,
                                   param_1 + 0x390,
                                   uVar2 & 0x7FFF);  // command ID (15 bits)
                    
                    if ((uVar2 >> 0x19 & 1) != 0) {
                        // Advance consumer index
                        uVar8 = (ulong)(uVar7 + 1 & 0xFFFF);
                    }
                }
                uVar4 = (ulong)(uVar1 + 1);       // next entry
            }
            
            // Update CQ state: preserve flags, update head index
            *(ulong *)(param_1 + 0x4D8) =
                *(ulong *)(param_1 + 0x4D8) & 0xFFFFFFFF00FF
                | (ulong)((new_head & 0xFF) << 8)
                | new_consumer_idx << 0x30;
        }
    }
}
```

**Mot d’état CQ** à `obj+0x4D8` (compacté sur 64 bits) :

| Bits | Champ |
|------|-------|
| [7:0] | Octet de phase/état |
| [15:8] | Index logiciel de tête de CQ |
| [47:16] | Réservé / indicateurs |
| [63:48] | Index du consommateur |

**Format d’entrée CQ** (à l’offset +0x10 dans l’entrée) :

| Bits | Champ |
|------|-------|
| [14:0] | ID de commande (15 bits) |
| [25] | Indicateur d’avancement du consommateur |
| [31:30] | Code d’état (doit être > 2 pour le traitement) |

La profondeur CQ est codée dans les bits [23:21] du mot d’état sous la forme `2 << depth_bits`, ce qui produit des files CQ de 4, 8, 16, 32 entrées, etc.

### 8.3 Aiguillage des achèvements de commande

Lorsqu’un achèvement est traité, `func_0x04c1d090` recherche la commande d’origine par son ID de commande de 15 bits (`& 0x7FFF`) dans l’anneau de commandes à `obj+0x390`. L’ID relie l’achèvement à la requête d’origine, ce qui permet à l’IOC d’acheminer la réponse au bon appelant.

La fonction `IOC_setCommandRingExecutingCommandCompleted` (0x04E282D0) efface le bit de la commande dans le bitmap d’exécution :

```c
void IOC_setCommandRingExecutingCommandCompleted(long param_1, uint param_2) {
    // Clear bit for this command slot in the 11-bit executing bitmap
    *(ulong *)(param_1 + 0x4A8) =
        (uint)*(ulong *)(param_1 + 0x4A8)
        & (1 << (param_2 & 0x1F) ^ 0xFFFFFFFF)
        & 0x7FF;
    
    // Clear bits [27:24] of command ring B status
    *(ulong *)(param_1 + 0x310) =
        *(ulong *)(param_1 + 0x310) & 0xFFFFFFFFF0FFFFFF;
}
```

Le bitmap d’exécution de 11 bits à `obj+0x4A8` limite à 11 slots le nombre de commandes simultanées en cours (bits 0 à 10, masqués par `& 0x7FF`).

---

## 9. Infrastructure des tampons circulaires

### 9.1 Organisation de la structure d’anneau

Chaque tampon circulaire utilise un en-tête de 24 octets (0x18) :

| Décalage | Taille | Champ |
|--------|------|-------|
| `+0x00` | u64 | Configuration / pointeur de fonction |
| `+0x08` | u64 | Adresse de base des données (pointeur vers la mémoire de l’anneau) |
| `+0x10` | u16 | Nombre d’éléments (capacité) |
| `+0x12` | u16 | (padding) |
| `+0x14` | u32 | Décalage de la liste libre = (count * 16) - 8 |

### 9.2 Initialisation

`IOC_ringInit` (0x04C17098):

```c
void IOC_ringInit(undefined8 *param_1, undefined8 param_2,
                  ushort param_3, undefined8 param_4) {
    *(ushort *)(param_1 + 2) = param_3;        // element count
    *param_1 = param_4;                         // config / hash function
    param_1[1] = param_2;                       // data base address
    
    // Free list starts at offset (count * 16 - 8) from data base
    *(uint *)((long)param_1 + 0x14) = (uint)param_3 * 0x10 + -8;
    
    // Fill data area with 0xFF (all entries free)
    memset(param_2, (ulong)param_3 << 3, 0xFF);
    
    // Initialize last element's prev/next to self
    uVar1 = *(ushort *)(param_1 + 2) - 1;
    *(last_element) = uVar1 | (uVar1 * 0x10000);
    
    // Insert all elements into free list
    for (uVar2 = 0; uVar2 < param_3 - 1; uVar2++) {
        IOC_ringInsertFreeElement((long)param_1, uVar2);
    }
}
```

Chaque entrée d’anneau occupe 8 octets dans la partie table de hachage (paires clé-valeur) et 4 octets dans la partie liste libre. La liste libre est doublement chaînée, avec des indices précédent/suivant de 16 bits compactés dans des mots de 32 bits :

```
Free list entry (4 bytes): [prev:16][next:16]
```

### 9.3 Opérations sur la liste libre

**Insertion d’un élément libre** (`IOC_ringInsertFreeElement`, 0x04C1712C) :

```c
void IOC_ringInsertFreeElement(long param_1, ushort param_2) {
    ushort tail = *(short *)(param_1 + 0x10) - 1;     // last slot
    long free_base = *(long *)(param_1 + 8) + *(uint *)(param_1 + 0x14);
    
    uint *tail_entry = (uint *)(free_base + tail * 4);
    uint old_tail = *tail_entry;
    
    // Update tail's next to point to new element
    *(ushort *)((long)tail_entry + 2) = param_2;
    
    // Update old_tail's prev entry to point to new element
    *(ushort *)(free_base + ((old_tail >> 14) & 0x3FFFC)) = param_2;
    
    // New element: prev=old_tail_next, next=tail
    *(uint *)(free_base + param_2 * 4) = (old_tail & 0xFFFF0000) | (uint)tail;
}
```

**Retrait d’un élément libre** (`IOC_ringRemoveFreeElement`, 0x04C17244) :

```c
void IOC_ringRemoveFreeElement(long param_1, ulong param_2) {
    long free_base = *(long *)(param_1 + 8) + *(uint *)(param_1 + 0x14);
    uint entry = *(uint *)(free_base + (param_2 & 0xFFFF) * 4);
    
    ushort next = (ushort)entry;
    ushort prev = (ushort)(entry >> 16);
    
    // Unlink: next.prev = prev
    *(short *)(free_base + next * 4 + 2) = prev;
    // Unlink: prev.next = next
    *(short *)(free_base + prev * 4) = next;
    
    // Self-link removed element (marks as not in list)
    *(uint *)(free_base + (param_2 & 0xFFFF) * 4) =
        (uint)param_2 & 0xFFFF | (uint)param_2 << 16;
}
```

### 9.4 Calcul de l’adresse des éléments d’anneau

`IOC_ringElementAddress` (0x04E28510) calcule l’adresse physique des données d’un élément d’anneau donné :

```c
long IOC_ringElementAddress(uint *param_1, long param_2, int param_3) {
    uint uVar1 = *param_1;
    int block_size = IOC_flashBlockSizeDecode(param_1);
    return (ulong)(ushort)uVar1 + param_2 + (ulong)(uint)(block_size * param_3);
}
```

L’adresse est calculée ainsi : `base_offset + data_base + (block_size * element_index)`. La taille du bloc est décodée depuis le champ compacté du premier mot du descripteur (section 12.2).

---

## 10. Infrastructure des tables de hachage

L’IOC utilise des tables de hachage pour suivre les commandes en cours, en associant les ID de commande à des valeurs (comme des indices de slots d’anneau). La table de hachage partage la mémoire de données du tampon circulaire : les premières `bucket_count` entrées servent de compartiments de hachage et la zone de débordement utilise la liste libre de l’anneau pour les nœuds des chaînes de collision.

### 10.1 Format des entrées de table de hachage

Chaque entrée fait 8 octets (64 bits), organisés ainsi :

| Bits | Champ |
|------|-------|
| [31:0] | Clé (ID de commande / clé de recherche) |
| [47:32] | Valeur (16 bits — slot d’anneau, étiquette de commande, etc.) |
| [63:48] | Lien de chaîne (index 16 bits ; `0xFFFF` = fin de chaîne) |

### 10.2 Fonction de hachage

La fonction de hachage est appelée par l’intermédiaire d’un pointeur de fonction stocké à l’offset `+0x00` de la structure anneau/hachage :

```c
uVar4 = (*(code *)*param_1)((ulong)param_2);    // hash(key)
```

Le résultat est ramené à un index de compartiment par division entière modulo `bucket_count` :

```c
ushort bucket_count = *(ushort *)(param_1 + 2);
uint bucket = (hash & 0xFFFF) % bucket_count;
```

Comme la fonction de hachage est appelée via un pointeur, une corruption de la structure à l’offset 0 redirigerait l’appel vers une fonction arbitraire — scénario équivalent à une corruption de vtable.

### 10.3 Insertion

`IOC_hashTableInsert` (0x04C17168):

```c
void IOC_hashTableInsert(undefined8 *param_1, uint key, uint value) {
    uint bucket = hash(key) % bucket_count;
    uint64_t existing = table[bucket];
    
    if ((int)existing == -1) {
        // Empty bucket: store directly
        table[bucket] = (key) | (value << 32) | 0xFFFF000000000000;
    } else {
        // Collision: allocate overflow node from free list
        ushort node = IOC_ringPeekLastElement(ring);
        IOC_ringRemoveFreeElement(ring, node);
        
        // New bucket head points to overflow, old entry moves to overflow
        table[bucket] = key | (value << 32) | ((uint64_t)node << 48);
        overflow[node] = existing;    // old entry becomes chain tail
    }
}
```

**Résolution des collisions** : chaînage ouvert avec liste chaînée. Les nouvelles entrées sont placées en tête du compartiment ; les entrées existantes sont déplacées dans la zone de débordement. Le lien de chaîne dans les bits [63:48] pointe vers le nœud de débordement suivant. `0xFFFF` termine la chaîne.

### 10.4 Recherche

`IOC_hashTableLookup` (0x04C17280):

```c
undefined4 IOC_hashTableLookup(undefined8 *param_1, int search_key) {
    uint bucket = hash(search_key) % bucket_count;
    
    do {
        entry = table[index];
        index = bucket_count + (entry >> 48);    // follow chain
    } while ((int)entry != search_key && entry >> 48 != 0xFFFF);
    
    if ((int)entry == search_key)
        return (uint)(entry >> 32);    // value field
    else
        return 0xFFFFFFFF;             // not found
}
```

**Note de sécurité (S-11)** : la boucle ne possède ni compteur d’itérations ni détection de cycle. Un lien de chaîne corrompu qui crée une boucle infinie bloquera indéfiniment l’A53 en EL3.

### 10.5 Recherche (itérateur)

`IOC_hashTableFind` (0x04C172F4) effectue une recherche avec état et conserve l’état de l’itérateur pour les opérations suivantes :

```c
void IOC_hashTableFind(long *state, undefined8 *table, int search_key) {
    uint bucket = hash(search_key) % bucket_count;
    
    state[1] = search_key;                                // save search key
    *state = table_base + bucket_count * 8;               // overflow base
    state[2] = table[bucket];                             // current entry
    
    if ((int)state[2] == search_key) return;              // found in bucket
    
    // Walk chain
    do {
        if (chain_link == 0xFFFF) {
            *(uint *)(state + 2) = 0x8FFFFFFF;            // sentinel: not found
            return;
        }
        entry = overflow[chain_link];
        state[2] = entry;
    } while ((int)entry != search_key);
}
```

La valeur sentinelle `0x8FFFFFFF` indique « introuvable » et se distingue des entrées valides par le bit 31 défini.

### 10.6 Suppression

`IOC_hashTableRemove` (0x04C173B0) supprime une entrée correspondant à la fois à la clé et à la valeur :

```c
void IOC_hashTableRemove(undefined8 *param_1, int key, uint value) {
    uint bucket = hash(key) % bucket_count;
    
    // Walk chain, tracking previous entry for unlinking
    do {
        if ((int)entry == key && (entry >> 32 & 0xFFFF) == (value & 0xFFFF)) {
            // Match found -- unlink
            if (is_bucket_head) {
                if (chain_link == 0xFFFF) {
                    // Only entry in bucket: clear to -1
                    table[bucket] = 0xFFFFFFFFFFFFFFFF;
                } else {
                    // Promote next chain entry to bucket head
                    table[bucket] = overflow[chain_link];
                    IOC_ringInsertFreeElement(ring, chain_node);
                }
            } else {
                // Middle/tail of chain: unlink and free node
                IOC_ringInsertFreeElement(ring, current_node);
                // Update previous entry's chain link
                prev.chain_link = current.chain_link;
            }
            return;
        }
    } while (true);    // !! unbounded -- S-11
}
```

**Note de sécurité** : la boucle `do { ... } while (true)` ne sort que par `return` ; cette fonction peut donc ne jamais terminer si la clé est absente et que la chaîne est circulaire.

---

## 11. Couche de cache SRAM

### 11.1 Comptage des références

Le cache SRAM utilise des compteurs de références sur un octet, dont le bit de poids fort sert d’indicateur :

| Bit | Champ |
|-----|-------|
| [6:0] | Compteur de références (0 à 127) |
| [7] | Indicateur de gestion (défini = entrée gérée/suivie) |

**Décrémentation** (`IOC_sramCacheRefDecrement`, 0x04E284C8) :

```c
bool IOC_sramCacheRefDecrement(uint *param_1, uint param_2) {
    byte *ref_ptr = (byte *)(param_1 + param_2 + 4);  // ref at base + offset + 4
    byte ref = *ref_ptr;                                // READ
    
    if ((ref & 0x7F) != 0) {
        if (ref == 0x81) {
            // Flag set + last reference: trigger cleanup
            FUN_04e55928(param_1, param_2);
        } else {
            *ref_ptr = ref - 1;                         // WRITE (not atomic!)
        }
    }
    return (ref & 0x7F) != 0;    // true if was non-zero
}
```

**Analyse du chemin critique** :

- `ref == 0x81` : indicateur (0x80) + compteur=1 déclenche `FUN_04e55928` (fonction de nettoyage). Cela libère l’entrée du cache et met à jour les bitmaps de gestion.
- `ref == 0x01` : compteur=1, sans indicateur. Décrémenté à 0x00 (compteur=0, sans indicateur). L’entrée devient récupérable.
- `ref == 0x80` : indicateur défini, compteur=0. La vérification `(ref & 0x7F) != 0` est fausse, donc rien ne se passe — décrémenter une entrée gérée dont le compteur vaut 0 ne fait rien.

**Vulnérabilité de sécurité (S-12)** : la séquence lecture-modification-écriture (`read ref` puis `write ref-1`) n’est pas atomique. Aucune paire de chargement/stockage exclusif LDREX/STREX, aucun spinlock, aucune désactivation des interruptions. Deux décrémentations concurrentes peuvent :
- Lire toutes deux `ref=0x81` et appeler toutes deux le nettoyage → double libération
- Lire toutes deux `ref=2` et écrire toutes deux `1` → référence perdue

### 11.2 Gestion des blocs

Les blocs du cache sont adressés via `IOC_ringElementAddress` :

```c
address = base_offset + data_base + (block_size * element_index)
```

où `block_size` est décodé depuis un mot de configuration compacté (section 12.2). Chaque entrée du cache dispose ainsi d’un slot de taille fixe dans une région SRAM contiguë.

### 11.3 Éviction

Lorsqu’un compteur de références d’une entrée de cache atteint zéro (ou zéro avec l’indicateur effacé), l’entrée peut être évincée. La fonction de nettoyage `FUN_04e55928` (appelée lorsque `ref == 0x81`) :
- Met à zéro le contenu de l’entrée du cache
- Met à jour un bitmap de gestion à `param_1 + 2`
- Rend le slot de l’entrée au pool libre

La manipulation du bitmap dans la fonction de nettoyage n’est pas non plus atomique, ce qui aggrave le risque de condition de concurrence de S-12.

---

## 12. Validation des plages flash

### 12.1 Logique de validation

`IOC_validateFlashRange` (0x04E28398) applique trois vérifications :

```c
int IOC_validateFlashRange(long param_1, ulong offset, ulong size,
                           uint param_4, uint param_5) {
    // CHECK 1: Master enable switch
    if ((*(byte *)(param_1 + 0x3EDC) >> 2 & 1) == 0) {
        return 0;    // Flash access disabled -- deny silently
    }
    
    // CHECK 2: Page alignment (18-bit boundary)
    if ((size >> 18 & 0x3FFF) != 0) {
        return 5;    // Misaligned -- error code 5
    }
    
    // CHECK 3: Range boundary
    ulong last_byte = (ulong)((int)size - 1);
    int result1 = FUN_04e337dc(param_1, offset, param_4, param_5);
    
    if ((offset & 0x3FFFF) + last_byte < 0x40000) {
        result2 = 0;    // Within single 256 KiB block
    } else {
        // Crosses 256 KiB boundary: validate end address too
        result2 = FUN_04e337dc(param_1, last_byte + offset, param_4, param_5);
    }
    
    if (result1 != 0) result2 = result1;
    return result2;
}
```

**Validation parameters**:

| Vérification | Condition | Limite |
|-------|-----------|-------|
| Activation principale | bit 2 de `obj+0x3EDC` | Contrôle marche/arrêt |
| Alignement de page | `size >> 18 & 0x3FFF == 0` | Alignement de 256 Kio (bits [31:18] à zéro) |
| Taille de plage | `(offset & 0x3FFFF) + (size-1) < 0x40000` | Maximum de 256 Kio par opération |
| Franchissement de limite | Début et fin validés | Via `FUN_04e337dc` |

La fonction `FUN_04e337dc` effectue des validations supplémentaires par bloc (probablement des vérifications NSID/partition) à l’aide de `param_4` et `param_5`.

### 12.2 Décodage de la taille des blocs

`IOC_flashBlockSizeDecode` (0x04E28540) interprète un mot de configuration compacté pour déterminer la taille des blocs flash :

```c
int IOC_flashBlockSizeDecode(uint *param_1) {
    uint field = *param_1 >> 24 & 0xF;        // 4-bit size code (bits [27:24])
    int size = 1 << field;                     // power-of-2 base size
    
    if ((*param_1 & 0x10000000) != 0) {        // bit 28 = non-power-of-2 flag
        size = 9 << ((field - 3) & 0x1F);     // 9 * 2^(field-3)
    }
    return size;
}
```

**Table des tailles de blocs** (déduite) :

| Bits [27:24] | Bit 28=0 (puissance de 2) | Bit 28=1 (pas une puissance de 2) |
|--------------|------------------------|---------------------------|
| 0 | 1 | 9 >> 3 (invalid) |
| 1 | 2 | 9 >> 2 (invalid) |
| 2 | 4 | 9 >> 1 (invalid) |
| 3 | 8 | 9 |
| 4 | 16 | 18 |
| 5 | 32 | 36 |
| 6 | 64 | 72 |
| 7 | 128 | 144 |
| 8 | 256 | 288 |
| 9 | 512 | 576 |
| 10 | 1024 | 1152 |
| 11 | 2048 | 2304 |
| 12 | 4096 | 4608 |

Le mode qui n’est pas une puissance de 2 (`bit 28 = 1`) produit des tailles multiples de 9, ce qui correspond probablement à des secteurs avec métadonnées (secteur de 512 octets + surcharge = 576 octets, etc.).

---

## 13. Autorisation AUTHID pour la flash

### 13.1 Architecture des contrôles

Les opérations flash traversent **deux** contrôles AUTHID, auxquels s’ajoute un contrôle d’audit :

```
Incoming flash command
       |
       v
  [Gate 1] IOC_authidGatedFlashDispatch (0x04C19124)
       |-- Check capability flags (0x1000 or 0x2000)
       |-- Check channel bitmap
       |
       v
  [Gate 2] IOC_executePipelineLoop (0x04C19254)
       |-- Check obj+0x4B8 != 0 (any capability)
       |-- Check channel bitmap
       |
       v
  [Audit] IOC_authidGatedAuditTrace
       |-- Log command if audit enabled
       |
       v
  Flash operation proceeds
```

### 13.2 Contrôle 1 : aiguillage flash

`IOC_authidGatedFlashDispatch` (0x04C19124) effectue la vérification d’autorisation principale :

```c
uint IOC_authidGatedFlashDispatch(long param_1, int param_2,
    undefined8 param_3, undefined4 param_4, ulong param_5) {
    
    uint channel = (param_5 >> 27) & 0x1F;     // 5-bit channel (0-25)
    uint flags = (uint)(param_5 >> 9) & 0x7FFFFF
                 & ((uint)param_5 >> 14 ^ 0xFFFFFFFF);
    
    // Update per-channel statistics
    func_0x04fb28e4(param_1 + channel * 12 + 0x344,
                    (uint)param_5 >> 16 & 0x7FF,
                    flags & 1);
    
    // Skip authorization for certain command sub-types
    if ((param_5 & 0x300) == 0x100) {
        return flags & 1;
    }
    
    // Determine required capability
    uint64_t required = 0x1000;         // flash-read
    if ((param_5 & 0x200) != 0) {
        required = 0x2000;              // flash-write
    }
    
    // Authorization check
    if (((required & *(uint64_t *)(param_1 + 0x4B8)) != 0) &&
        ((1 << channel & (uint)*(uint64_t *)(param_1 + 0x4B0) & 0x3FFFFFF) != 0)) {
        // AUTHORIZED: trace the event
        IOC_traceEventCapture(param_1, &config, param_2, param_3, param_4, param_5);
    }
    
    return flags & 1;
}
```

**Observations principales** :

- **Bits de commande [9:8]** : la valeur `0x100` (bit 8 défini, bit 9 effacé) contourne entièrement la vérification d’autorisation. Il s’agit apparemment d’une opération d’état/métadonnées qui ne requiert pas les indicateurs de capacité flash.
- **Bit 9** : détermine la direction lecture (0) ou écriture (1).
- **Canal** : codé dans les bits [31:27], avec jusqu’à 26 canaux (masque `& 0x3FFFFFF`).
- **Mise à jour des statistiques** : chaque commande, autorisée ou non, met à jour les statistiques par canal à `obj + channel*12 + 0x344`.

### 13.3 Contrôle 2 : boucle du pipeline

`IOC_executePipelineLoop` (0x04C19254) effectue une seconde vérification d’autorisation :

```c
// From IOC_executePipelineLoop:
if (*(long *)(param_1 + 0x4B8) == 0) {
    puVar17 = NULL;    // no capabilities -> no pipeline operations
} else {
    puVar17 = NULL;
    if (((uint)(1L << (channel & 0x3F)) &
         (uint)*(uint64_t *)(param_1 + 0x4B0) & 0x3FFFFFF) != 0) {
        puVar17 = &LAB_04c1a234;    // set trace handler
    }
}
```

Cette vérification contrôle toute la boucle du pipeline. Si `obj+0x4B8` vaut zéro (aucune capacité), le pipeline renvoie un gestionnaire nul et, dans les faits, aucune opération ne s’exécute. Si le canal n’est pas dans le bitmap, le gestionnaire de trace reste nul (aucune trace d’événement pour les canaux non autorisés).

### 13.4 Organisation des indicateurs de capacité

Le mot `obj+0x4B8` sert à la fois d’identité AUTHID et d’indicateurs de capacité :

| Bit(s) | Capacité |
|--------|------------|
| 5 | Activation du journal d’audit (S-13 : l’effacer supprime tout audit) |
| 12 (0x1000) | Autorisation de lecture flash |
| 13 (0x2000) | Autorisation d’écriture flash |
| Autres | Bits d’identité AUTHID (vérifiés par les contrôles côté noyau) |

### 13.5 Analyse des contournements

Les contrôles AUTHID lisent `obj+0x4B0` et `obj+0x4B8` — des champs de la structure partagée `softc`, qui réside en mémoire non protégée (voir S-01, S-10). Les vecteurs de contournement spécifiques sont :

1. **Corruption de softc** : si une primitive d’écriture DMA (S-03, S-14) peut cibler la structure softc, un attaquant peut définir `obj+0x4B8 |= 0x3000` (activer lecture et écriture) et `obj+0x4B0 = 0x3FFFFFF` (tous les canaux).

2. **Manipulation des bits de commande** : les commandes avec bits [9:8] = `0b01` (valeur `0x100`) ignorent entièrement le contrôle d’autorisation 1.

3. **TOCTOU entre les contrôles** : les valeurs softc peuvent changer entre le contrôle 1 (aiguillage) et le contrôle 2 (pipeline). Cette fenêtre de vérification/utilisation signifie que les mêmes valeurs ne sont pas nécessairement lues de manière cohérente.

4. **Aucune révocation** : le bitmap sur 26 bits est statique. Une fois accordé, l’accès au canal persiste pendant toute la session ; le noyau ne dispose d’aucun mécanisme pour révoquer des canaux individuels.

---

## 14. Bande passante et performances

### 14.1 Compteur de bande passante

`IOC_bandwidthCounterUpdate` (0x04E286CC) suit le débit de chaque canal :

```c
void IOC_bandwidthCounterUpdate(long param_1, ulong channel, uint *param_3) {
    ushort *counter = (ushort *)(param_1 + channel * 2 + 0x1556);
    uint limit = *(uint *)(param_1 + channel * 12 + 0x1304);
    
    uint new_count = (uint)*counter + (*param_3 & 0xF) + 1;
    
    ushort adjustment = 0;
    if ((limit & 0xFFFF) < new_count) {
        adjustment = ~(ushort)limit;    // saturate at limit
    }
    *counter = adjustment + (short)new_count;
}
```

**Suivi de la bande passante par canal** :

| Décalage | Taille | Pas | Champ |
|--------|------|--------|-------|
| `obj+0x1304` | u32 | 12 octets | Limite de bande passante (16 bits de poids faible) |
| `obj+0x1556` | u16 | 2 octets | Compteur actuel de bande passante |

Le compteur augmente de `(command_field & 0xF) + 1` à chaque opération. Lorsqu’il dépasse la limite, il sature en ajoutant `~limit` (ce qui le ramène en pratique à zéro ou près de zéro). Cela fournit un mécanisme de limitation à fenêtre glissante.

L’extraction `& 0xF` du paramètre de commande suggère un encodage de taille de transfert sur 4 bits : chaque incrément représente une unité de bande passante (probablement un bloc ou une page d’E/S flash). La plage du compteur 16 bits (0 à 65535) et les limites par canal permettent un contrôle fin du débit de chaque canal.

### 14.2 Intégration de la minuterie matérielle

La minuterie matérielle (`IOC_hwTimerRead64`, qui lit les registres `0x0201005C`/`0x02010058`) est échantillonnée à l’entrée de `IOC_commandDispatch10way` et fournit des horodatages à la microseconde pour chaque aiguillage de commande. Cela permet :

- **Mesure de latence** : temps entre l’aiguillage et l’achèvement de la commande
- **Limitation de débit** : application de limites fondées sur le temps avec les compteurs de bande passante
- **Débogage** : reconstitution de la chronologie des commandes

### 14.3 Disponibilité du canal de périphérique

`IOC_isDeviceChannelReady` (0x04E28618) vérifie si un canal de périphérique donné peut accepter de nouvelles commandes :

```c
byte IOC_isDeviceChannelReady(long param_1) {
    if (1 << (*(byte *)(param_1 + 0x17) & 0x1F)
        == (uint)*(byte *)(param_1 + 0x1A)) {
        return 0;    // channel at capacity
    } else {
        bool busy = FUN_04e50edc(param_1);
        return (busy ^ 0xFF) & 1;    // 1 if ready, 0 if busy
    }
}
```

La vérification compare un index de canal décalé (`1 << channel_id`) à un masque de disponibilité à l’offset `+0x1A`. S’ils correspondent, le canal a atteint sa capacité. Sinon, une vérification matérielle/logicielle supplémentaire (`FUN_04e50edc`) détermine si le canal est occupé.

---

## 15. Constats de sécurité

### 15.1 S-01 (élevé) : les contrôles AUTHID lisent softc non protégé

**Functions**: `IOC_authidGatedFlashDispatch` (0x04C19124), `IOC_executePipelineLoop` (0x04C19254)

Les deux contrôles AUTHID de l’IOC lisent les indicateurs de capacité depuis `obj+0x4B8` et le bitmap de canaux depuis `obj+0x4B0`. Ces champs résident dans la structure `softc` (données privées du pilote), allouée en mémoire noyau non protégée. Le noyau dispose d’un accès complet en lecture/écriture à ces champs.

**Impact sur la flash** : un attaquant disposant d’une primitive d’écriture noyau peut :
- Définir `obj+0x4B8 |= 0x3000` pour accorder les capacités de lecture et d’écriture flash
- Définir `obj+0x4B0 = 0x3FFFFFF` pour autoriser les 26 canaux
- Les contrôles 1 et 2 laisseront alors passer toute commande flash

Le code décompilé confirme qu’aucun contrôle d’intégrité (MAC, signature ou mémoire scellée) ne protège ces champs. L’A53 fait confiance aux valeurs telles quelles.

### 15.2 S-11 (moyen) : chaînes de collisions non bornées dans la table de hachage

**Functions**: `IOC_hashTableLookup` (0x04C17280), `IOC_hashTableRemove` (0x04C173B0), `IOC_hashTableFind` (0x04C172F4)

Les trois fonctions de parcours de la table de hachage utilisent des boucles sans limite :

```c
// IOC_hashTableLookup
do {
    entry = *(table_base + index * 8);
    index = bucket_count + (entry >> 48);
} while ((int)entry != search_key && entry >> 48 != 0xFFFF);
```

```c
// IOC_hashTableRemove
do {
    // traverse chain, compare key AND value
} while (true);   // only return statements exit
```

**Vecteur d’attaque** : si une chaîne de hachage est corrompue en boucle (par ex. par une TOCTOU PTE S-04 entraînant une corruption DRAM, ou par une corruption softc S-10 visant la zone de données de la table de hachage), la boucle ne se termine jamais. Comme l’A53 fonctionne en EL3 (niveau de privilège ARM le plus élevé), un blocage à cet endroit arrête toutes les opérations IOMMU et NVMe du système.

**Vecteur supplémentaire** : la fonction de hachage est appelée par un pointeur de fonction (`*(code *)*param_1`). Corrompre ce pointeur redirigerait le hachage vers une fonction contrôlée par l’attaquant, qui pourrait forcer toutes les clés dans le même compartiment et maximiser la longueur de la chaîne, même sans liens circulaires.

### 15.3 S-12 (moyen) : compteur de références du cache SRAM non atomique

**Fonction** : `IOC_sramCacheRefDecrement` (0x04E284C8)

Le code décompilé révèle une séquence classique de lecture-modification-écriture non atomique :

```c
byte *ref_ptr = (byte *)(param_1 + param_2 + 4);
byte ref = *ref_ptr;         // READ
if ((ref & 0x7F) != 0) {
    if (ref == 0x81) {
        FUN_04e55928(param_1, param_2);    // cleanup
    } else {
        *ref_ptr = ref - 1;               // WRITE (not atomic)
    }
}
```

Aucune instruction LDREX/STREX (accès exclusif ARM) n’est utilisée. Aucun spinlock ni enveloppe de désactivation des interruptions n’est présent. Le compteur de 7 bits (maximum 127) est insuffisant pour des systèmes comportant de nombreuses références concurrentes.

**Conditions de concurrence** :

| Scénario | Initial | Le thread A lit | Le thread B lit | Le thread A écrit | Le thread B écrit | Résultat |
|----------|---------|----------------|----------------|-----------------|-----------------|--------|
| Double libération | 0x81 | 0x81 | 0x81 | cleanup() | cleanup() | Double libération |
| Décrémentation perdue | 0x02 | 0x02 | 0x02 | 0x01 | 0x01 | Compteur=1, devrait valoir 0 |
| Débordement | 0x7F | - | - | +1 = 0x80 | - | Indicateur défini, compteur=0 |

La fonction de nettoyage `FUN_04e55928` modifie des bitmaps de gestion qui ne sont pas non plus protégés contre les accès concurrents, ce qui amplifie la condition de concurrence.

### 15.4 S-13 (moyen) : suppression du journal d’audit

**Fonction** : `IOC_authidGatedAuditTrace` (appelée depuis `IOC_executePipelineLoop`)

La boucle du pipeline appelle `IOC_authidGatedAuditTrace` en cas de réussite comme d’échec :

```c
// On pipeline error:
IOC_authidGatedAuditTrace(param_1, (long)param_2,
    channel, target_channel, local_64, error_code);

// On specific success condition (0x2000000000007FFF):
IOC_authidGatedAuditTrace(param_1, (long)param_2,
    channel, target_channel, local_64, result);
```

Cependant, la fonction d’audit elle-même est contrôlée par les indicateurs de capacité AUTHID (voir S-13 dans le rapport principal des constats de sécurité). Un attaquant qui corrompt `obj+0x4B8` pour effacer le bit 5 peut :
1. S’accorder les capacités de lecture/écriture flash (bits 12 et 13)
2. Supprimer simultanément toute journalisation d’audit (bit 5)
3. Effectuer des opérations flash arbitraires sans laisser de trace

La combinaison de S-01 (corruption softc) et S-13 (suppression de l’audit) permet une manipulation furtive de la flash.

---

## 16. Références croisées

### 16.1 Documents connexes

| Document | Pertinence |
|----------|-----------|
| `A53_SECURITY_FINDINGS_EN.md` | Rapport principal des constats de sécurité (S-01 à S-18) |
| `A53_KERNEL_INTERFACE_MAP_EN.md` | Interfaces côté noyau `/dev/a53mm` et SDBGP |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` | Organisation de l’espace d’adresses physiques (mappage des registres NVMe) |
| `A53_CAMPAIGN_STATE_20261116_EN.md` | Avancement de la recherche et prochaines étapes |
| `X86_A53_RAM_ACCESS_MODEL_EN.md` | Accès mémoire côté hôte aux régions A53 |
| `DMAP_FINDINGS_REPORT_EN.md` | Mesure de base dmap et parcours des tables de pages |
| `A53_MMU_UNLOCK_PLAN_EN.md` | Analyse du MMU A53 (tables de traduction de niveau 1) |
| `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` | Analyse de l’entropie du dump DRAM |

### 16.2 Principaux points de référence croisée

**Infrastructure partagée IOC <-> MMC** :
- Les deux sous-systèmes partagent la même structure `softc` (offsets +0x4B0, +0x4B8)
- Les deux utilisent des implémentations identiques de table de hachage (même structure de chaînes de collision)
- Les deux sont concernés par S-01 (AUTHID depuis softc non protégé) et S-11 (chaînes sans limite)

**Interface IOC <-> noyau** :
- Le noyau communique via le tampon circulaire partagé à la PA hôte mesurée `0x15E40000`
- Les commandes arrivent par l’ioctl `/dev/a53mm` `0xC030AC03` (call_indirect)
- AUTHID capturé à l’ouverture du périphérique depuis `ucred+0xBC` → stocké dans `softc+0x4B8`

**Matériel IOC <-> NVMe** :
- Registres du contrôleur à `0x04468800`-`0x04468814` (mappés par le TLB Syshub)
- Tête de la file d’achèvement à `0x02060018`
- Minuterie matérielle à `0x0201005C`/`0x02010058`

**Cryptographie IOC <-> ZCN** :
- Les données flash sont chiffrées/déchiffrées par ZCN avant/après les opérations NVMe
- L’isolation PASID de ZCN (S-15) est un contrôle distinct des contrôles AUTHID de l’IOC
- L’intégrité flash utilise SHA-256 (S-18), malgré les conventions de nommage qui suggèrent SHA-3

---

*End of document.*
