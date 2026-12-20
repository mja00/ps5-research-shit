# Moteur cryptographique ZCN A53 — architecture, gestion des clés et pipeline cryptographique

**Cible** : coprocesseur sécurisé A53 de la PlayStation 5 (Aeolia/Belize) — sous-système ZCN  
**Firmware** : 13.60 commercial (SRAM en direct) + 01.00 (symboles DWARF)  
**Date** : 2026-11-17  
**Classification** : rapport de bug bounty — analyse de sécurité  
**Documents associés** : `A53_SECURITY_FINDINGS_EN.md` (S-15 à S-18), `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md`, `A53_KERNEL_INTERFACE_MAP_EN.md`, `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md`

---

## Table des matières

1. [Résumé exécutif](#1-executive-summary)
2. [Architecture matérielle](#2-hardware-architecture)
3. [Algorithmes cryptographiques](#3-crypto-algorithms)
4. [Gestion des clés](#4-key-management)
5. [Chemin des données DMA](#5-dma-data-path)
6. [Pipeline de commandes](#6-command-pipeline)
7. [Communication PSP](#7-psp-communication)
8. [Autorisation AUTHID](#8-authid-authorization)
9. [Hiérarchie des classes du firmware](#9-firmware-class-hierarchy)
10. [Constats de sécurité](#10-security-findings)
11. [Corrélation avec l’analyse d’entropie](#11-entropy-analysis-correlation)
12. [Références croisées](#12-cross-references)

---

<a id="1-executive-summary"></a>
## 1. Résumé exécutif

Le moteur **ZCN** (Zcrypt/compression/NVMe) est l’accélérateur cryptographique matériel du SoC Titania de la PS5. Il est géré par le coprocesseur sécurisé ARM Cortex-A53 exécuté au niveau d’exception 3 (EL3). Il constitue l’unique chemin pour le chiffrement et le déchiffrement du stockage flash et traite le pipeline cryptographique qui protège chaque octet écrit sur la flash NVMe de la PS5 ou lu depuis celle-ci.

Les éléments tirés des symboles et de la décompilation décrivent les interfaces AES-XTS, SHA-256, CMAC, ZLIB et Key Material Block (KMB). Les captures analysées ne contenaient aucun calendrier de clés développées AES-128/256. Ce résultat négatif ne prouve pas à lui seul que toutes les clés restent dans le matériel, que le développement n’a jamais lieu dans le firmware ni que chaque dump à forte entropie provient de ZCN.

Le moteur utilise 19 files virtuelles (VQ) pour soumettre les commandes et trois moteurs DMA (IDMA, ODMA, PTDMA) pour transporter les données. L’isolation fondée sur le PASID est destinée à séparer les commandes provenant d’espaces d’adressage différents, mais l’analyse a révélé qu’un bit de privilège au niveau de la commande (bit 26) peut contourner cette isolation (constat S-15, gravité élevée).

Ce document rassemble les résultats de la décompilation de la SRAM en direct (FW 13.60), des symboles de débogage DWARF (FW 01.00), de l’analyse des registres matériels et de 238 Mio de données de dump DRAM.

**Note sur la portée de la carte mémoire (2026-11-17)** : les classes ZCN et les chemins cryptographiques du firmware ne permettent pas, à eux seuls, d’identifier une allocation côté hôte particulière comme entrée ou sortie de ZCN. Les captures `mmdriverparam`, les plages `pagetable2nd`/`mmprivate` à forte entropie et les dumps candidats du contrôleur ne disposent d’aucune chaîne pointeur/flux de données vérifiée vers ce moteur dans les éléments actuels de la carte mémoire. Leur entropie ne prouve ni chiffrement, ni compression, ni appartenance à un emplacement de clé.

---

<a id="2-hardware-architecture"></a>
## 2. Architecture matérielle

### 2.1 Carte des registres MMIO

Le moteur ZCN occupe une région MMIO dédiée dont l’adresse de base est `0x022E0000`.

| Adresse | Registre | Fonction | Accès |
|---------|----------|----------|--------|
| `0x022E0000` | Base ZCN | Base / état du moteur | L/E |
| `0x022E000C` | Mp4ZcnReqID_Config0 | Configuration 0 du filtre d’identifiant de requête | L/E |
| `0x022E0010` | Mp4ZcnReqID_Config1 | Configuration 1 du filtre d’identifiant de requête | L/E |
| `0x02290000` | État d’achèvement | Octet d’état d’achèvement PTDMA | Lecture |
| `0x022902A8` | Taille de l’anneau | Registre de taille d’anneau PTDMA (`& 0x7FFF`) | Lecture |
| `0x022902B4` | Index du producteur | Index du producteur PTDMA (`& 0x7FFF`) | Lecture |
| `0x022902F8` | Indicateurs d’erreur | Indicateurs d’erreur/état (motif 0x800C0000) | Lecture |

### 2.2 Registres de sonnette BAR2

Le périphérique PCIe ZCN expose des registres mappés sur BAR2 qui servent de sonnette matérielle pour la communication x86-vers-A53 :

| Décalage BAR2 | Direction | Rôle |
|-------------|-----------|---------|
| `0xF6000` | Écriture | Déclencheur de la sonnette (valeur de commande, p. ex. `0x20303000`) |
| `0xF7000` | Écriture | Adresse du tampon IOMMU [63:32] |
| `0xF8000` | Écriture | Adresse du tampon IOMMU [31:0] |
| `0xF9000` | Écriture | Capacité du tampon en octets |

Le noyau x86 déclenche le traitement par l’A53 en écrivant l’adresse IOMMU d’un tampon de commandes dans les registres BAR2, puis la valeur de commande dans la sonnette à `0xF6000`. Le firmware A53 traduit l’adresse IOMMU via son TLB Syshub pour localiser le tampon physique.

### 2.3 Files virtuelles (VQ)

Le moteur ZCN fournit **19 files virtuelles** pour la soumission des commandes. Chaque VQ est un canal de commande indépendant doté de son propre anneau de soumission et d’achèvement. Cette architecture permet d’exécuter simultanément des opérations cryptographiques provenant de sources différentes, sans blocage.

```
                        ZCN Crypto Engine (MMIO 0x022E0000)
                        ══════════════════════════════════════
                                        │
              ┌─────────────────────────┴─────────────────────────┐
              │                                                     │
        ┌─────▼──────┐                                      ┌──────▼──────┐
        │  VQ[0..18] │   19 Virtual Queues                  │   KMB Slots │
        │  (command   │   (independent submission/           │   (key-slot │
        │   channels) │    completion rings)                 │   interface)│
        └─────┬──────┘                                      └──────┬──────┘
              │                                                     │
    ┌─────────┼─────────────┬───────────────────┐                  │
    │         │             │                   │                  │
┌───▼──┐  ┌──▼───┐  ┌─────▼─────┐  ┌─────────▼──────────────────▼──┐
│ IDMA │  │ ODMA │  │  PTDMA    │  │  Crypto Core                   │
│(input│  │(out- │  │ (page-tbl │  │  AES-XTS + SHA-256 + CMAC      │
│ DMA) │  │ DMA) │  │  DMA)     │  │  + ZLIB compression            │
└──────┘  └──────┘  └───────────┘  └────────────────────────────────┘
```

### 2.4 Moteurs DMA

| Moteur | Nom complet | Rôle |
|--------|-----------|------|
| **IDMA** | DMA d’entrée | Récupère le texte clair/chiffré de la DRAM et l’envoie au cœur cryptographique |
| **ODMA** | DMA de sortie | Réécrit les données traitées par le cœur cryptographique dans la DRAM |
| **PTDMA** | DMA des tables de pages | Gère les recherches dans les tables de pages et la traduction d’adresses pour les opérations DMA cryptographiques |

Pendant les opérations cryptographiques, les données transitent exclusivement par les moteurs DMA. Le processeur ne manipule jamais directement le texte clair ou chiffré : cette conception de sécurité évite que le matériel de clé et les données sensibles apparaissent dans une mémoire accessible au processeur.

---

<a id="3-crypto-algorithms"></a>
## 3. Algorithmes cryptographiques

### 3.1 AES-XTS — chiffrement du disque

AES-XTS (mode XEX à livre de codes avec vol de texte chiffré) est l’algorithme de chiffrement principal du stockage flash NVMe. Chaque secteur écrit sur la flash est chiffré par AES-XTS et chaque secteur lu est déchiffré.

- **Rôle** : chiffrement intégral du stockage NVMe
- **Taille de clé** : 256 bits (deux clés de 128 bits : l’une pour chiffrer les blocs, l’autre pour chiffrer le tweak)
- **Tweak** : dérivé du secteur (à partir du LBA), afin que chaque secteur possède un texte chiffré unique, même si le texte clair est identique
- **Implémentation matérielle** : le développement de clé s’effectue entièrement dans le moteur matériel ZCN. Le firmware charge les clés dans les emplacements KMB ; le moteur effectue l’ordonnancement en interne.

### 3.2 SHA-256 — intégrité des données

SHA-256 vérifie l’intégrité des données flash.

- **Rôle** : contrôles d’intégrité par hachage des données stockées
- **Note d’implémentation (S-18)** : la fonction firmware `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) écrit les valeurs initiales standard de SHA-256 dans le contexte de hachage SRAM du moteur ZCN, malgré le nom de fonction « SHA-3 » (Keccak). Les constantes IV confirment SHA-256 :

```c
// From zcnDriverInitializeSramSha3Context (DWARF 0x06033590):
// Standard FIPS 180-4 SHA-256 initialization vectors:
H[0] = 0x6a09e667;  H[1] = 0xbb67ae85;
H[2] = 0x3c6ef372;  H[3] = 0xa54ff53a;
H[4] = 0x510e527f;  H[5] = 0x9b05688c;
H[6] = 0x1f83d9ab;  H[7] = 0x5be0cd19;
```

La résistance aux collisions est de 128 bits (borne anniversaire), et non de 256 bits comme celle qu’offrirait SHA-3. Aucun impact direct sur la sécurité n’est établi, mais l’écart de nomenclature peut induire en erreur lors des évaluations de sécurité.

### 3.3 CMAC — authentification

CMAC (code d’authentification de message fondé sur un chiffrement) fournit une authentification cryptographique.

- **Rôle** : authentifier les blocs de données pour détecter toute altération
- **Algorithme** : AES-CMAC selon NIST SP 800-38B
- **Rôle dans le pipeline** : appliqué après le chiffrement (chiffrer puis authentifier) ou comme étape d’authentification autonome, selon le type de commande

### 3.4 ZLIB — compression

La compression ZLIB est intégrée au pipeline cryptographique sous la forme d’une étape accélérée matériellement.

- **Rôle** : réduire l’espace de stockage nécessaire avant le chiffrement
- **Position dans le pipeline** : la compression précède le chiffrement à l’écriture ; la décompression suit le déchiffrement à la lecture
- **Accélération matérielle** : le moteur ZCN effectue la compression matériellement, sans mobiliser le processeur

### 3.5 Ordre du pipeline

Pour une opération d’écriture NVMe typique :

```
Plaintext → ZLIB compress → AES-XTS encrypt → SHA-256 hash → CMAC auth → Flash
```

Pour une opération de lecture NVMe typique :

```
Flash → CMAC verify → SHA-256 verify → AES-XTS decrypt → ZLIB decompress → Plaintext
```

---

<a id="4-key-management"></a>
## 4. Gestion des clés

### 4.1 Blocs de matériau de clé (KMB)

Les KMB sont le mécanisme central de stockage des clés du moteur ZCN. Ce sont des registres matériels dédiés ou de la SRAM intégrés au silicium ZCN — ils ne sont pas mappés dans l’espace DRAM de l’A53.

**Properties (evidence scope):**
- **Interface matérielle des emplacements de clés** : le code décompilé et les symboles exposent des interfaces de commandes et de registres liées aux KMB. Cela étaye l’existence d’emplacements gérés par le matériel, mais les éléments examinés ne prouvent pas que tous les chemins de chargement des clés soient en écriture seule ni qu’aucune voie indirecte de relecture n’existe.
- **Cycle de vie** : la planification des emplacements et le comportement d’effacement nécessitent des éléments de preuve au niveau des commandes ou du matériel ; ne les déduisez pas des seuls noms d’interface.
- **Indexation par numéro d’emplacement** : les commandes référencent les clés par l’index de leur emplacement KMB, et non par leur valeur. Le moteur ZCN résout cet index en matériau de clé réel en interne.
- **Extension de clé** : aucune routine de type `aes_expand_key()` ni aucun calendrier étendu correspondant n’a été identifié dans le firmware ou les captures examinés. Cela ne permet pas de déterminer où s’effectue toute l’extension et n’exclut pas un état transitoire ou non observé.

### 4.2 Voies de dérivation des clés

Selon la hiérarchie des classes DWARF et le firmware décompilé :

```
PSP (Platform Security Processor)
  │
  │  Key provisioning via secure inter-processor channel
  │
  ▼
A53 Firmware (EL3)
  │
  │  zcnDriverStartup() — initializes ZCN engine
  │  Loads key material into KMB slots via MMIO writes
  │
  ▼
ZCN KMB Slots (hardware)
  │
  │  Key index referenced in VQ commands
  │  Hardware resolves index → key material
  │  AES key expansion in hardware
  │
  ▼
Crypto Core (AES-XTS / CMAC engine)
```

Le chemin de provisionnement PSP-vers-A53 et le chargement ultérieur des KMB constituent un modèle de travail fondé sur les symboles et chemins de code disponibles ; les éléments présentés ne démontrent ni la provenance complète des clés, ni la conservation éventuelle d’une copie par le firmware.

### 4.3 Pourquoi les clés n’apparaissent pas en DRAM

Cette hypothèse a été évaluée empiriquement par l’analyse exhaustive de toute la mémoire capturée :

1. **Aucun calendrier de clés AES trouvé** : le balayage documenté n’a trouvé aucun calendrier correspondant dans les captures inspectées. Ce résultat se limite aux octets et aux critères de recherche utilisés.
2. **Aucune routine logicielle de développement identifiée** : la décompilation examinée ne contient aucun équivalent identifié de `aes_expand_key` ; cela ne prouve pas que le développement ait lieu uniquement dans le matériel.
3. **Éléments relatifs au chemin DMA** : les interfaces IDMA/crypto/ODMA sont présentes. Elles ne démontrent pas que chaque opération évite les tampons intermédiaires visibles par le processeur.
4. **Moment des captures** : les instantanés ne révèlent pas l’état transitoire des clés pendant les opérations actives ni si cet état est effacé.
5. **Aucune réutilisation de flux de clés** : l’analyse interrégionale de 987 964 blocs alignés sur 16 octets n’a trouvé aucune répétition entre les régions à forte entropie. Chaque bloc chiffré est unique.

### 4.4 Gestion des erreurs KMB (S-17)

Le gestionnaire d’erreurs ZCN `handleAllZcnErrors` (DWARF 0x0602C9BC) traite `kZcnError_ILLEGAL_KMB_ACCESS` comme une erreur d’utilisation récupérable, et non comme une violation de sécurité fatale :

```c
// From handleAllZcnErrors error dispatch:
case kZcnError_ILLEGAL_KMB_ACCESS:
    error_class = kIoControllerSysError_UsageError_IllegalKmbIndex;
    // Falls through to handleDeviceOpSourceErrorNotifyCommand
    // — a notification, NOT a halt
    break;
```

Après la notification d’erreur, l’IOC poursuit le traitement de la commande suivante. Cela permet d’énumérer les emplacements de clés : un attaquant capable de soumettre des commandes ZCN peut sonder les indices KMB sans arrêter le système. Chaque sondage révèle si l’indice d’emplacement est valide (aucune erreur) ou invalide (`ILLEGAL_KMB_ACCESS`).

---

<a id="5-dma-data-path"></a>
## 5. Chemin des données DMA

### 5.1 Flux IDMA/ODMA

Le chemin des données cryptographiques repose entièrement sur le DMA :

```
                DRAM                    ZCN Engine                    DRAM
              (source)                                             (destination)
                 │                                                     ▲
                 │  IDMA fetch                                         │  ODMA store
                 ▼                                                     │
           ┌──────────┐    ┌────────────────────────┐    ┌──────────┐
           │  IDMA    │───>│  Crypto Core            │───>│  ODMA    │
           │  Engine  │    │  (AES-XTS/SHA/CMAC/ZLIB)│    │  Engine  │
           └──────────┘    └────────────────────────┘    └──────────┘
                                       │
                                       │ Key material from KMB
                                       │ (hardware-internal path)
                                       ▼
                                 ┌──────────┐
                                 │  KMB     │
                                 │  Slots   │
                                 └──────────┘
```

Le processeur est entièrement exclu du chemin des données pendant les opérations cryptographiques. Dans le pipeline cryptographique, le texte clair et le texte chiffré n’apparaissent jamais dans les registres du processeur ni dans des tampons qui lui sont accessibles. Cette propriété découle de l’architecture matérielle, et non d’une politique du firmware.

### 5.2 Brouillage des adresses

Les adresses DMA subissent une transformation de brouillage fondée sur XOR lors du traitement des achèvements PTDMA :

```c
// From IOC_ptdmaCompletionProcess (0x04C17C00):
// Address scrambling: XOR bit 19 when address is in the high range
uVar5 = (ulong)puVar6 & 0xfffff ^ 0x80000;
if (uVar2 < 0x4c7fff8) {
    uVar5 = (ulong)puVar6 & 0xfffff;  // No scramble for low addresses
}
```

Règle de brouillage :

```
if (addr[19:0] >> 19) >= 0x99:
    addr[19:0] ^= 0x80000
```

Ce XOR avec `0x80000` inverse le bit 19 de l’adresse. Le brouillage est **immédiatement réversible** (XOR est son propre inverse) et ne s’applique qu’aux fonctions d’aiguillage des étapes du pipeline MMC/IOC. Il s’agit d’une mesure d’obfuscation, pas d’une frontière de sécurité (constat S-02, informationnel).

### 5.3 PTDMA — DMA des tables de pages

PTDMA gère les opérations de tables de pages pour les moteurs DMA cryptographiques. Il utilise une architecture d’anneaux de commandes et d’achèvement :

**Soumission des commandes** (`IOC_ptdmaPutCommandCopy`, 0x04E281C4) :

```c
void IOC_ptdmaPutCommandCopy(long param_1, uint param_2, int param_3,
                              uint param_4, uint param_5) {
    FUN_0501d5a4(0x54263cd0,          // magic constant (command tag)
                 param_1 + 0x1200,     // command ring base
                 param_1 + 0x11a0,     // ring state structure
                 param_2, param_3, param_4, param_5);
}
```

**Traitement des achèvements** (`IOC_ptdmaVqProcessCompletions`, 0x04C19028) :

Le gestionnaire d’achèvements parcourt l’anneau d’achèvement PTDMA et consomme les entrées dont les bits d’état attendus sont définis (`0x40` dans le masque `0x14C0`) :

```c
// From IOC_ptdmaVqProcessCompletions (0x04C19028):
while (uVar8 < ((uint)(uVar5 >> 0x20) & 0x1ffff)) {
    func_0x04fb210c(lVar1, uVar3, &local_34);
    if ((local_34 & 0x14c0) != 0x40) break;  // Expected completion status
    uVar3 = uVar3 + (local_34 & 0x1f) + 1;   // Advance by entry count
    uVar8 = uVar8 + (local_34 & 0x1f) + 1;
    // ... ring wrap handling ...
}
```

L’anneau d’achèvement PTDMA utilise un modèle producteur/consommateur avec des indices sur 17 bits (`& 0x1FFFF`) et une synchronisation matériel-firmware par les registres `0x022902A8` (taille de l’anneau) et `0x022902B4` (index du producteur).

---

<a id="6-command-pipeline"></a>
## 6. Pipeline de commandes

### 6.1 Flux de bout en bout

Une opération cryptographique suit le chemin ci-dessous, depuis l’hôte x86 jusqu’au matériel ZCN :

```
x86 Kernel
  │
  │  1. Build command buffer in shared DMA memory
  │  2. Write IOMMU address to ZCN BAR2 registers
  │  3. Ring doorbell (BAR2 + 0xF6000)
  │
  ▼
A53 Firmware (EL3, SRAM)
  │
  │  4. IOC_commandDispatch10way() — 10-way dispatch table
  │  5. IOC_authidGatedFlashDispatch() — AUTHID capability check
  │  6. IOC_executePipelineLoop() — pipeline execution with VQ staging
  │
  ▼
ZCN Virtual Queue
  │
  │  7. Command submitted to VQ[n]
  │  8. IDMA fetches source data
  │  9. Crypto core processes (AES-XTS/SHA-256/CMAC/ZLIB)
  │  10. ODMA writes result
  │  11. Completion posted to VQ completion ring
  │
  ▼
A53 Firmware
  │
  │  12. IOC_ptdmaVqProcessCompletions() — consume completions
  │  13. Update NVMe SQE status
  │
  ▼
x86 Kernel
  │
  │  14. Poll for NVMe completion
```

### 6.2 Aiguillage des commandes (`IOC_commandDispatch10way`)

L’aiguilleur principal de commandes à 0x04C1ABA4 utilise une table de saut à 10 voies pour router les commandes entrantes :

```c
// From IOC_commandDispatch10way (0x04C1ABA4):
undefined8 IOC_commandDispatch10way(void) {
    IOC_hwTimerRead64();  // Timestamp for tracing
    if (((in_w3 < 2) || (in_w3 < 5)) && (in_w4 - 4U < 10)) {
        // 10-way dispatch via jump table at 0x640dbc8
        uVar1 = (*(code *)(&DAT_04c1ac4c +
            (ulong)*(byte *)((ulong)(in_w4 - 4U) + 0x640dbc8) * 4))();
        return uVar1;
    }
    return 1;  // Invalid command
}
```

La table de saut à `0x640DBC8` contient des décalages en octets vers le tableau des cibles d’aiguillage, qui commence à `0x04C1AC4C`. Les opcodes de commande 4 à 13 sont aiguillés ; les valeurs hors de cette plage renvoient le code d’erreur 1.

### 6.3 Boucle d’exécution du pipeline (`IOC_executePipelineLoop`)

La boucle d’exécution du pipeline à 0x04C19254 est la fonction centrale d’ordonnancement qui fait passer les commandes dans le moteur cryptographique. Principaux comportements relevés dans la décompilation :

1. **Contrôle AUTHID** : vérifie `softc+0x4B8` (indicateurs de capacité) et `softc+0x4B0` (bitmap de canaux sur 26 bits) avant d’autoriser l’exécution d’une commande.

2. **Suivi des étapes du pipeline** : utilise un champ d’état de 4 bits par canal du pipeline, stocké dans un tableau compacté à `softc+0x4C0` :
   ```c
   uVar3 = (uint)(*(ulong *)(lVar1 + (ulong)uVar4 * 8) >> uVar13) & 0xf;
   ```
   Valeurs d’étape : 2 = terminé/bloqué, 5 = prêt à écrire, 6 = contournement.

3. **Vérification de capacité des anneaux** : vérifie que l’anneau de destination et l’anneau source disposent d’espace avant la soumission :
   ```c
   if ((((uint)*(ushort *)(lVar11 + 0x394) - (*(uint *)(lVar11 + 0x398) & 0x1ffff)) + 1 < 5) ||
      (*(ushort *)(lVar9 + 0x348) + 1 == (*(uint *)(lVar9 + 0x34c) & 0x1ffff))) {
       return 1;  // Rings full, back-pressure
   }
   ```

4. **Traçage d’audit** : en cas d’échec d’une commande (retour négatif), appelle `IOC_authidGatedAuditTrace` avec l’index du canal, l’ID de commande et le code d’erreur ; toutefois, la journalisation d’audit peut être supprimée par les indicateurs de capacité AUTHID (constat S-13).

5. **Bitmap d’activité du pipeline** : un bitmap de 32 bits à `softc+0x4D0` suit les canaux qui ont des commandes actives. La boucle se termine lorsque le bit du canal cible est effacé.

### 6.4 Intégration à la file de soumission NVMe

Les commandes qui terminent le pipeline cryptographique sont soumises au matériel NVMe via `IOC_NvmSubmissionQueue_putSqe` (0x04E282C4) :

```c
void IOC_NvmSubmissionQueue_putSqe(long param_1, int param_2, int param_3) {
    FUN_04e576b4(param_1,
                 (uint)*(byte *)(param_1 + 0x308) + param_2,  // SQ tail + offset
                 param_3);                                      // SQE data
}
```

L’octet à `param_1 + 0x308` est l’index de base de la file de soumission NVMe ; il permet à l’IOC de gérer plusieurs files NVMe depuis un seul chemin de commande.

---

<a id="7-psp-communication"></a>
## 7. Communication avec le PSP

### 7.1 Architecture interprocesseur

Le PSP (processeur de sécurité de plateforme) constitue la racine de confiance de l’architecture de sécurité de la PS5. Il communique avec l’A53 par un canal interprocesseur sécurisé :

```
PSP (AMD Platform Security Processor)
  │
  │  Secure inter-processor ring
  │  (key provisioning, policy enforcement)
  │
  ▼
A53 Secure Processor (EL3)
  │
  │  Key loading into ZCN KMB slots
  │  DVM/SDP control configuration
  │
  ▼
ZCN Crypto Engine
```

### 7.2 Communication noyau-PSP par Secure Mail

Le noyau x86 communique avec le PSP via la fonction `sceSblServiceSysMailSend` (décalage noyau `0x5B44A0`), qui fournit le transport Secure Mail générique. Certaines opérations propres à l’A53 utilisent des enveloppes dédiées :

| Fonction | Décalage noyau | Sélecteur | Rôle |
|----------|---------------|----------|---------|
| `sceSblMp4SyshubSetTlbs` | `0xE42F70` | `0x16` | Configure les entrées TLB Syshub G6-vers-PA |
| `sceSblMp4SyshubDumpTlbs` | `0xE430E0` | `0x17` | Lit la configuration TLB actuelle |
| `sceSblMp4SetDvmSdpControl2` | `0xE43340` | `0x19` | Définit le contrôle de cohérence DVM/SDP — `f(AUTHID)` |
| Chargeur binaire WAC | `0xE430D0` | `0x3D` | Charge des binaires WAC (contrôle d’accès en écriture) |

### 7.3 Contrôle DVM/SDP

Les registres de contrôle DVM (mémoire virtuelle distribuée) et SDP (chemin d’affichage sécurisé) régissent la cohérence de l’IOMMU. Le constat essentiel est que la valeur de contrôle DVM/SDP est une **fonction déterministe de l’AUTHID**. Le noyau x86 la configure au moyen du sélecteur Secure Mail `0x19`, et le firmware A53 utilise comme clé de recherche l’AUTHID stocké à `softc+0x4B8`.

Cela crée une chaîne de dépendance : la politique du PSP détermine les AUTHID acceptés, et le firmware A53 applique cette correspondance. Si la fonction de correspondance AUTHID-contrôle est retrouvée, la portée d’accès de tout AUTHID devient prévisible.

### 7.4 Ce que le PSP fournit à ZCN

D’après l’analyse de l’architecture :

1. **Matériel de clé maître** : le PSP fournit des clés de chiffrement à l’A53 pour les charger dans les emplacements KMB de ZCN. Le protocole de provisionnement utilise l’anneau interprocesseur sécurisé.
2. **Décisions de politique** : détermination des capacités accordées à chaque AUTHID (lecture flash, écriture flash, autorisations de canal).
3. **Existence d’une interface TMR** : le noyau expose les opérations VMMCALL/TMR. Les tests de lecture actuels ne montrent pas que TMR provoque les valeurs `0xFF` aux adresses candidates basses associées à G6, ni qu’il protège les plages candidates de PA élevée.
4. **Initialisation au démarrage** : le PSP charge l’image du firmware A53 elle-même (`a53.elf` à G6 `0x88100000`).

---

<a id="8-authid-authorization"></a>
## 8. Autorisation AUTHID

### 8.1 Architecture des contrôles

Quatre contrôles AUTHID protègent les opérations A53 : deux pour le sous-système MMC (IOMMU) et deux pour le sous-système IOC (NVMe/cryptographie) :

| Contrôle | Fonction | Adresse | Sous-système | Vérification |
|------|----------|---------|-----------|-------|
| Aiguillage MMC | `authid_gate_cmd_dispatch` | `0x04C02458` | MMC | Bitmap de canaux + capacité |
| Achèvement MMC | `MMC_completionAuthidGate` | `0x04C02328` | MMC | Bitmap de canaux + capacité |
| Aiguillage IOC | `IOC_authidGatedFlashDispatch` | `0x04C19124` | IOC | Bitmap de canaux + capacité + indicateur L/E |
| Pipeline IOC | `IOC_executePipelineLoop` | `0x04C19254` | IOC | Bitmap de canaux + capacité |

### 8.2 Contrôle AUTHID IOC — décompilation

La fonction `IOC_authidGatedFlashDispatch` (0x04C19124) constitue le contrôle principal de toutes les opérations cryptographiques sur la flash :

```c
// From IOC_authidGatedFlashDispatch (0x04C19124):
uint IOC_authidGatedFlashDispatch(long obj, int param_2,
        undefined8 param_3, undefined4 param_4, ulong param_5) {
    
    uint channel = (param_5 >> 27) & 0x1F;       // 5-bit channel index
    uint cmd_flags = (uint)param_5;
    
    // Extract operation type from bits [8:9]
    if ((cmd_flags & 0x300) != 0x100) {
        // Determine required capability: 0x1000=read, 0x2000=write
        ulong required = 0x1000;
        if ((param_5 & 0x200) != 0) {
            required = 0x2000;  // Write operation
        }
        
        // Check AUTHID capability flags at softc+0x4B8
        if ((required & *(ulong *)(obj + 0x4b8)) != 0) {
            // Check 26-bit channel bitmap at softc+0x4B0
            if ((1 << channel) & (uint)*(undefined8 *)(obj + 0x4b0) & 0x3ffffff) != 0) {
                // AUTHORIZED — dispatch the command
                IOC_traceEventCapture(obj, ...);
            }
        }
    }
    return result;
}
```

### 8.3 Données d’autorisation dans `softc`

| Décalage | Taille | Champ | Description |
|--------|------|-------|-------------|
| `+0x4B0` | 8 | Bitmap de canaux | Bitmap sur 26 bits ; `(1 << channel) & bitmap & 0x3FFFFFF` doit être non nul |
| `+0x4B8` | 8 | Indicateurs de capacité | `0x1000` = lecture flash autorisée, `0x2000` = écriture flash autorisée |
| `+0x4B0` à `+0x508` | ~88 | Contexte d’autorisation complet | AUTHID, capacités, état du pipeline, configuration NVMe |

### 8.4 Chemins de contournement

Les quatre contrôles AUTHID lisent la structure `softc` non protégée en DRAM. Cette structure est :
- allouée dans une mémoire mappée par le noyau ;
- lisible et inscriptible depuis le côté noyau x86 via `kernel_copyout` / `kernel_copyin` ;
- dépourvue de protection d’intégrité (pas de MAC ni de verrou matériel).

Modifier l’AUTHID ou les indicateurs de capacité de `softc` depuis le noyau changerait les décisions d’autorisation de l’A53 pour toutes les commandes suivantes. Ce point est documenté comme constat S-10 (gravité élevée) dans le rapport des constats de sécurité.

---

<a id="9-firmware-class-hierarchy"></a>
## 9. Hiérarchie des classes du firmware

### 9.1 Classes confirmées par DWARF

Les symboles de débogage DWARF du FW 01.00 révèlent la hiérarchie complète des classes C++ du sous-système ZCN. Toutes les classes appartiennent à l’espace de noms `A53::ZCN` :

```
A53::ZCN::ZcnDriver                     — Top-level driver, owns all VQs
  │
  ├── A53::ZCN::ZcnVq                   — Per-queue abstraction (19 instances)
  │     ├── Submission ring management
  │     ├── Completion ring management
  │     └── PASID extraction (zcnGetCommandPasid)
  │
  ├── A53::ZCN::PtdmaEngine             — Page Table DMA engine
  │     ├── Command submission (IOC_ptdmaPutCommandCopy)
  │     └── Completion processing (IOC_ptdmaVqProcessCompletions)
  │
  ├── A53::ZCN::IdmaEngine              — Input DMA engine
  │     └── Fetches source data from DRAM into crypto core
  │
  ├── A53::ZCN::OdmaEngine              — Output DMA engine
  │     └── Writes processed data from crypto core to DRAM
  │
  └── A53::ZCN::MMDriverParam           — DWARF class name; role/instance unverified
        └── No verified link to the 320 KB allocation at PA 0x47F200000
```

### 9.2 Fonctions DWARF principales

| Adresse DWARF | Nom de fonction | Rôle |
|---------------|---------------|------|
| `0x0602C9BC` | `handleAllZcnErrors` | Gestionnaire d’erreurs ZCN (accès KMB, erreurs PASID) |
| `0x0602D020` | `zcnGetCommandPasid` | Extrait le PASID de la commande ; contournement par le bit 26 |
| `0x06033590` | `zcnDriverInitializeSramSha3Context` | Charge l’IV SHA-256 (malgré le nom « SHA-3 ») |
| `0x06033654` | `zcnDriverStartup` | Initialisation du moteur, mise à zéro de la configuration ReqID |

### 9.3 Fonctions IOC (SRAM 13.60)

| Adresse | Décalage SRAM | Fonction | Catégorie |
|---------|-------------|----------|----------|
| `0x04C16994` | `0x116994` | `IOC_nvmControllerEnable` | Init. NVMe |
| `0x04C17098` | `0x117098` | `IOC_ringInit` | Tampon circulaire |
| `0x04C1712C` | `0x11712C` | `IOC_ringInsertFreeElement` | Tampon circulaire |
| `0x04C17168` | `0x117168` | `IOC_hashTableInsert` | Table de hachage |
| `0x04C17244` | `0x117244` | `IOC_ringRemoveFreeElement` | Tampon circulaire |
| `0x04C17280` | `0x117280` | `IOC_hashTableLookup` | Table de hachage |
| `0x04C172F4` | `0x1172F4` | `IOC_hashTableFind` | Table de hachage |
| `0x04C173B0` | `0x1173B0` | `IOC_hashTableRemove` | Table de hachage |
| `0x04C184AC` | `0x1184AC` | `IOC_hwTimerRead64` | Minuterie |
| `0x04C184D0` | `0x1184D0` | `IOC_processNvmCompletions` | CQ NVMe |
| `0x04C185F0` | `0x1185F0` | `IOC_updateForNvmIoCompletions` | CQ NVMe |
| `0x04C18710` | `0x118710` | `IOC_execute` | **Cycle principal** |
| `0x04C1882C` | `0x11882C` | `IOC_executeCommands` | **Boucle des commandes** |
| `0x04C18FFC` | `0x118FFC` | `IOC_ringReadEntry` | Tampon circulaire |
| `0x04C19028` | `0x119028` | `IOC_ptdmaVqProcessCompletions` | PTDMA |
| `0x04C19124` | `0x119124` | `IOC_authidGatedFlashDispatch` | **Contrôle de sécurité** |
| `0x04C19254` | `0x119254` | `IOC_executePipelineLoop` | **Pipeline** |
| `0x04C1ABA4` | `0x11ABA4` | `IOC_commandDispatch10way` | **Aiguillage** |
| `0x04E281C4` | (DRAM) | `IOC_ptdmaPutCommandCopy` | Soumission PTDMA |
| `0x04E282C4` | (DRAM) | `IOC_NvmSubmissionQueue_putSqe` | SQ NVMe |
| `0x04E28264` | (DRAM) | `IOC_clearNsidPartitionBit` | Gestion des partitions |

---

<a id="10-security-findings"></a>
## 10. Constats de sécurité

### S-15 : contournement PASID du moteur cryptographique ZCN via le bit 26 de commande (ÉLEVÉ)

**Catégorie** : contrôle d’accès — moteur cryptographique

La fonction d’extraction du PASID `zcnGetCommandPasid` (DWARF 0x0602D020) comporte une voie d’élévation de privilèges : lorsque le bit 26 du premier dword de la commande est défini, le PASID est forcé à 0 (le PASID du noyau), ce qui contourne l’isolation des espaces d’adressage.

```c
// From zcnGetCommandPasid (DWARF 0x0602D020):
if ((cmd[0] >> 26) & 1) {
    *out_pasid = 0;  // Forced to kernel PASID
}
```

**Impact :** l’isolation PASID constitue la principale frontière entre les sources de commandes du moteur ZCN. Son contournement permet des DMA entre espaces d’adressage : une commande issue d’un contexte peut lire ou écrire dans la mémoire d’un autre. Combiné au modèle AUTHID unifié (S-01) et à la gestion des clés AES-XTS, cela pourrait permettre de déchiffrer des données appartenant à d’autres processus ou au noyau.

**Surface d’attaque :** un attaquant ayant un accès en écriture à la file de commandes SRAM ou la capacité d’injecter des commandes de pipeline forgées peut définir le bit 26 de n’importe quelle commande ZCN et l’élever au privilège PASID du noyau.

---

### S-16 : configuration des Request ID ZCN mise à zéro à l’initialisation (MOYEN)

**Catégorie** : configuration — moteur cryptographique

Pendant `zcnDriverStartup` (DWARF 0x06033654), les deux registres de configuration des Request ID sont mis à zéro :

```c
// From zcnDriverStartup:
*(uint32_t*)0x022E000C = 0;  // Mp4ZcnReqID_Config0
*(uint32_t*)0x022E0010 = 0;  // Mp4ZcnReqID_Config1
```

Ces registres servent à valider l’identité, au niveau du bus, des sources des transactions DMA. Une configuration mise à zéro désactive entièrement cette validation.

**Impact :** sans filtrage des Request ID, le matériel ne vérifie pas la source des soumissions de commandes ZCN au niveau du bus PCIe. Tout maître de bus capable d’écrire dans les files de commandes SRAM de ZCN verra ses commandes acceptées. Cela réduit la défense en profondeur : le contrôle AUTHID du firmware constitue l’unique vérification d’autorisation.

---

### S-17 : un accès KMB illégal est récupérable (MOYEN)

**Catégorie :** gestion des clés cryptographiques

Le gestionnaire d’erreurs ZCN `handleAllZcnErrors` (DWARF 0x0602C9BC) traite `kZcnError_ILLEGAL_KMB_ACCESS` comme une erreur d’utilisation (`kIoControllerSysError_UsageError_IllegalKmbIndex`), puis passe à `handleDeviceOpSourceErrorNotifyCommand` — un gestionnaire de notification, et non un arrêt.

**Impact :** un attaquant capable de soumettre des commandes ZCN peut énumérer les indices des emplacements de clés KMB sans provoquer l’arrêt du système. Chaque sonde révèle :
- **Index valide** : aucune erreur, la commande poursuit le traitement cryptographique
- **Indice invalide** : notification d’erreur `ILLEGAL_KMB_ACCESS`, l’IOC passe à la commande suivante.

La réponse d’erreur encode également des informations de diagnostic (adresse fautive, source de l’erreur), ce qui facilite encore l’énumération. Combiné au contournement PASID (S-15), cela permet de sonder systématiquement l’espace des emplacements de clés pour déterminer lesquels sont occupés et lesquels sont vides.

---

### S-18 : SHA-256 utilisé malgré la dénomination « SHA-3 » (INFORMATIF)

**Catégorie** : conception cryptographique

La fonction `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) écrit les vecteurs d’initialisation SHA-256 standard de la norme FIPS 180-4, et non les valeurs SHA-3 (Keccak).

**Vecteurs IV SHA-256 confirmés** :
```
0x6a09e667  0xbb67ae85  0x3c6ef372  0xa54ff53a
0x510e527f  0x9b05688c  0x1f83d9ab  0x5be0cd19
```

**Impact :** SHA-256 reste cryptographiquement sûr pour le contrôle d’intégrité. Toutefois, sa résistance aux collisions est de 128 bits (borne anniversaire), au lieu des 256 bits qu’offrirait SHA-3. L’écart entre le nom (« SHA-3 » dans le code source, SHA-256 dans l’implémentation) pourrait conduire à des évaluations de sécurité erronées.

---

### Interactions entre les constats

Les constats concernant ZCN interagissent et forment un scénario d’attaque combiné :

```
S-15 (PASID bypass)  +  S-17 (KMB enumeration)  +  S-16 (no ReqID check)
        │                        │                          │
        │                        │                          │
        ▼                        ▼                          ▼
  Attacker commands         Attacker discovers         No bus-level
  execute with              which KMB slots            validation of
  kernel PASID              are populated              command source
        │                        │                          │
        └────────────────────────┴──────────────────────────┘
                                 │
                                 ▼
                                 Attaque à texte clair choisi contre
                    les clés des emplacements KMB identifiés via
                    les opérations cryptographiques au PASID noyau
```

Cette chaîne ne démontre pas l’extraction de clés et n’établit pas que les KMB soient toujours en écriture seule. Elle décrit un possible oracle à texte clair ou chiffré choisi, à condition que l’accès aux commandes, la sélection des emplacements et la sortie DMA observable soient confirmés indépendamment.

---

<a id="11-entropy-analysis-correlation"></a>
## 11. Corrélation avec l’analyse d’entropie

### 11.1 Analyse des 67 Mo

L’analyse d’entropie des dumps DRAM (`A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md`) a balayé toute la mémoire capturée à la recherche de matériau de clé cryptographique :

| Région | Base PA | Taille à forte entropie | Résultat du balayage |
|--------|---------|-------------------|-------------|
| `pagetable2nd` | `0x58000000` | 60 Mio | Aucun calendrier AES |
| `mmprivate` | `0x06800000` | 2,7 Mio | Aucun calendrier AES |
| `mmdriverparam` | `0x47F200000` | 320 Kio | Aucun calendrier AES |
| SRAM A53 | — | 768 Kio | Aucun calendrier AES |

**Total analysé :** environ 67 Mo de données à forte entropie et 768 Kio de SRAM. **Résultat : aucun calendrier de clés AES-128 ou AES-256 trouvé, dans aucun des deux ordres d’octets.**

### 11.2 Explications possibles du résultat de l’analyse

Parmi les explications possibles suggérées par le code et les symboles ZCN :

1. **Stockage lié aux KMB** : le firmware expose des interfaces KMB, qui peuvent conserver le matériau de clé hors de la DRAM ordinaire. Le balayage actuel des dumps ne caractérise pas ces emplacements de façon indépendante.

2. **Aucun calendrier trouvé dans les captures** : aucun calendrier étendu ne correspondait aux critères de recherche. Cela ne prouve pas que l’extension ne puisse pas se produire de façon transitoire ou dans un tampon non observé.

3. **Les régions à forte entropie ne sont pas encore attribuables à ZCN** : le bloc de 60 Mo `pagetable2nd` et la plage `mmprivate` à forte entropie n’ont pas été associés à des adresses productrices ou consommatrices de ZCN. Une sortie AES-XTS est une hypothèse, pas une identification établie.

4. **`mmdriverparam` reste non classifié** : l’allocation de 320 Kio présente une forte entropie, mais aucun pointeur, descripteur ou chemin d’appel vérifié ne la relie à la classe `A53::ZCN::MMDriverParam` ni ne prouve un chiffrement AES-XTS.

5. **Moment de la capture** : les captures disponibles sont des instantanés ; leur chronologie ne permet pas d’établir quel état transitoire existait hors de l’intervalle de capture ni s’il a été effacé.

### 11.3 Conséquences pour la récupération des clés

Compte tenu de l’architecture ZCN, les seules voies envisageables pour accéder au matériau de clé sont :

1. **Oracle cryptographique** : utiliser le moteur ZCN comme oracle de chiffrement/déchiffrement au moyen du mécanisme de boîte aux lettres décodé (commandes 0x21/0x28). Cela n’extrait pas la clé, mais permet un chiffrement ou déchiffrement arbitraire avec les clés conservées dans les KMB.

2. **Capture pendant l’utilisation** : effectuer un dump de la SRAM pendant une opération cryptographique active afin de saisir un état de clé transitoire. Cela exige un minutage précis — la fenêtre correspond à la durée d’un seul transfert DMA.

3. **Contournement PASID et énumération des KMB** (S-15 + S-17) : sonder les emplacements de clés pour repérer les indices occupés, puis lancer des attaques à texte clair choisi contre ces emplacements via des commandes utilisant le PASID noyau. Cela n’extrait pas les clés, mais fournit un oracle de calcul.

---

<a id="12-cross-references"></a>
## 12. Références croisées

| Document | Pertinence pour ZCN |
|----------|-------------------|
| `A53_SECURITY_FINDINGS_EN.md` | S-15 (contournement PASID), S-16 (ReqID mis à zéro), S-17 (énumération KMB), S-18 (dénomination SHA-256). Détails complets des constats et niveaux de gravité. |
| `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` | Aucun calendrier AES trouvé dans les octets analysés ; les données à forte entropie et leur lien avec les KMB restent non classifiés. |
| `A53_KERNEL_INTERFACE_MAP_EN.md` | Section 10 : sonnette des registres ZCN BAR2. Section 5 : fonctions Syshub/Secure Mail (communication PSP). Section 7 : modèle AUTHID. |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` | Carte des fonctions IOC, adresses des fonctions PTDMA, disposition de `softc`, catalogue des registres NVMe. |
| `A53_CAMPAIGN_STATE_20261116_EN.md` | Section 4.3 : résultats négatifs concernant les calendriers de clés. Section 6 (plan B) : stratégie d’oracle de clés. |
| `A53_MMU_UNLOCK_PLAN_EN.md` | Racines MMU candidates et lectures DRAM ; aucun lien vérifié avec des régions de données chiffrées par ZCN. |
| `X86_A53_RAM_ACCESS_MODEL_EN.md` | Comportement dmap x86 mesuré et explications G6/PA hôte et TMR non résolues. |

### Sources de données utilisées

| Source | Version du firmware | Contenu |
|--------|------------|---------|
| Dump SRAM EL3 A53 | 13.60 | 768 Kio de code firmware en direct — toutes les fonctions IOC décompilées |
| Dump matériel DRAM A53 | 13.60 | 238 Mio : pagetable, mmprivate, mmdriverparam, anneaux, ctrl |
| Symboles de débogage DWARF | 01.00 | 1858 fonctions, 159 classes C++, plus de 50 fonctions ZCN |
| ELF du noyau | 13.60 | 45 Mio, indexé intégralement, décalages vérifiés à l’exécution |
| Décompilation Ghidra | 13.60 | Plus de 125 fonctions nommées, pipeline IOC entièrement tracé |

---

*Ce document décrit l’architecture cryptographique du moteur ZCN du processeur sécurisé A53 de la PS5 aux fins d’un rapport de bug bounty. Aucun outil d’exploitation n’a été développé. Toute l’analyse repose sur des données acquises dans le cadre d’une recherche de sécurité autorisée.*
