# Processeur sécurisé A53 — rapport des constats de sécurité

**Cible** : coprocesseur sécurisé A53 de la PlayStation 5 (Aeolia/Belize), firmware 13.60  
**Base de l’analyse** : dump SRAM EL3 en direct + dump matériel DRAM + symboles DWARF (FW 01.00)  
**Date** : 2026-11-17  
**Classification** : rapport de bug bounty — analyse de sécurité

---

## Résumé exécutif

L’analyse du firmware du coprocesseur sécurisé A53 de la PS5 (13.60), à partir d’un dump
SRAM EL3 en direct, de dumps matériels DRAM et d’une comparaison avec les symboles de
débogage DWARF du firmware 01.00, révèle l’architecture de sécurité complète des trois
principaux sous-systèmes A53 : **MMC** (contrôleur de gestion mémoire / IOMMU), **IOC**
(contrôleur d’E/S / flash NVMe) et **ZCN** (moteur Zcrypt/compression / cryptographie).
Plus de 125 fonctions ont été décompilées et nommées, ainsi que plus de 50 fonctions ZCN
cataloguées depuis DWARF. L’analyse met en évidence le modèle d’autorisation, les protections
DMA, les mécanismes de traduction d’adresses, les interfaces des registres matériels et le
pipeline complet de chiffrement flash. Quatre contrôles d’autorisation AUTHID distincts ont
été identifiés dans les sous-systèmes MMC et IOC (deux chacun), et le mécanisme d’isolation
fondé sur le PASID du moteur cryptographique ZCN a été analysé intégralement.

L’A53 s’exécute au niveau d’exception ARM 3 (EL3), le niveau de privilège le plus élevé,
et sert de gardien de sécurité entre le processeur hôte x86 et les ressources matérielles
du GPU. Tous les mappages de mémoire GPU et toutes les opérations sur la flash NVMe
passent par lui.

### Récapitulatif des niveaux de gravité

| Nº | Constat | Gravité | Catégorie |
|---|---------|----------|----------|
| S-01 | Autorisation AUTHID unifiée — une identité contrôle l’IOMMU et NVMe | **Élevée** | Contrôle d’accès |
| S-04 | Empoisonnement de PTE IOMMU — course TOCTOU entre les étapes 3 et 5 (UAF de page physique) | **Élevée** | Sûreté mémoire |
| S-10 | softc partagé — aucune protection d’intégrité, une corruption donne un accès complet | **Élevée** | Architecture |
| S-03 | Validation de plage d’écriture DMA — indicateur de contournement au bit 48 | **Moyenne** | Validation des entrées |
| S-05 | Validation de plage flash IOC — commutateur général par indicateur de configuration | **Moyenne** | Validation des entrées |
| S-07 | Délai d’expiration moteur de 500 ms — chemin de panique dans la DRAM inscriptible (exécution de code) | **Moyenne** | Disponibilité |
| S-02 | Transformation d’adresse DMA du firmware — XOR conditionnel du bit 19 | Informationnel | Traduction d’adresses |
| S-06 | Carte des registres matériels NVMe — catalogue MMIO complet | Informationnel | Interface matérielle |
| S-08 | Deux chemins d’écriture DMA — séparation des adresses de métadonnées et de données | Informationnel | Architecture DMA |
| S-09 | Bitmap de canaux sur 26 bits — statique, sans révocation | Informationnel | Observation de conception |
| S-11 | Parcours non borné de la chaîne de collisions de la table de hachage (MMC + IOC) | **Moyenne** | Disponibilité |
| S-12 | Compteur de références du cache SRAM non atomique — course lors du décrément | **Moyenne** | Sûreté mémoire |
| S-13 | Suppression du journal d’audit par les indicateurs de capacité AUTHID | **Moyenne** | Traçabilité |
| S-14 | Le mappage DMA privilégié contourne toute validation d’adresse | Informationnel | Architecture DMA |
| S-15 | Contournement PASID de la cryptographie ZCN via le bit 26 de commande | **Élevée** | Contrôle d’accès |
| S-16 | Configuration de l’identifiant de requête ZCN mise à zéro à l’initialisation | **Moyenne** | Configuration |
| S-17 | L’accès illégal au bloc de gestion des clés est récupérable | **Moyenne** | Gestion des clés cryptographiques |
| S-18 | SHA-256 utilisé pour l’intégrité flash malgré l’appellation « SHA-3 » | Informationnel | Conception cryptographique |

**4 élevés / 8 moyens / 6 informationnels**

---

## Table des matières

1. [Constat S-01 : modèle d’autorisation AUTHID unifié](#s-01)
2. [Constat S-02 : transformation d’adresse DMA du firmware — portée et limites](#s-02)
3. [Constat S-03 : vecteur de contournement de la validation de plage d’écriture DMA](#s-03)
4. [Constat S-04 : valeur d’empoisonnement de PTE IOMMU — risque de TLB obsolète](#s-04)
5. [Constat S-05 : validation de plage flash IOC](#s-05)
6. [Constat S-06 : exposition des registres matériels du contrôleur NVMe](#s-06)
7. [Constat S-07 : délai moteur de 500 ms — du déni de service au chemin de panique](#s-07)
8. [Constat S-08 : deux chemins d’écriture DMA — métadonnées et données](#s-08)
9. [Constat S-09 : bitmap d’autorisations de canal sur 26 bits — autorisation statique](#s-09)
10. [Constat S-10 : structure softc partagée entre les sous-systèmes](#s-10)
11. [Constat S-11 : parcours non borné de la chaîne de collisions de la table de hachage](#s-11)
12. [Constat S-12 : compteur de références du cache SRAM non atomique — course au décrément](#s-12)
13. [Constat S-13 : suppression du journal d’audit via les capacités AUTHID](#s-13)
14. [Constat S-14 : mappage DMA privilégié sans validation d’adresse](#s-14)
15. [Constat S-15 : contournement PASID de la cryptographie ZCN via le bit 26 de commande](#s-15)
16. [Constat S-16 : configuration de l’identifiant de requête ZCN mise à zéro](#s-16)
17. [Constat S-17 : accès illégal au KMB récupérable](#s-17)
18. [Constat S-18 : SHA-256 utilisé malgré l’appellation « SHA-3 »](#s-18)
19. [Vue d’ensemble de l’architecture](#architecture)
20. [Catalogue des registres matériels](#hw-registers)
21. [Méthodologie](#methodology)

---

<a id="s-01"></a>
## S-01 : modèle d’autorisation AUTHID unifié

**Gravité** : élevée  
**Catégorie** : architecture du contrôle d’accès  
**Fonctions** : `authid_gate_cmd_dispatch` (0x04C02458), `MMC_completionAuthidGate` (0x04C02328), `IOC_authidGatedFlashDispatch` (0x04C19124), `IOC_executePipelineLoop` (0x04C19254)

### Description

Les sous-systèmes MMC (IOMMU) et IOC (flash NVMe) appliquent le contrôle d’accès au moyen
d’un modèle d’autorisation AUTHID partagé. L’AUTHID est récupéré dans `ucred+0xBC` du
processus demandeur à l’ouverture du périphérique, puis stocké dans la structure `softc`.
Toutes les opérations ultérieures sont soumises à un contrôle fondé sur cette identité.

### Mécanisme

```
softc structure layout (shared between MMC and IOC):
  +0x4B0: uint64  — 26-bit channel permission bitmap (& 0x3FFFFFF)
  +0x4B8: uint64  — AUTHID / capability flags

MMC Authorization Gate (authid_gate_cmd_dispatch, 0x04C02458):
  authid = *(softc + 0x4B8)        // captured at open()
  bitmap = *(softc + 0x4B0)        // per-process channel bitmap
  
  // DVM (Distributed Virtual Memory) and SDP control is
  // deterministic function of AUTHID:
  dvm_control = f(authid)
  sdp_control = f(authid)
  
  // Per-channel gate:
  if ((1 << channel) & bitmap) == 0: DENY command

IOC Authorization Gate (IOC_authidGatedFlashDispatch, 0x04C19124):
  channel   = (param >> 27) & 0x1F     // 5-bit channel index
  bitmap    = *(obj + 0x4B0) & 0x3FFFFFF
  cap_flags = *(obj + 0x4B8)
  
  // Capability check: 0x1000 = flash-read, 0x2000 = flash-write
  required = (param & 0x200) ? 0x2000 : 0x1000
  
  if (required & cap_flags) == 0: DENY
  if ((1 << channel) & bitmap) == 0: DENY

MMC Completion Gate (MMC_completionAuthidGate, 0x04C02328):
  // Called as callback from MMC_processDmaCompletions
  channel = (completion_word >> 27) & 0x1F
  direction = (completion_word & 0x200) ? WRITE : READ
  
  cap_required = direction ? 0x2000 : 0x1000
  if (cap_required & *(softc + 0x4B8)) == 0: DENY
  if ((1 << channel) & *(softc + 0x4B0) & 0x3FFFFFF) == 0: DENY
  
  // Note: SAME check on BOTH submit (dispatch) and complete paths
```

### Conséquences pour la sécurité

1. **Identité unique** : l’AUTHID récupéré à l’ouverture du périphérique est la seule
   identité utilisée pour toutes les décisions d’autorisation ultérieures dans les deux
   sous-systèmes. La compromission de cet AUTHID donne accès aux mappages IOMMU et aux E/S flash.

2. **Bitmap statique** : le bitmap d’autorisations de 26 bits à `softc+0x4B0` est défini une
   fois et n’est pas révoqué pendant la session. Aucune réévaluation dynamique n’a lieu.

3. **Contrôle déterministe** : les valeurs de contrôle DVM/SDP sont des fonctions
   déterministes de l’AUTHID. Si la fonction de correspondance AUTHID-contrôle est connue,
   la portée d’accès de tout AUTHID peut être prédite.

4. **Accès aux deux sous-systèmes** : la compromission d’une seule structure `softc` donnerait
   à l’attaquant la capacité de mapper la mémoire GPU et de lire/écrire la flash NVMe.

5. **Défense en profondeur avec une faiblesse partagée** : l’AUTHID est vérifié à la fois lors
   de la soumission de commande (`authid_gate_cmd_dispatch`) et dans le rappel d’achèvement
   (`MMC_completionAuthidGate`). Toutefois, les deux contrôles lisent les mêmes champs non
   protégés `softc+0x4B0/0x4B8`, sans verrouillage ni vérification d’intégrité. Si `softc` est
   corrompu entre l’aiguillage et l’achèvement, les contrôles peuvent prendre des décisions
   d’autorisation incohérentes (TOCTOU).

### Éléments probants

- Contrôle d’aiguillage MMC dans `authid_gate_cmd_dispatch` (el3_dump 0x102458 / SRAM 0x04C02458)
- Contrôle d’achèvement MMC dans `MMC_completionAuthidGate` (SRAM 0x04C02328) — **NOUVEAU**
- Contrôle IOC confirmé dans `IOC_authidGatedFlashDispatch` (SRAM 0x04C19124)
- Contrôle du pipeline IOC confirmé dans `IOC_executePipelineLoop` (SRAM 0x04C19254)
- Masque bitmap `& 0x3FFFFFF` identique dans tous les contrôles
- Mêmes décalages `softc` (+0x4B0, +0x4B8) utilisés dans tous les contrôles
- 4 contrôles AUTHID au total : 2 MMC (aiguillage + achèvement), 2 IOC (aiguillage + pipeline)

---

<a id="s-02"></a>
## S-02 : transformation d’adresse DMA du firmware — portée et limites

**Gravité** : informationnelle (obfuscation, et non frontière de sécurité)  
**Catégorie** : traduction d’adresses  
**Fonctions** : `MmControllerPipelineRwRing_issueDmaRead` (0x04C0C168), `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294)

### Description

Dans les chemins auxiliaires DMA analysés du firmware A53, le bit 19 de l’adresse transmise
au chemin DMA fait l’objet d’un XOR conditionnel. Il s’agit d’une transformation d’adresse
effectuée par le firmware dans ces chemins d’appel ; cela ne prouve pas que le contenu de la
DRAM soit brouillé/chiffré au repos ni que les lectures du processeur x86 appliquent cette
transformation.

### Mécanisme

```
Firmware DMA address transform (observed in 4 functions):

  if (physical_addr >> 19) >= 0x99:
      scrambled_addr = physical_addr ^ 0x80000    // XOR bit 19
  else:
      scrambled_addr = physical_addr               // no change

Threshold: 0x99 << 19 = 0x04C80000
  → Address values at/above ~0x04C80000 enter the transformed path
  → The bit-19 XOR is part of the analyzed DMA helper code
  → This condition does not classify bytes returned by x86 `kernel_copyout()`
```

### Conséquences pour la sécurité

1. **Réversibilité immédiate** : un XOR avec une constante fixe n’offre aucune sécurité
   significative contre un attaquant qui a lu le firmware.

2. **Seuil fixe** : le seuil 0x99 crée une frontière prévisible : les adresses inférieures
   au seuil ne sont pas brouillées, tandis que les adresses supérieures subissent le XOR.

3. **Brouillage des données seulement** : le chemin direct d’écriture DMA (`dma_write_direct`,
   0x04C0C348) omet entièrement le brouillage lors de l’écriture des métadonnées des tables
   de pages, ce qui crée deux chemins de traitement des adresses pour ces opérations DMA du firmware.

### Éléments probants

- Le brouillage est confirmé dans `dma_read_scrambled`, `dma_write_scrambled`,
  `dma_read_error_track`, `page_range_dma_init`
- Le chemin direct est confirmé dans `dma_write_direct` (0x04C0C348) — il appelle
  la DRAM 0x0051BE34 au lieu de 0x0051B000.
- Rien dans cette analyse ne montre que la transformation s’applique aux lectures du
  mappage direct x86 ou au contenu des dumps `a53-ctrl-*`/`mmdriverparam`.

---

<a id="s-03"></a>
## S-03 : vecteur de contournement de la validation de plage d’écriture DMA

**Gravité** : moyenne  
**Catégorie** : validation des entrées  
**Fonctions**: `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294), `MmControllerPipelineRwRing_issueDmaWriteDirect` (0x04C0C348)

### Description

Les opérations d’écriture DMA appliquent un contrôle de plage d’adresses physiques qui
limite les écritures à [0x04000000, 0xFC000000]. Toutefois, un indicateur spécial au bit 48
permet de contourner entièrement ce contrôle.

### Mécanisme

```
DMA Write Range Validation:

  if (addr & 0xFFFF000000000000) == 0x1000000000000:
      // BIT 48 SET → BYPASS range check, allow write
      proceed_with_dma_write()
      
  else if (addr + size < 0xFC000001) AND (addr >> 0x1A != 0):
      // Normal range: [0x04000000, 0xFC000000]
      proceed_with_dma_write()
      
  else:
      return 0xFFFFFFFF   // DENIED
```

### Conséquences pour la sécurité

1. **Contournement par le bit 48** : définir le bit 48 de l’adresse (`0x0001XXXXXXXXXXXX`)
   contourne la restriction de plage [0x04000000, 0xFC000000]. L’origine et l’objectif de
   cet indicateur doivent être étudiés ; il peut s’agir d’un mode DMA privilégié pour les
   opérations internes.

2. **Exclusion de la SRAM** : les adresses inférieures à 0x04000000 (dont la SRAM A53 à
   0x04C00000 dans l’espace PA hôte… voir la note) sont exclues par le contrôle
   `addr >> 0x1A != 0`. Toutefois, la région SRAM telle que vue dans l’espace d’adresses
   propre à l’A53 commence à 0x04C00000, valeur qui se trouve bien dans la plage autorisée.
   La validation porte sur l’adresse physique cible, et non sur la VA A53.

3. **Limite supérieure** : le plafond 0xFC000000 exclut la partie supérieure de l’espace
   d’adresses de 4 Gio (0xFC000000-0xFFFFFFFF), qui contient probablement des registres MMIO.

### Éléments probants

- Validation de plage identique confirmée dans `dma_write_scrambled` (0x10C294)
  et `dma_write_direct` (0x10C348).
- La lecture DMA n’a AUCUNE restriction de plage ; seules les écritures sont contrôlées.
- Le contrôle du compteur de références à descriptor+0x2E (écritures) et descriptor+0x0E
  (lectures) empêche l’utilisation après libération des descripteurs DMA.

---

<a id="s-04"></a>
## S-04 : valeur d’empoisonnement de PTE IOMMU — risque de TLB obsolète

**Gravité** : élevée (TOCTOU dans l’IOMMU — utilisation après libération d’une page physique)  
**Catégorie** : sûreté mémoire  
**Fonctions**: `MmPipelineApp_updateUnmap` (0x04C15AD8), `iommu_2ndlvl_pt_mapper` (0x04C06640)

### Description

Lorsque des entrées de table de pages IOMMU (PTE) sont libérées lors d’opérations de
démappage, elles sont remplacées par une **valeur d’empoisonnement** `0xC8000000000486`.
Les opérations ultérieures détectent cette valeur pour éviter une double libération, mais
elle n’empêche PAS l’utilisation d’entrées TLB obsolètes si l’invalidation du TLB échoue
ou est retardée.

### Mécanisme

```
PTE Lifecycle:
  1. MAP:   PTE = physical_addr | flags        (e.g., 0x200000000000003)
  2. UNMAP: PTE = 0xC8000000000486              (poison sentinel)
  3. FREE:  PA range returned to allocator

Poison detection in unmap path:
  if (pte & 0xC8000000000007) == 0xC8000000000006:
      → ERROR 0xA7 (double-free detected)

Valid PTE formats observed:
  0x200000000000003  — Valid leaf (read/write, non-cached)
  0x200000000000103  — Cached leaf (read/write, cached)
  0x200000000002003  — Second-level table pointer
  0xC8000000000486   — POISON (freed entry)
```

### Conséquences pour la sécurité

1. **Fenêtre de concurrence TLB** : entre l’empoisonnement de la PTE et la fin de
   l’invalidation du TLB (via `MmPipelineApp_submitDvmTlbi`), une entrée TLB obsolète
   pourrait permettre l’accès à la page physique libérée. L’invalidation du TLB constitue
   l’étape 5 du pipeline à 5 étapes ; quatre étapes de traitement ont donc lieu avant elle.

2. **Valeur d’empoisonnement interprétée comme PTE valide** : si la valeur
   `0xC8000000000486` était interprétée comme une PTE valide (en contournant le contrôle du
   marqueur), elle mapperait :
   - PA = 0 (les bits de l’adresse physique sont nuls)
   - indicateurs = 0x486 (bits d’attribut spécifiques)
   Cela pourrait créer un mappage vers l’adresse physique 0 avec des autorisations précises.

3. **Latence du pipeline à 5 étapes** : l’opération de démappage suit les étapes suivantes :
   étape 1 (PDE) → étape 2 (PtPresent) → étape 3 (écriture de PTE) → étape 4 (traitement
   final) → étape 5 (invalidation TLB DVM).
   
   La PTE est empoisonnée à l’étape 3, mais l’invalidation TLB n’a lieu qu’à l’étape 5.
   Pendant les étapes 4 et 5, l’ancienne entrée TLB peut encore être active.

### Éléments probants

- Valeur d’empoisonnement confirmée par la décompilation de `MmPipelineApp_updateUnmap`.
- Pipeline à 5 étapes confirmé par les noms de méthodes DWARF et la décompilation.
- Détection de double libération (erreur 0xA7) confirmée dans le gestionnaire de démappage.
- Invalidation TLB à l’étape 5 via `MmPipelineApp_submitDvmTlbi` (0x04C113F8).

---

<a id="s-05"></a>
## S-05 : validation de plage flash IOC

**Gravité** : moyenne  
**Catégorie** : validation des entrées  
**Fonctions**: `IOC_validateFlashRange` (0x04E28398)

### Description

Le sous-système IOC valide les plages d’accès à la flash avant d’émettre des commandes
NVMe. La validation impose l’alignement sur les pages et une taille maximale de plage,
mais dépend d’un indicateur de configuration susceptible d’être modifié.

### Mécanisme

```
IOC Flash Range Validation (IOC_validateFlashRange, 0x04E28398):

  config_byte = *(obj + 0x3EDC)
  
  if (config_byte & 0x4) == 0:
      return DENY                // Flash access disabled
  
  // Page boundary check: must be 0x3FFF-aligned (16 KiB pages)
  if (offset & 0x3FFF) != 0:
      return DENY                // Misaligned access
  
  // Range size check
  if (0x3FFFF + size) >= 0x40000:
      return DENY                // Exceeds maximum range (256 KiB)
  
  return ALLOW
```

### Conséquences pour la sécurité

1. **Indicateur de configuration** : le bit 2 de `obj+0x3EDC` sert de commutateur général
   pour l’accès flash. Si cet octet peut être corrompu (par exemple au moyen d’une primitive
   d’écriture DRAM), toute la validation des plages flash peut être contournée.

2. **Alignement sur 16 Kio** : les opérations flash doivent être alignées sur une page
   (limite 0x3FFF), ce qui empêche les accès sous-page susceptibles de divulguer des données
   entre pages.

3. **Maximum de 256 Kio** : chaque opération est limitée à 256 Kio (0x40000 octets), ce qui
   limite l’impact d’une lecture/écriture non autorisée unique.

### Éléments probants

- Validation confirmée dans la décompilation de `IOC_validateFlashRange` (0x04E28398).
- La taille de page de 16 Kio correspond à la granularité de page de l’IOMMU.
- La gestion des partitions NSID utilise des bitmaps distincts de 17 bits à obj+0x11E0.

---

<a id="s-06"></a>
## S-06 : exposition des registres matériels du contrôleur NVMe

**Gravité** : informationnelle  
**Catégorie** : interface matérielle  
**Fonctions**: `IOC_nvmControllerEnable` (0x04C16994), `IOC_execute` (0x04C18710), `IOC_processNvmCompletions` (0x04C184D0), `IOC_updateForNvmIoCompletions` (0x04C185F0)

### Description

Le firmware A53 accède directement aux registres matériels du contrôleur NVMe par des E/S
mappées en mémoire. La décompilation a permis d’identifier la carte complète des registres.

### Carte des registres matériels NVMe

| Adresse du registre | Largeur | Fonction | Accès |
|-----------------|-------|----------|--------|
| 0x04468800 | 32 bits | Registre de configuration NVMe 1 | L/E |
| 0x04468804 | 32 bits | Registre de configuration NVMe 2 | L/E |
| 0x04468808 | 32 bits | Registre de configuration NVMe 3 | L/E |
| 0x0446880C | 32 bits | Registre de configuration NVMe 4 | L/E |
| 0x04468810 | 32 bits | État du contrôleur NVMe | Lecture |
| 0x04468814 | 32 bits | Registre de configuration NVMe 5 | L/E |
| 0x02060018 | 32 bits | Index de tête de la file d’achèvement NVMe | Lecture |
| 0x020C7000 | 32 bits | Compteur d’achèvements E/S NVMe 1 | Lecture |
| 0x02060010 | 32 bits | Compteur d’achèvements E/S NVMe 2 | Lecture |
| 0x02290298 | 32 bits | Compteur d’achèvements E/S NVMe 3 | Lecture |

### Séquence d’activation du contrôleur NVMe

```
IOC_nvmControllerEnable (0x04C16994):

  if (enable_flag & 1):
      *(0x04468800) = config_value
      *(0x04468808) = status_value
      *(0x0446880C) = flags
      *(0x04468810) = control
      *(0x04468814) = ext_config
  else:
      *(0x04468804) = disable_config
```

### Conséquences pour la sécurité

Ces registres sont consultés directement depuis le code SRAM de l’A53 (EL3). Leurs adresses
se trouvent dans l’espace mappé par le TLB Syshub et ne sont donc accessibles que depuis
l’A53. Toutefois, toute primitive d’exécution de code sur l’A53 en EL3 donnerait un accès
direct permettant d’activer ou de désactiver le contrôleur NVMe et de manipuler les files
d’achèvement.

---

<a id="s-07"></a>
## S-07 : délai d’expiration moteur de 500 ms — du déni de service au chemin de panique

**Gravité** : moyenne (gestionnaire de panique en DRAM inscriptible — élévation vers l’exécution de code)  
**Catégorie** : disponibilité  
**Fonctions**: `engine_polling_loop` (0x04C0C9B8)

### Description

La boucle principale d’interrogation du moteur implémente un chien de garde matériel de
500 ms. Si les compteurs d’achèvement n’avancent pas dans ce délai, le firmware passe à
un gestionnaire de panique en DRAM.

### Mécanisme

```
engine_polling_loop (0x04C0C9B8):

  while (true):
      timer = read_hw_timer_64()         // 0x02010058/5C
      
      status = *(0x02002000)             // Engine status
      dma_status = *(0x02001000)         // DMA status
      
      // Process completions...
      completion_count = min(
          *(0x020C7000),                 // CQ 1
          *(0x02060010),                 // CQ 2
          *(0x02290298)                  // CQ 3
      )
      
      // Update doorbell
      *(0x02060018) = new_head
      
      // Check error flags
      if *(0x022902F8) & 0x800C0000:
          handle_error()
      
      // 500ms timeout
      if (current_time - start_time) > 500ms:
          → DRAM panic handler (0xFB622C68)
```

### Conséquences pour la sécurité

1. **Déni de service** : si un attaquant peut empêcher les compteurs d’achèvement d’avancer
   (par exemple en bloquant les achèvements NVMe ou en corrompant la file d’achèvement), le
   moteur entre en panique en moins de 500 ms.

2. **Gestionnaire de panique en DRAM** : le gestionnaire de secours se trouve à l’adresse
   DRAM 0xFB622C68. Si la DRAM est inscriptible au moyen de la primitive d’écriture DMA,
   le gestionnaire de panique pourrait être remplacé, transformant un déni de service en
   exécution de code.

3. **Synchronisation à trois voies** : le minimum des trois compteurs d’achèvement signifie
   qu’ils doivent TOUS avancer ; bloquer un seul compteur déclenche le délai d’expiration.

---

<a id="s-08"></a>
## S-08 : deux chemins d’écriture DMA — séparation des métadonnées et des données

**Gravité** : informationnelle (observation architecturale)  
**Catégorie** : architecture DMA  
**Fonctions**: `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294), `MmControllerPipelineRwRing_issueDmaWriteDirect` (0x04C0C348)

### Description

Le firmware possède deux chemins d’écriture DMA distincts, dont le traitement des adresses
diffère :

| Chemin | Fonction | Transformation d’adresse | Gestionnaire DRAM | Rôle |
|------|----------|------------------|--------------|---------|
| Brouillé | 0x04C0C294 | XOR du bit 19 si addr>>19 >= 0x99 | 0x0051B000 | Écriture de données |
| Direct | 0x04C0C348 | Aucune (transmission directe) | 0x0051BE34 | Métadonnées des tables de pages |

### Conséquences pour la sécurité

1. **Gestionnaires DRAM distincts** : les deux chemins appellent des fonctions différentes
   résidant en DRAM (0x0051B000 et 0x0051BE34), qui peuvent appliquer des contrôles
   d’autorisation ou une journalisation différents.

2. **Les écritures de métadonnées contournent le brouillage** : les mises à jour des tables
   de pages utilisent le chemin direct ; les PTE IOMMU sont donc écrites à leurs véritables
   adresses physiques, sans transformation XOR.

3. **Risque de confusion** : si un attaquant pouvait rediriger une écriture de métadonnées
   vers le chemin brouillé (ou inversement), l’adresse serait incorrecte, ce qui pourrait
   corrompre les tables de pages ou écrire des données à des emplacements imprévus.

---

<a id="s-09"></a>
## S-09 : bitmap d’autorisations de canal sur 26 bits — autorisation statique

**Gravité** : informationnelle (choix de conception, pas une vulnérabilité)  
**Catégorie** : gestion des ressources  
**Fonctions**: `authid_gate_cmd_dispatch` (0x04C02458), `IOC_authidGatedFlashDispatch` (0x04C19124)

### Description

Les sous-systèmes MMC et IOC utilisent un bitmap d’autorisations de canal sur 26 bits à
`softc+0x4B0`. Il prend en charge jusqu’à 26 canaux indépendants, chaque bit contrôlant
l’accès à un canal.

### Mécanisme

```
Channel Authorization:
  bitmap = *(softc + 0x4B0) & 0x3FFFFFF    // 26-bit mask
  
  if ((1 << channel_id) & bitmap) == 0:
      DENY operation
```

### Conséquences pour la sécurité

1. **26 canaux au maximum** : le masque de 26 bits limite le système à 26 canaux. Le modèle
   MMC observé, avec 6 canaux par étape du pipeline, n’en utilise que 6 sur les 26 disponibles.

2. **Bitmap non révocable** : une fois défini, le bitmap n’est pas révoqué dynamiquement.
   Pour modifier les autorisations, il faut fermer puis rouvrir le périphérique.

3. **Accès tout ou rien par canal** : chaque canal est soit entièrement accessible, soit
   entièrement interdit ; aucune granularité par opération n’existe au sein d’un canal.

4. **IOC ajoute un contrôle de capacité** : IOC ajoute des indicateurs de capacité à
   `obj+0x4B8` (0x1000 pour la lecture, 0x2000 pour l’écriture), ce qui fournit une
   granularité par type d’opération absente du MMC.

---

<a id="s-10"></a>
## S-10 : structure softc partagée entre les sous-systèmes

**Gravité** : élevée  
**Catégorie** : architecture  
**Fonctions** : toutes les fonctions de contrôle d’autorisation

### Description

Les sous-systèmes MMC et IOC partagent la même disposition de structure `softc` pour leurs
champs critiques du point de vue de la sécurité. Une seule corruption mémoire visant cette
structure peut donc compromettre simultanément l’autorisation des DEUX sous-systèmes.

### Disposition partagée

```
softc (confirmed shared offsets):
  +0x4A8: Executing command bitmap (11-bit, 0x7FF mask)
  +0x4B0: Channel permission bitmap (26-bit, 0x3FFFFFF mask)
  +0x4B8: AUTHID / capability flags
  +0x4D0: Channel active bitmap
  +0x4D8: NVMe completion ring state
  +0x4EC: NVMe completion base address
  +0x4FC: Configuration parameter
  +0x504: Configuration parameter 2
  +0x508: Error/audit context
```

### Conséquences pour la sécurité

1. **Cible de corruption unique** : corrompre 8 octets à `softc+0x4B0` (en définissant les
   26 bits) donnerait accès à tous les canaux des sous-systèmes MMC et IOC.

2. **Élévation de capacité** : modifier `softc+0x4B8` pour inclure les indicateurs 0x1000
   et 0x2000 donnerait à la fois l’accès en lecture et en écriture à la flash NVMe.

3. **Aucune protection d’intégrité observée** : la structure `softc` se trouve en mémoire
   inscriptible et le code décompilé ne montre aucun HMAC, somme de contrôle ni autre
   mécanisme de vérification de son intégrité.

---

<a id="s-11"></a>
## S-11 : parcours non borné de la chaîne de collisions de la table de hachage

**Gravité** : moyenne  
**Catégorie** : disponibilité / déni de service  
**Fonctions**: `MMC_hashTableLookup` (0x04C00280), `IOC_hashTableLookup` (0x04C17280), `IOC_hashTableRemove` (0x04C173B0), `IOC_hashTableFind` (0x04C172F4)

### Description

Les sous-systèmes MMC et IOC utilisent des tables de hachage pour associer des clés
d’entrées d’anneau à des valeurs. Le parcours des chaînes de collisions dans les opérations
de recherche, de localisation et de suppression utilise des boucles sans limite d’itérations
ni détection de cycle. Une chaîne circulaire — causée par une corruption mémoire, une
injection de fautes ou des insertions malveillantes — bloquerait indéfiniment le processeur
A53 en EL3.

### Mécanisme

```c
// MMC_hashTableLookup (0x04C00280) — IDENTICAL pattern in IOC_hashTableLookup
do {
    entry = *(table_base + index * 8);
    index = bucket_count + (entry >> 48);    // follow chain link
} while ((int)entry != search_key && entry >> 48 != 0xFFFF);

// IOC_hashTableRemove (0x04C173B0) — even worse:
do {
    // ... traverse chain ...
} while (true);   // only exits via return statements
```

### Scénario d’attaque

1. Une corruption mémoire (par exemple via la course TOCTOU des PTE de S-04 ou la corruption
   de `softc` de S-10) modifie un lien de chaîne pour qu’il pointe vers une entrée antérieure,
   formant ainsi un cycle.
2. La recherche suivante d’une clé qui ne figure pas dans ce cycle entre dans la boucle `do-while`.
3. La boucle ne rencontre jamais 0xFFFF (fin de chaîne) ni la clé recherchée.
4. L’A53 se bloque en EL3 et arrête TOUTES les opérations IOMMU et NVMe.
5. Le GPU et le processeur hôte perdent l’accès aux mappages mémoire et aux E/S flash.

### Éléments probants

- `MMC_hashTableLookup` à 0x04C00280 : `do { ... } while (key != match && next != 0xFFFF)`.
- `IOC_hashTableLookup` à 0x04C17280 : motif identique.
- `IOC_hashTableRemove` à 0x04C173B0 : `do { ... } while (true)`, avec uniquement des sorties par `return`.
- Les liens de chaîne sont encodés dans les 16 bits de poids fort des entrées de 64 bits (`entry >> 48`).
- La fonction de hachage est appelée via un pointeur (`*(code *)*param_1`) ; la corruption de ce pointeur
  ferait hacher toutes les clés dans le même compartiment et maximiserait la longueur de la chaîne.

---

<a id="s-12"></a>
## S-12 : compteur de références du cache SRAM non atomique — course au décrément

**Gravité** : moyenne  
**Catégorie** : sûreté mémoire / condition de concurrence  
**Fonctions** : `IOC_sramCacheRefDecrement` (0x04E284C8), nettoyage `FUN_04e55928` (0x04E55928)

### Description

Le cache SRAM du sous-système IOC utilise un compteur de références sur 7 bits (bits 0 à 6
d’un octet ; le bit 7 est un indicateur) pour gérer la durée de vie des entrées du cache.
L’opération de décrément (`IOC_sramCacheRefDecrement`) effectue une séquence lecture-
modification-écriture non atomique. Si une interruption se produit entre la lecture et
l’écriture, le compteur peut être corrompu et entraîner une utilisation après libération ou
une double libération d’entrées du cache.

### Mécanisme

```c
// IOC_sramCacheRefDecrement (0x04E284C8)
byte *pbVar2 = (byte *)(param_1 + param_2 + 4);
byte bVar1 = *pbVar2;                    // READ ref count
if ((bVar1 & 0x7F) != 0) {
    if (bVar1 == 0x81) {                 // flag + last ref
        FUN_04e55928(param_1, param_2);  // cleanup / free
    } else {
        *pbVar2 = bVar1 - 1;            // WRITE decremented — NOT ATOMIC
    }
}
```

### Scénarios de concurrence

1. **Double libération** : deux chemins concurrents lisent `bVar1 = 0x81`. Tous deux appellent
   `FUN_04e55928` et libèrent deux fois l’entrée. La fonction de nettoyage met l’entrée à zéro
   et met à jour un bitmap de gestion sans garde contre la réentrance.

2. **Fuite du compteur de références** : deux décréments concurrents à partir de count=2
   lisent tous deux 2 et écrivent tous deux 1. Le compteur reste à 1 au lieu de passer à 0,
   et l’entrée n’est jamais libérée.

3. **Débordement sur 7 bits** : le compteur de références maximal vaut 127 (0x7F). Si plus de
   127 références sont prises (par des allocations rapides), le compteur reboucle à 0 et
   libère une entrée encore utilisée.

### Éléments probants

- Le compteur de références est un simple octet à `param_1 + param_2 + 4`.
- Aucune instruction LDREX/STREX (chargement/stockage exclusif) ni autre opération atomique observée.
- Aucun spinlock ni enveloppe de désactivation des interruptions autour du décrément.
- `FUN_04e55928` modifie `param_1 + 2` (octet de gestion) par manipulation de bits,
  elle aussi non atomique.

---

<a id="s-13"></a>
## S-13 : suppression du journal d’audit par les indicateurs de capacité AUTHID

**Gravité** : moyenne  
**Catégorie** : traçabilité / journalisation  
**Fonctions**: `authid_gated_audit_log` (0x04C03464)

### Description

Le mécanisme de journalisation d’audit du firmware A53 est lui-même contrôlé par les
indicateurs de capacité AUTHID. Cette conception permet aux processus privilégiés d’opérer
sans générer de piste d’audit. De plus, les échecs d’autorisation (désaccord avec le bitmap
de canaux) ne produisent aucune entrée d’audit, et un indicateur de la structure `softc`
peut tronquer davantage les détails des commandes consignées.

### Mécanisme

```c
// authid_gated_audit_log (0x04C03464)

// Gate 1: Capability bit 5 — entirely disables logging
if (((uint)*(softc + 0x4B8) >> 5 & 1) == 0) {
    return;   // NO LOG GENERATED
}

// Gate 2: Channel bitmap — unauthorized channels are not logged
if (((1 << channel) & *(softc + 0x4B0) & 0x3FFFFFF) == 0) {
    return;   // UNAUTHORIZED ACCESS NOT LOGGED
}

// Gate 3: Session ID check at softc+0x4B4
if (*(softc + 0x4B4) != -1 && local_session_id != *(softc + 0x4B4)) {
    return;   // SESSION MISMATCH NOT LOGGED
}

// Gate 4: Detail suppression flag
if ((*(byte *)(softc + 0x4A3) >> 2 & 1) != 0) {
    command_param &= 0xFFF;    // truncate to 12 bits
    sub_cmd_count = 0;         // suppress sub-command details
}
```

### Conséquences pour la sécurité

1. **Élévation de privilèges invisible** : un attaquant qui corrompt `softc+0x4B8` pour
   effacer le bit 5 peut effectuer les opérations suivantes sans laisser de trace d’audit.

2. **Accès non autorisé silencieux** : lorsqu’un processus tente d’accéder à un canal auquel
   il n’est pas autorisé (échec du contrôle du bitmap), la tentative n’est pas consignée ;
   le sondage de canaux par force brute devient indétectable.

3. **Suppression des détails** : si le bit 2 de l’indicateur à `softc+0x4A3` est défini par
   corruption, les paramètres de commande sont tronqués à 12 bits et le nombre de sous-
   commandes est mis à zéro, rendant les entrées consignées inutilisables en criminalistique.

4. **Suppression à plusieurs niveaux** : un attaquant pouvant écrire dans `softc` peut
   combiner l’effacement du bit 5 à +0x4B8, la définition du bit 2 à +0x4A3 et la
   manipulation de +0x4B4 pour éliminer de fait toutes les preuves d’audit.

---

<a id="s-14"></a>
## S-14 : mappage DMA privilégié sans validation d’adresse

**Gravité** : informationnelle (comportement prévu du chemin privilégié)  
**Catégorie** : architecture DMA  
**Fonctions**: `dma_map_privileged` (0x04C05EC4)

### Description

Le firmware contient une fonction privilégiée de mappage DMA qui définit délibérément le
bit 48 des adresses source et destination, contournant ainsi la validation normale de la
plage d’écriture DMA ([0x04000000, 0xFC000000]). Cette fonction ne valide pas elle-même les
adresses et fait entièrement confiance à l’appelant.

### Mécanisme

```c
// dma_map_privileged (0x04C05EC4)
MMC_commandAllocate(
    0x10271880,                            // base register
    *(param_1 + 0x10),                     // descriptor ring
    param_3 | 0x1000000000000,             // source: bit 48 SET
    param_4 + param_3 | 0x1000000000000,   // dest: bit 48 SET (sum of src + base)
    0xE0010001,                            // command flags
    0x180000,                              // size flags
    computed_perms,                        // from param_5 field
    param_2 & 0x7FFF | 0xD6000000         // 15-bit param + command prefix
);
```

### Conséquences pour la sécurité

1. **Contournement par le bit 48 confirmé** : cela confirme le constat S-03 selon lequel le
   bit 48 contourne la validation de plage d’écriture DMA. `dma_map_privileged` est le
   consommateur prévu de ce contournement, car ses opérations nécessitent un accès sans restriction.

2. **Aucune validation des adresses** : ni `param_3` (adresse source), ni `param_4` (adresse
   de base) ne sont validés. Un attaquant pouvant atteindre cette fonction via l’anneau de
   commandes pourrait mapper une adresse physique arbitraire.

3. **Risque de dépassement d’entier** : la destination est calculée comme `param_4 + param_3`.
   Si les deux sont de grandes valeurs 64 bits, la somme peut reboucler et mapper une
   adresse physique imprévue (le bit 48 est ensuite combiné par OR, ce qui atténue certains cas).

4. **Accessibilité** : cette fonction est appelée depuis le chemin de traitement des
   commandes MMC, qui est contrôlé par AUTHID. Une exploitation directe exige un AUTHID
   privilégié valide ou la corruption des contrôles AUTHID (S-01, S-10).

---

<a id="s-15"></a>
## S-15 : moteur cryptographique ZCN — contournement PASID via le bit 26 de commande

**Gravité** : élevée  
**Catégorie** : contrôle d’accès — moteur cryptographique

### Description

Le moteur ZCN (Zcrypt/compression) de la puce Titania traite toutes les opérations de
chiffrement/déchiffrement flash au moyen d’AES-XTS, du hachage SHA-256 et de
l’authentification CMAC. Chaque commande ZCN transporte un PASID (identifiant d’espace
d’adressage de processus) pour isoler l’espace d’adresses DMA. Toutefois, la fonction
d’extraction du PASID `zcnGetCommandPasid` (DWARF 0x0602D020) contient un indicateur de
privilège : **si le bit 26 du premier dword de la commande est défini, le PASID est forcé à
0**, c’est-à-dire celui du noyau.

### Éléments probants

```c
// From zcnGetCommandPasid decompilation (DWARF 0x0602D020):
if ((cmd[0] >> 26) & 1) {
    *out_pasid = 0;  // PASID forced to kernel PASID
}
```

Si un attaquant peut créer des commandes ZCN avec le bit 26 défini (par exemple au moyen
d’une commande de pipeline corrompue ou en obtenant un accès en écriture à la file de
commandes SRAM), il peut contourner l’isolation d’espace d’adressage fondée sur le PASID et
émettre des opérations DMA visant des régions mémoire du noyau via le moteur cryptographique.

### Impact

L’isolation PASID constitue la principale frontière entre les différentes sources de
commandes du moteur ZCN. La contourner permet des DMA entre espaces d’adressage : une
commande d’un contexte peut lire ou écrire la mémoire d’un autre. Combiné au constat S-01
(AUTHID unifié) et à la gestion des clés AES-XTS, ce contournement pourrait permettre de
déchiffrer des données appartenant à d’autres processus ou au noyau lui-même.

---

<a id="s-16"></a>
## S-16 : configuration de l’identifiant de requête ZCN mise à zéro à l’initialisation

**Gravité** : moyenne  
**Catégorie** : configuration — moteur cryptographique

### Description

Lors de `zcnDriverStartup` (DWARF 0x06033654), les registres `Mp4ZcnReqID_Config0`
(0x022E000C) et `Mp4ZcnReqID_Config1` (0x022E0010) sont tous deux mis à zéro. Ces
registres sont censés contrôler le filtrage/la validation des identifiants de requête pour
les transactions DMA émises par le moteur ZCN. Une configuration nulle désactive la
vérification des identifiants de requête et pourrait permettre à tout maître de bus d’émettre
des commandes ZCN.

### Éléments probants

```c
// From zcnDriverStartup decompilation:
_DAT_022e000c = 0;  // Mp4ZcnReqID_Config0
_DAT_022e0010 = 0;  // Mp4ZcnReqID_Config1
```

### Impact

Sans filtrage des identifiants de requête, le matériel ne valide pas au niveau du bus la
source des soumissions de commandes ZCN. Cela réduit la défense en profondeur : si un
attaquant peut écrire dans les files de commandes ZCN en SRAM, le matériel ne rejettera
pas les commandes en fonction de l’identité du demandeur sur le bus.

---

<a id="s-17"></a>
## S-17 : l’accès illégal au bloc de gestion des clés est récupérable

**Gravité** : moyenne  
**Catégorie** : gestion des clés cryptographiques

### Description

Le gestionnaire d’erreurs ZCN `handleAllZcnErrors` (DWARF 0x0602C9BC) traite
`kZcnError_ILLEGAL_KMB_ACCESS` comme une erreur d’utilisation
(`kIoControllerSysError_UsageError_IllegalKmbIndex`), au lieu de déclencher un arrêt
immédiat. Après le traitement de la notification d’erreur, l’IOC poursuit l’exécution de la
commande suivante. Dans une conception cryptographique sécurisée, tout accès illégal au
bloc de gestion des clés devrait être traité comme une violation de sécurité fatale exigeant
un arrêt complet afin d’empêcher l’exposition de matériel de clé ou le sondage par force brute.

### Éléments probants

Dans le `switch` de `handleAllZcnErrors`, le cas ILLEGAL_KMB_ACCESS est associé à
`kIoControllerSysError_UsageError_IllegalKmbIndex` puis passe à
`handleDeviceOpSourceErrorNotifyCommand` : il s’agit d’une notification, pas d’un arrêt.
La fonction n’aboutit à `ioControllerHaltAndError` que si le gestionnaire de notification
échoue lui-même.

### Impact

Un attaquant capable de soumettre des commandes ZCN pourrait sonder les indices des
emplacements de clés KMB sans provoquer l’arrêt du système. Chaque sondage révèle si un
indice de clé est valide (aucune erreur) ou invalide (ILLEGAL_KMB_ACCESS), ce qui permet
d’énumérer les emplacements de clés. Le code d’erreur encode également l’adresse en échec et
d’autres informations de diagnostic.

---

<a id="s-18"></a>
## S-18 : SHA-256 utilisé pour l’intégrité flash malgré l’appellation « SHA-3 »

**Gravité** : informationnelle  
**Catégorie** : conception cryptographique

### Description

La fonction `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) écrit les valeurs
initiales standard du hachage SHA-256 dans le contexte de hachage SRAM du moteur ZCN,
et non des valeurs SHA-3 (Keccak). Les constantes IV (0x6a09e667, 0xbb67ae85, 0x3c6ef372,
0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19) sont les vecteurs
d’initialisation SHA-256 de la norme FIPS 180-4.

### Éléments probants

Le terme « Sha3 » dans le nom de la fonction est trompeur. L’algorithme de hachage utilisé
est SHA-256, qui reste cryptographiquement robuste mais est antérieur à SHA-3. Cet écart de
nomenclature peut indiquer soit une convention interne de numérotation des versions (« v3 »),
soit que le matériel a été conçu pour prendre en charge SHA-3 mais est configuré en mode
SHA-256 en production.

### Impact

Pas d’impact direct sur la sécurité : SHA-256 reste cryptographiquement sûr. Toutefois,
l’incohérence de nomenclature pourrait entraîner des évaluations de sécurité et une
documentation erronées.

---

<a id="architecture"></a>
## Vue d’ensemble de l’architecture

### Architecture des sous-systèmes A53

```
                        PS5 A53 Secure Processor (ARM Cortex-A53, EL3)
                        ═══════════════════════════════════════════════
                                           │
                    ┌──────────────────────┴──────────────────────┐
                    │                                              │
            ┌───────▼────────┐                          ┌──────────▼─────────┐
            │  MMC Subsystem │                          │  IOC Subsystem     │
            │  (IOMMU)       │                          │  (NVMe Flash)      │
            └───────┬────────┘                          └──────────┬─────────┘
                    │                                              │
        ┌───────────┼───────────┐               ┌─────────────────┼──────────┐
        │           │           │               │                 │          │
   ┌────▼───┐  ┌───▼───┐  ┌───▼────┐    ┌─────▼─────┐  ┌───────▼──┐  ┌───▼───┐
   │5-Stage │  │DMA    │  │TLB     │    │NVMe       │  │ZCN      │  │PTDMA │
   │Pipeline│  │Engine │  │Mgmt    │    │Driver     │  │Crypto   │  │VQ    │
   └────┬───┘  └───┬───┘  └───┬────┘    └─────┬─────┘  └───┬─────┘  └───┬──┘
        │          │           │               │            │            │
        └──────────┴───────────┘               └────────────┴────────────┘
                    │                                        │
            ┌───────▼────────┐                    ┌──────────▼─────────┐
            │ AUTHID Gate    │                    │ AUTHID Gate        │
            │ softc+0x4B0   │                    │ softc+0x4B0       │
            │ softc+0x4B8   │                    │ softc+0x4B8       │
            │ 26-bit bitmap │                    │ 26-bit bitmap     │
            └───────┬────────┘                    │ + 0x1000/0x2000  │
                    │                             └──────────┬────────┘
                    │                                        │
            ┌───────▼────────────────────────────────────────▼───────┐
            │                  softc structure                       │
            │          Single point of authorization                 │
            └───────────────────────────────────────────────────────┘
```

### Modèle des domaines d’adresses

L’A53 utilise cinq domaines d’adresses :

| Domaine | Plage | Description |
|--------|-------|-------------|
| VA CPU A53 | 0x00100000+ | Adresses virtuelles utilisées par le code A53 |
| G6 A53 | 0x80000000+ | Adresses de bus G6 Syshub |
| PA hôte | 0x000000000-0xFFFFFFFFF | Adresses physiques de l’hôte x86 |
| IOMA | Par mappage | Adresses virtuelles GPU traduites par l’IOMMU |
| LBA NVMe | Par espace de noms | Adresses de blocs logiques de la flash |

### Traduction TLB Syshub (G6 → PA hôte)

29 entrées TLB mappent la mémoire système telle que vue par l’A53 :

| TLB | Adresse G6 | PA hôte | Taille | Rôle |
|-----|-----------|---------|------|---------|
| 0x30 | 0x80000000 | 0x080000000 | 64 Mio | SRAM principale |
| 0x34-0x3B | — | 0x880000000+ | 8×64 Mio | DRAM (512 Mio au total) |
| 0x08 | — | 0x053A00000 | 2 Mio | Registres IOMMU |
| 0x0D | — | 0x0C4000000 | 64 Mio | Région centrale 1 |

**Limite de traduction (2026-11-17)** : ce tableau est un inventaire partiel et non une
carte décodée G6-vers-PA hôte. Un script de comparaison distinct contient un stub pour
`map_g6_to_host_pa()` et ne permet pas de valider une règle générale ×16. Le sondage
matériel à l’adresse PA hôte candidate `0x800000000` a renvoyé des octets mixtes, sans
établir qu’elle correspond à G6/LMA `0x80000000`. Les adresses candidates basses
`0x88100000` et `0x88400000` figuraient dans le dmap x86 mesuré, mais n’ont renvoyé que
`0xFF` ; il faut garder distinctes ces observations d’adresse.

---

<a id="hw-registers"></a>
## Catalogue des registres matériels

### Registres MMC (moteur IOMMU)

| Adresse | Registre | Fonction | Accès |
|---------|----------|----------|--------|
| 0x02002000 | État du moteur | Bit 1 = service requis | Lecture |
| 0x02001000 | État DMA | Bit 1 = achèvement prêt | Lecture |
| 0x02060018 | Sonnette | Pointeur de tête de l’anneau de commandes | L/E |
| 0x020C1000 | Configuration | Configuration (extraction du bit 31) | L/E |
| 0x020C7000 | Achèvement 1 | Compteur d’achèvement (synchronisation à 3 voies) | Lecture |
| 0x02060010 | Achèvement 2 | Compteur d’achèvement (synchronisation à 3 voies) | Lecture |
| 0x02290298 | Achèvement 3 | Compteur d’achèvement (synchronisation à 3 voies) | Lecture |
| 0x022902F8 | Indicateurs d’erreur | Erreur/état (motif 0x800C0000) | Lecture |
| 0x10271880 | Registre de base | Registre de base pour le calcul d’adresse | L/E |

### Registres IOC (contrôleur NVMe)

| Adresse | Registre | Fonction | Accès |
|---------|----------|----------|--------|
| 0x04468800 | Configuration NVMe 1 | Configuration du contrôleur | L/E |
| 0x04468804 | Configuration NVMe 2 | Configuration de désactivation du contrôleur | Écriture |
| 0x04468808 | Configuration NVMe 3 | Valeur d’état | Écriture |
| 0x0446880C | Configuration NVMe 4 | Indicateurs | Écriture |
| 0x04468810 | État NVMe | État du contrôleur (lu par IOC_execute) | Lecture |
| 0x04468814 | Configuration NVMe 5 | Configuration étendue | Écriture |

### Registres système

| Adresse | Registre | Fonction | Accès |
|---------|----------|----------|--------|
| 0x02010058 | Minuterie BAS | Minuterie matérielle 64 bits (mot de poids faible) | Lecture |
| 0x0201005C | Minuterie HAUT | Minuterie matérielle 64 bits (mot de poids fort) | Lecture |

---

<a id="methodology"></a>
## Méthodologie

### Sources des données

1. **Dump SRAM EL3 en direct** : 128 Kio à partir de 0x04C00000, capturés depuis le firmware
   13.60 à l’exécution au moyen de la primitive de lecture DMA de la bibliothèque noyau A53.

2. **Dump matériel DRAM** : dump de 238 Mio couvrant 0x04E28000+ (région des fonctions IOC)
   et 0x06000000+ (texte de développement du contrôleur).

3. **Symboles de débogage DWARF** : informations complètes de débogage du firmware 01.00
   (`a53_dwarf` / `a53_0100.elf`), contenant 1858 fonctions nommées et
   159 classes C++ dans l’espace de noms A53.

### Méthode de comparaison croisée

Comme une correspondance directe des adresses entre les firmwares 01.00 et 13.60 est
impossible, l’équivalence fonctionnelle a été établie au moyen des éléments suivants :

1. **Comparaison des motifs comportementaux** : nombre de paramètres, conventions d’appel,
   motifs d’utilisation des registres.
2. **Analyse structurelle** : hiérarchie des classes, disposition des vtables, ordre des étapes du pipeline
   ordre des étapes du pipeline dans l’architecture à 6 canaux.
3. **Similarité du graphe d’appels** : relations appelant/appelé, motifs des tables d’aiguillage
   motifs et chaînes de pointeurs de fonction.
4. **Comparaison des constantes** : adresses de registres matériels, valeurs magiques (p. ex.
   0x10271880, 0x54263CD0), tailles de bitmap et valeurs de pas.

### Outils

- **Ghidra 11.x** avec serveur MCP pour l’analyse distante
- **Script personnalisé `a53_crossref.py`** pour la mise en correspondance automatique des symboles
- **`a53_kernel_lib`** pour acquérir les dumps en direct au moyen de primitives DMA

### Portée de l’analyse

| Mesure | Valeur |
|--------|-------|
| Nombre total de fonctions dans la SRAM EL3 | ~225 |
| Fonctions décompilées | 125+ |
| Fonctions nommées dans Ghidra | 125+ |
| Noms qualifiés par classe Sony | 27 (MMC) |
| Fonctions IOC identifiées | 40 |
| Fonctions ZCN de DWARF cataloguées | 50+ |
| Classes DWARF découvertes | 159 |
| Registres matériels catalogués | 26 (19 NVMe + 7 ZCN) |
| Constats de sécurité | 18 (4 élevés / 8 moyens / 6 info.) |

---

*Ce rapport présente des constats pertinents pour la sécurité, issus de l’analyse statique et
dynamique de dumps de firmware existants. Aucun outil d’exploitation n’a été développé.
L’analyse repose entièrement sur des données obtenues légitimement dans le cadre de
recherches de bug bounty.*
