# A53 : carte des interfaces entre le processeur sécurisé et le noyau FreeBSD

**Created:** 2026-11-17
**Firmware:** PS5 system software 13.60 (retail)
**Portée :** Tous les mécanismes côté noyau qui communiquent avec le coprocesseur sécurisé ARM Cortex-A53 (MP4), le contrôlent ou en exposent les fonctions

---

## Table des matières

1. [Vue d’ensemble de l’architecture](#1-vue-densemble-de-larchitecture)
2. [Nœuds de périphérique du noyau](#2-nuds-de-priphrique-du-noyau)
3. [Transport de débogage SDBGP/DECI5S](#3-transport-de-dbogage-sdbgpdeci5s)
4. [Interface de mappage IOMMU a53mm](#4-interface-de-mappage-iommu-a53mm)
5. [Fonctions noyau Syshub/secure-mail](#5-fonctions-noyau-syshubsecure-mail)
6. [Couche TMR de l’hyperviseur (portée des éléments de preuve)](#6-couche-tmr-de-lhyperviseur-porte-des-lments-de-preuve)
7. [Modèle d’autorisation AUTHID](#7-modle-dautorisation-authid)
8. [Structure softc du pilote (mp4sc)](#8-structure-softc-du-pilote-mp4sc)
9. [État global du noyau : a53mm_context](#9-tat-global-du-noyau-a53mm_context)
10. [Registre de sonnette ZCN BAR2](#10-registre-de-sonnette-zcn-bar2)
11. [Domaines d’adresses physiques et dmap](#11-domaines-dadresses-physiques-et-dmap)
12. [Index des décalages du noyau (13.60)](#12-index-des-dcalages-du-noyau-1360)
13. [Diagrammes de flux des données](#13-diagrammes-de-flux-des-donnes)
14. [Références croisées : fonctions noyau → gestionnaires du firmware A53](#14-rfrences-croises-fonctions-noyau--gestionnaires-du-firmware-a53)
15. [Observations relatives à la sécurité](#15-observations-relatives-la-scurit)

---

## 1. Vue d’ensemble de l’architecture

La PS5 contient un coprocesseur ARM Cortex-A53 (désignation Sony **MP4**) exécuté au niveau EL3 (le niveau de privilège ARM le plus élevé). Il gère les tables de pages IOMMU du GPU ainsi que le contrôleur flash NVMe. Le noyau FreeBSD x86 communique avec lui par deux canaux indépendants :

```
x86 FreeBSD kernel
  │
  ├── [Channel A] SDBGP/DECI5S debug transport
  │     • Device: /dev/mp4/dump
  │     • Protocol: DECI5S packet framing + SDBGP command layer
  │     • Trigger: ZCN BAR2 register doorbell (0xf6000..0xf9000)
  │     • Commands: READ_MEMORY, GET_CONF, GET_MSGBUF, GET_SYSHUB_TLB,
  │                 ADDRESS_TRANSLATION, WRITE_MEMORY (evidence-gated)
  │     • Direction: x86 → A53 request → A53 → x86 response (synchronous)
  │
  └── [Channel B] a53mm mapper / indirect-call interface
        • Device: /dev/a53mm
        • Protocol: kernel ioctl → shared ring buffer → A53 command ring
        • Trigger: kernel function call_indirect (ioctl 0xC030AC03)
        • Commands: IOMMU map/unmap/remap, fence, DVM TLBI
        • Direction: x86 → A53 command ring → A53 processes → completion poll
```

Les deux canaux exigent une autorisation AUTHID (l’A53 vérifie les identifiants du processus qui a ouvert le périphérique) et sont soumis au sélecteur matériel du noyau (commutateur entre les modes devkit et retail).

---

## 2. Nœuds de périphérique du noyau

### 2.1 `/dev/mp4/dump` — canal de débogage et de diagnostic

| Propriété | Valeur |
|---|---|
| Contrôle à l’ouverture | Vérification de l’AUTHID dans le `ucred` du processus (SYSCORE requis : `0x4800000000000007`) |
| Sémantique de lecture | Renvoie le dernier flux de coredump publié (tampon de réponse SDBGP) |
| Ouverture exclusive | Oui — `revoke()` éjecte les détenteurs obsolètes |
| Prise en charge de kqueue | EVFILT_READ se déclenche lorsque l’A53 publie une réponse |
| ioctl utilisés | `IOCTL_START` (0x800C410B), `IOCTL_FINISH` (0x8008410F), `IOCTL_ALTER_STATE` (0x40184115) |

**Cycle de vie :**

```
1. auth_scope_begin()          — swap ucred AUTHID to SYSCORE
2. revoke("/dev/mp4/dump")     — evict any previous holder
3. open("/dev/mp4/dump", O_RDONLY)
4. kqueue() + EVFILT_READ      — set up async notification
5. ioctl(IOCTL_START)          — begin session (12-byte context)
6. wait_for_device_event()     — wait for A53 session ACK
7. ioctl(IOCTL_ALTER_STATE)    — transition state machine
8. kernel_copyout(mp4sc)       — snapshot softc to find mailbox slots
9. ... (issue commands, see Section 3) ...
10. ioctl(IOCTL_FINISH)        — end session (8-byte context)
11. close(fd)
12. auth_scope_end()           — restore original AUTHID
```

### 2.2 `/dev/a53mm` — canal de mappage IOMMU

| Propriété | Valeur |
|---|---|
| Contrôle à l’ouverture | Le sélecteur matériel doit être en mode devkit (sélecteur = 3 ou 4) |
| Ouverture exclusive | Oui — verrou d’ouverture unique à a53mm_context+0x790 |
| Machine à états | a53mm_context.state à +0x118 |
| Suivi par processus | Liste chaînée à a53mm_context+0x120 (entrées : `{next, obj}`, obj+0xBC = pid) |

**ioctl principaux :**

| ioctl | Code | Fonction |
|---|---|---|
| `give_direct_mem_to_mapper` | `0xC030AC02` | Mappe la mémoire physique de l’hôte pour les accès DMA de l’A53 |
| `call_indirect` (soumission) | `0xC030AC03` | Soumet un tampon de commandes à l’anneau d’entrée de l’A53 |
| `poll_completion` | `0xC004AC0D` | Vérifie si l’A53 a terminé une commande soumise |

**Invariant de sécurité :** le noyau maintient une liste de contextes par PID. `give_dmem` et `call_indirect` vérifient qu’un contexte existe pour le PID appelant avant de poursuivre — l’absence de contexte déclencherait une panique du noyau.

---

## 3. Transport de débogage SDBGP/DECI5S

Il s’agit de la couche protocolaire utilisée par toutes les commandes `/dev/mp4/dump`. Le noyau construit les paquets dans un tampon DMA partagé et signale l’A53 au moyen de la sonnette ZCN BAR2.

### 3.1 Structure d’un paquet

```
┌──────────────────────────────────────────────────────────┐
│ deci5s_hdr (40 bytes)                                    │
│   magic       = 0x73354450 ("PD5s")                      │
│   self_size   = 40                                       │
│   packet_size = total packet length                      │
│   src         = 0x80FF0180 (DECI5S_SRC_KERNEL)           │
│   dst         = 0x80FF0201 (DECI5S_DST_MP4)              │
│   protocol_id = 0x20000201 (DECI5S_PROTO_SDBGP)          │
│   timestamp   = 0 (unused)                               │
├──────────────────────────────────────────────────────────┤
│ deci5s_cmd_hdr (24 bytes, appended to above)             │
│   dcmp        = 0x18                                     │
│   code        = packet_size - 40                         │
│   sequence_no = incrementing counter (from mp4sc+0x160)  │
│   attr        = 1                                        │
│   num_commands = number of SDBGP commands following       │
├──────────────────────────────────────────────────────────┤
│ sdbgp_command[0] (variable size)                         │
│   self_size, total_size, type, command_no                │
│   ... command-specific payload ...                        │
├──────────────────────────────────────────────────────────┤
│ sdbgp_command[1] (variable size)                         │
│   ...                                                     │
└──────────────────────────────────────────────────────────┘
```

### 3.2 Types de commandes SDBGP

| Commande | Code de type | Requête | Réponse | Description |
|---|---|---|---|---|
| GET_CONF | `0x01010010` | (vide) | Bloc de configuration | Préambule — toujours envoyé avant READ ; chaque appel ajoute une ligne au journal série de l’A53 |
| READ_MEMORY | `0x01040021` | mem_arg{access,addr,size} | mem_result + données | Lit l’espace d’adressage physique de l’A53. Fenêtre : `[0, 0xC0000)` = SRAM de 768 Kio |
| WRITE_MEMORY | `0x0104xxxx` | mem_arg + données | mem_result | Écrit dans l’espace d’adressage de l’A53 (soumis à validation des éléments de preuve ; command_no issu du balayage de la table de spécification) |
| GET_MSGBUF | `0x01190201` | (2 arguments u32, ignorés) | Texte terminé par NUL | Lit le journal circulaire de démarrage série EL3 (à PA 0xEC000000, capacité 0xF0000) |
| GET_SYSHUB_TLB | `0x01200111` | {start, count} sous forme de 2 u64 | Enregistrements TLB de 0x20 octet | Lit les entrées TLB Syshub de l’A53 (table de traduction G6↔PA) |
| ADDRESS_TRANSLATION | `0x01200011` | VA (u64) | 4× PAR_EL1 (u64) | Demande à l’A53 de traduire une adresse virtuelle au moyen de ses propres MMU EL0/EL1/EL3 |

**Schéma de réponse :** le type de réponse vaut `(request_type & 0x00FFFFFF) | 0x02000000`. Exemple : `0x01040021` → `0x02040021`.

### 3.3 Encodage des accès mémoire

Le champ `access_and_type` de `deci5s_mem_arg` :

```
Bits [31:8]  = memory type (address space selector)
Bits [7:0]   = access size encoding (derived from address | length alignment)
```

| Type mémoire | Signification | Observation |
|---|---|---|
| `0x020100` | PA_TO_EL3 (vue physique → EL3 de l’A53) | Valeur par défaut pour les lectures SRAM |
| `0x020000` | (espace physique alternatif) | Observé dans des réponses acceptées par le noyau |
| `0x020200` | (espace physique alternatif) | Observé dans des réponses acceptées par le noyau |
| `0x400000` | (espace non documenté) | Observé dans des réponses acceptées par le noyau |
| `0x430000` | (espace non documenté) | Observé dans des réponses acceptées par le noyau |

**Encodage de la taille d’accès** (selon l’alignement de l’adresse et de la longueur) :

| Condition | Encodage |
|---|---|
| `(addr \| len) & 1` | `0x01` (octet) |
| `(addr \| len) & 2` | `0x03` (demi-mot) |
| `(addr \| len) & 4` | `0x04` (mot) |
| `(addr \| len) & 8` | `0x05` (mot double) |
| sinon | `0x06` (alignement sur quad-mot) |

---

## 4. Interface de mappage IOMMU a53mm

Le périphérique `/dev/a53mm` fournit un accès direct à l’anneau de commandes IOMMU de l’A53. C’est l’interface de production utilisée par le pilote GPU pour gérer les traductions d’adresses virtuelles en adresses physiques.

### 4.1 give_direct_mem_to_mapper (ioctl 0xC030AC02)

Mappe de la mémoire physique appartenant à l’hôte dans l’espace d’adressage de l’A53 pour les accès DMA :

```
Input:  6 × u64 slots
  slot[0] = PID (must be nonnegative)
  slot[1] = host VA (must < 0x5000000000)
  slot[2] = size (2 MiB aligned, 0 = treated as 2 MiB)
  slot[3] = alignment constraint (2 MiB aligned)
  slot[4] = flags (0 or 1)
  slot[5] = user pointer for 8-byte result

Output: 8-byte mapped offset (A53-visible address for the shared region)
```

### 4.2 call_indirect / submit (ioctl 0xC030AC03)

Soumet un tampon de commandes à l’anneau d’entrée de l’A53 :

```
Input:  6 × u64 slots
  in[0] = controller index (0..5 for the 6-channel pipeline)
  in[1] = mapped buffer address (from give_dmem result)
  in[2] = buffer length in bytes
  in[3] = pointer to 8-byte completion result area
  in[4] = pointer to u32 handle output
  in[5] = tag

The buffer contains A53 command ring words:
  0xC084 = fence (benign no-op)
  Other opcodes = IOMMU map/unmap/remap (see Section 14)
```

### 4.3 poll_completion (ioctl 0xC004AC0D)

```
Input:  u32 handle (from submit)
Output: writes to the completion area specified at submit time
```

Le noyau observe une complétion de 8 octets : `{u32 status, u32 info}`. Une modification de la valeur sentinelle initiale `0xCCCCCCCC` indique que l’A53 a traité la commande.

---

## 5. Fonctions noyau Syshub/secure-mail

Ces fonctions interviennent à la frontière noyau↔hyperviseur↔A53 :

| Fonction noyau | Décalage dans l’image | Sélecteur | Description |
|---|---|---|---|
| `sceSblMp4SyshubSetTlbs` | `0xE42F70` | `0x16` | Écrit les entrées TLB Syshub (enregistrements de 0x20 octets). Configure la traduction d’adresses G6↔PA. |
| `sceSblMp4SyshubDumpTlbs` | `0xE430E0` | `0x17` | Lit les entrées TLB Syshub (enregistrements de 0x18 octets). Appelée 4 fois par cycle de coredump. |
| `sceSblMp4SetDvmSdpControl2` | `0xE43340` | `0x19` | Écrit le registre de contrôle DVM/SDP. Il configure la cohérence de l’IOMMU. |
| Chargeur binaire WAC | `0xE430D0` | id `0x3D` | Charge des blobs binaires WAC (Write-Access Control ?). |
| `sceSblServiceSysMailSend` | `0x5B44A0` | — | Envoi générique secure-mail : `(service, msg, len, reply, &rlen, flags)`. |
| Dump d’informations AMM-WAC | `0xC31530` | — | Extrait l’état côté chargeur AMM-WAC. Base BAR2 = zcn_bar2 (vérifié à l’exécution). |

**Observation essentielle :** `sceSblMp4SetDvmSdpControl2` (sélecteur 0x19) écrit dans le registre de contrôle DVM/SDP, qui régit le comportement de cohérence de l’IOMMU. Le firmware A53 décompilé montre que la valeur de contrôle DVM/SDP est une fonction déterministe `f(AUTHID)` : le noyau x86 la configure via le sélecteur, et l’A53 utilise l’AUTHID stocké dans softc+0x4B8 comme clé de recherche.

---

## 6. Interface TMR de l’hyperviseur (portée des éléments de preuve)

Le noyau possède une interface VMMCALL et des emplacements d’état liés au TMR. Cela établit
l’existence d’opérations TMR ; cela **ne** démontre **pas** que le TMR soit à l’origine des
lectures composées uniquement de `0xFF` observées sur les adresses candidates exprimées en valeurs A53/G6.

### 6.1 Interface VMMCALL

| Service | EAX | Description |
|---|---|---|
| Opérations TMR | `0x14` | Gère la protection des régions mémoire de confiance |

Le noyau transmet les structures TMR à l’hyperviseur via :

```c
// kernel_offsets_1360.h
KOFF_VMMCALL_DISPATCH = 0xE26F10  // mov rcx,rsi; mov eax,0x14; mov ebx,edi; vmmcall
```

### 6.2 Emplacements d’état TMR

| Emplacement | Sélecteur | Décalage | Organisation |
|---|---|---|---|
| Emplacement TMR 0x1E | restauration | `0x2C193C0` | `{..., u64 ptr @ +0x10, u64 len @ +0x18}` |
| Emplacement TMR 0x1F | retrait de mappage | `0x2C193D8` | `{..., u64 ptr @ +0x10, u64 len @ +0x18}` |

Le wrapper `hv_restore_pt_tmr` à `0x647220` et la fonction de requête TMR à `0xEC5A50` gèrent ces structures.

**Impact sur l’accès à l’A53 :** non résolu. Lors de l’exécution 13.60 mesurée, certaines
adresses physiques candidates basses avaient des entrées dmap d’identité présentes, mais renvoyaient uniquement `0xFF`, tandis
qu’une autre adresse candidate numérique élevée renvoyait des octets variés. La table TMR enregistrée
ne contenait pas les adresses basses exprimées en G6 qui ont été testées. Ces observations ne permettent pas
d’attribuer les données lues au TMR, à l’EPT, à l’interconnexion (fabric) ou à une région de mémoire
sous-jacente particulière. Voir `DMAP_FINDINGS_REPORT_EN.md`, `TEST_LOG_13.60_EN.md` §S5.3/§S6, ainsi que
le registre de la carte mémoire des deux côtés.

---

## 7. Modèle d’autorisation AUTHID

AUTHID est l’identifiant d’autorisation central pour toutes les interactions avec l’A53. C’est une valeur de 64 bits stockée dans la structure FreeBSD `ucred`, vérifiée à la fois par les pilotes de périphériques du noyau et par le firmware A53 lui-même.

### 7.1 Gestion de l’AUTHID côté noyau

```c
// From a53_kernel_lib.c — the AUTHID swap pattern
static void auth_scope_begin(struct auth_scope *scope) {
    pid_t pid = getpid();
    scope->previous_auth_id = kernel_get_ucred_authid(pid);
    kernel_set_ucred_authid(pid, SYSCORE_AUTH_ID);  // 0x4800000000000007
    scope->active = 1;
}
```

Le noyau stocke l’AUTHID dans la structure d’identifiants du processus à `ucred+0xBC`. Les fonctions `kernel_get_ucred_authid()` et `kernel_set_ucred_authid()` du ps5-payload-sdk manipulent ce champ.

### 7.2 Vérification de l’AUTHID côté firmware A53

Lors de l’ouverture de `/dev/mp4/dump`, le noyau récupère l’AUTHID du processus ouvrant et le stocke dans la structure softc du pilote. Le firmware A53 utilise ensuite cet AUTHID pour toutes les décisions d’autorisation suivantes :

```
Device open  →  kernel copies ucred+0xBC → softc+0x4B8
                kernel copies per-channel bitmap → softc+0x4B0

A53 firmware reads softc+0x4B8 for:
  • MMC: authid_gate_cmd_dispatch (0x04C02458) — gates IOMMU map/unmap
  • IOC: IOC_authidGatedFlashDispatch (0x04C19124) — gates flash read/write
  • IOC: IOC_executePipelineLoop (0x04C19254) — pipeline-level gate

Authorization check pattern (decompiled from both MMC and IOC):
  bitmap = *(uint64_t *)(softc + 0x4B0) & 0x3FFFFFF;
  authid = *(uint64_t *)(softc + 0x4B8);
  if ((bitmap >> channel) & 1) == 0) → reject
```

### 7.3 Valeurs AUTHID connues

| AUTHID | Fonction | Source |
|---|---|---|
| `0x4800000000000007` | SYSCORE — accès complet à `/dev/mp4/dump` | Analyse statique du noyau et vérification à l’exécution |
| (par processus) | AUTHID de production du processus ouvrant | Extrait du ucred à l’ouverture du périphérique |

### 7.4 Indicateurs de capacité IOC (dans softc+0x4B8 pour le chemin IOC)

| Indicateur | Signification |
|---|---|
| `0x1000` | Autorisation de lecture du flash |
| `0x2000` | Autorisation d’écriture du flash |

---

## 8. Structure softc du pilote (mp4sc)

La structure `mp4sc` est la structure softc par périphérique du pilote MP4, côté noyau. Allouée en mémoire noyau, elle contient l’état de la boîte aux lettres, les tampons de commandes et le contexte d’autorisation.

### 8.1 Emplacement

Repérée en parcourant la liste des périphériques de bus du noyau :

```
bus_data_devices (image + 0x2D58228)
  → linked list via dev+0x18
  → dev+0x58 = nameunit pointer → "mp40" (0x3034706D)
  → dev+0x88 = mp4sc pointer
```

### 8.2 Décalages principaux

| Décalage | Type | Champ | Description |
|---|---|---|---|
| `+0x18` | u64 | Liste de ressources | Pointeur vers le tableau des ressources BAR |
| `+0x18 → +0x10` | u64 | zcn_bar2 | Base PCIe BAR2 pour l’accès aux registres ZCN |
| `+0x160` | u32 | Numéro de séquence | Compteur incrémental des requêtes SDBGP |
| `+0x164` | u32 | Commande de coredump | Écrite pour déclencher MP4_COREDUMP_CMD (0x20303000) |
| `+0x4A8` | u32 | Bitmap des commandes en cours | Champ de 11 bits (masque 0x7FF) |
| `+0x4B0` | u64 | Bitmap des permissions de canal | Masque de 26 bits — contrôle d’accès par canal pour le firmware A53 |
| `+0x4B8` | u64 | AUTHID / capacité | MMC : AUTHID issu du ucred ; IOC : indicateurs de capacité (0x1000/0x2000) |
| `+0x4D0` | u64 | Bitmap des canaux actifs | Suit les canaux ayant des tâches en attente |
| `+0x4D8` | u64 | État de complétion NVMe | Utilisé par IOC_processNvmCompletions |
| `+0x4EC` | u32 | Base physique de la CQ NVMe | Base physique de la file de complétion NVMe |
| `+0x4FC` | u64 | Paramètre de configuration | Transmis au contexte d’exécution IOC |

### 8.3 Repérage des emplacements de boîte aux lettres

La fonction `initialize_mailbox()` repère l’organisation de la boîte aux lettres SDBGP dans mp4sc par reconnaissance de motifs :

```
1. Open /dev/mp4/dump, start a session via IOCTL_START
2. Wait for device event (A53 acknowledges session)
3. kernel_copyout(mp4sc, snapshot, 0x1000)  — snapshot 4 KiB
4. Scan for flags pattern 0x212 (session-active marker)
5. Walk backwards to find state machine field (phase 3, 7, or 0xF)
6. Walk forward to find buffer slot (kernel VA pattern: top bytes 0xFFFFFF, 
   bottom 20 bits zero = page-aligned)
7. Derive:
     buffer_slot = mp4sc + offset_of_buffer_va
     iommu_slot  = buffer_slot - 8   (IOMMU address for A53 DMA)
     size_slot   = buffer_slot - 16  (buffer capacity)
```

### 8.4 Observation de sécurité

La structure softc réside dans la mémoire ordinaire du noyau, sans protection d’intégrité (ni HMAC, ni scellement matériel). Avec des accès de lecture/écriture noyau, n’importe quel champ peut être modifié — y compris l’AUTHID et la bitmap des permissions. Il s’agit du constat **S-10** dans le rapport de sécurité.

---

## 9. État global du noyau : a53mm_context

Le module `a53mm` maintient l’état global de l’interface de mappage IOMMU :

| Décalage depuis la base de l’image | Champ | Taille | Description |
|---|---|---|---|
| `0x3A88318` | a53mm_context | 0x9A0 | Structure de contexte complète (initialisée par memset au chargement du module) |
| `0x3A88340` | Mutex | — | « verrou d’état a53mm » |
| `0x3A88350` | modify_priv_td | 8 | Descripteur de thread pour la modification des privilèges |
| `0x3A88430` | Machine à états | 8 | État courant (0 = inactif, non nul = actif) |
| `0x3A88438` | Tête de la liste des contextes | 8 | Liste chaînée des contextes par PID (`{next, obj}`, obj+0xBC = pid) |
| `0x3A88638` | current_owner | 4 | PID du propriétaire actuel, -1 = libre |
| `0x3A884D8` | Base indirecte IRS | 8 | État de l’anneau d’entrée indirect pour chaque contrôleur |
| `0x3A88AA8` | Verrou d’ouverture unique | — | Empêche les ouvertures simultanées de /dev/a53mm |
| `0x3A88B68` | Indicateur d’ouverture | 4 | 1 = périphérique détenu |
| `0x3A88440` | État de l’anneau PTE | — | Anneau d’entrées de table de pages IOMMU |

---

## 10. Registre de sonnette ZCN BAR2

Le périphérique PCIe ZCN (Zeroize/Crypto/NVMe) fournit des registres mappés par BAR2 qui servent de sonnette matérielle pour communiquer avec l’A53.

### 10.1 Repérage de BAR2

```
mp4sc + 0x18 → resource list → resource + 0x10 → zcn_bar2
```

### 10.2 Séquence de sonnette

Pour déclencher le traitement par l’A53 d’un tampon de commandes SDBGP :

```c
// 1. Write buffer IOMMU address (split high/low)
kernel_write32(zcn_bar2 + 0xf7000, (uint32_t)(iommu >> 32));  // IOMMU addr high
kernel_write32(zcn_bar2 + 0xf8000, (uint32_t)iommu);          // IOMMU addr low

// 2. Write buffer size
kernel_write32(zcn_bar2 + 0xf9000, (uint32_t)raw_size);       // buffer capacity

// 3. Write sequence number and command to mp4sc
kernel_write32(mp4sc + 0x160, request_sequence);               // sequence counter
kernel_write32(mp4sc + 0x164, MP4_COREDUMP_CMD);               // 0x20303000

// 4. Ring the doorbell
kernel_write32(zcn_bar2 + 0xf6000, MP4_COREDUMP_CMD);         // triggers A53
```

Le firmware A53 lit l’adresse IOMMU dans ces registres, la traduit au moyen de son TLB Syshub pour trouver le tampon physique, traite les commandes SDBGP et écrit la réponse dans ce même tampon. Le noyau récupère ensuite la réponse avec `kernel_copyout()`.

### 10.3 Carte des registres

| Décalage BAR2 | Direction | Fonction |
|---|---|---|
| `0xF6000` | Écriture | Déclenchement de la sonnette (valeur de commande) |
| `0xF7000` | Écriture | Adresse du tampon IOMMU [63:32] |
| `0xF8000` | Écriture | Adresse du tampon IOMMU [31:0] |
| `0xF9000` | Écriture | Capacité du tampon en octets |

---

## 11. Domaines d’adresses physiques et dmap

Le noyau x86 et le processeur A53 utilisent des espaces d’adressage physique différents. Comprendre leur correspondance est essentiel pour interpréter les données du dump.

### 11.1 Tableau des domaines d’adresses

| Domaine | Exemple de plage | Utilisé par | Remarques |
|---|---|---|---|
| PA hôte x86 | `0x0` — valeurs observées jusqu’à `0x900000000` | MMU x86, DMA | Inclut la RAM basse et les plages candidates hautes ; consulter les éléments physmap capturés et dmap mesurés à chaque démarrage |
| VA noyau x86 | `0xFFFFFFFF80200000`+ | Texte/données du noyau | image_base = kdata_base - 0xCC0000 |
| VA dmap x86 | Aléatoire à chaque démarrage | Mappage physique direct | base mesurée = `pml4_VA - cr3` ; ne pas utiliser la valeur statique `0xFFFFF80000000000` comme base d’exécution capturée |
| G6 A53 | `0x88000000`+ | Mappé par le TLB Syshub | Syshub traduit les accès A53 ; la formule générale exacte G6→PA hôte n’est pas établie par ces éléments de preuve |
| VA CPU A53 | `0x04C00000` (SRAM) | Exécution du code EL3 A53 | Mappé par la MMU interne de l’A53 |
| VA IOMMU | Par processus | Adresses virtuelles GPU | L’A53 gère les tables de pages |

### 11.2 Plages d’adresses physiques principales

| Plage PA | Contenu | Accessible depuis x86 ? |
|---|---|---|
| `0x1C000000` | Ancre `privdram` de l’A53 | Mappée ; `kernel_copyout()` a renvoyé des données non nulles lors du démarrage mesuré |
| `0x88100000` | Adresse candidate basse exprimée en G6/LMA | Présente dans le dmap x86 mesuré ; la lecture a renvoyé uniquement `0xFF` |
| `0x88400000` | Adresse candidate basse de contrôleur/exprimée en G6 | Présente dans le dmap x86 mesuré ; la lecture a renvoyé uniquement `0xFF` |
| `0x800000000` | Adresse candidate numérique ×16 par rapport à la LMA de référence `0x80000000` | Une lecture de 64 Kio a renvoyé des octets variés ; le lien avec le firmware A53 n’est pas vérifié |
| `0x884200000`–`0x884900000` | PA hautes candidates utilisées pour les captures `a53-ctrl-*` | Les captures contiennent des enregistrements d’allocation ; le mappage vers le code DRAM du contrôleur A53 reste non résolu |

**Interprétation :** la présence d’une entrée de table de pages, l’appartenance à `physmap`/`phys_avail`, la réussite d’une lecture x86 et l’existence d’un support mémoire A53 G6 sont des observations distinctes. Une lecture entièrement composée de `0xFF` ne prouve pas l’absence d’une PTE ; une lecture d’une PA haute contenant autre chose que `0xFF` ne prouve pas l’existence d’un alias A53. La table Syshub actuelle dans `workbench/a53_crossref.py` est en partie codée en dur, et sa fonction `map_g6_to_host_pa()` n’est pas implémentée ; ne considérez pas ce rapport comme une traduction générale validée.

### 11.3 Mesure de dmap

La base dmap à l’exécution est calculée (et non codée en dur) :

```c
dmap_base = pml4_VA - cr3
// where pml4_VA = vmspace+0x308, cr3 = vmspace+0x310
// vmspace found via allproc walk → proc+0x200
```

La constante `0xFFFFF80000000000` apparaît dans le texte du noyau, mais la valeur réelle à l’exécution peut différer (elle dépend de KASLR).

---

## 12. Index des décalages du noyau (13.60)

Tous les décalages sont calculés depuis la base de l’image à l’exécution (`kdata_base - 0xCC0000`, généralement `0xFFFFFFFF80200000`).

### 12.1 Décalages du code

| Décalage | Symbole | Étiquette | Description |
|---|---|---|---|
| `0x834340` | `a53mm_ioctl_dispatch` | RT | Gestionnaire ioctl principal de a53mm |
| `0x819AA0` | `a53mm_call_indirect_buffer` | RT | Soumet une commande à l’anneau d’entrée A53 |
| `0x8196B0` | `a53mm_give_direct_mem_to_mapper` | ST | Mappe la mémoire hôte pour le DMA A53 |
| `0xB95A20` | Ajout à l’anneau d’entrée | ST | Place une commande dans l’anneau A53 |
| `0xD95890` | Soumission de l’anneau d’entrée | ST | Déclenche le traitement de l’anneau A53 |
| `0xE42F70` | `sceSblMp4SyshubSetTlbs` | ST | Écrit les entrées TLB Syshub (sélecteur 0x16) |
| `0xE430E0` | `sceSblMp4SyshubDumpTlbs` | ST | Lit les entrées TLB Syshub (sélecteur 0x17) |
| `0xE430D0` | Chargeur binaire WAC | ST | Chargeur de blob WAC (index 1, id 0x3D) |
| `0xE43340` | `sceSblMp4SetDvmSdpControl2` | ST | Contrôle DVM/SDP (sélecteur 0x19) |
| `0x5B44A0` | `sceSblServiceSysMailSend` | ST | Envoi générique secure-mail |
| `0xE26F10` | Dispatch VMMCALL | ST | Gestion TMR : `mov eax,0x14; vmmcall` |
| `0xEC5A50` | Fonction de requête TMR | ST | Interroge l’état TMR |
| `0x647220` | Wrapper `hv_restore_pt_tmr` | ST | Restaure l’état des tables de pages TMR |
| `0xC31530` | Dump d’informations AMM-WAC | ST | Diagnostics du chargeur AMM-WAC |

### 12.2 Décalages des données

| Décalage | Symbole | Étiquette | Description |
|---|---|---|---|
| `0x18F446C` | Sélecteur matériel | RT | Dword du mode devkit/retail (lu et écrit) |
| `0xB178B0` | Verrou selector==2 | RT | Renvoie (sel == 2) |
| `0xB178D0` | Verrou devkit | RT | Renvoie (sel == 3 \|\| sel == 4) — contrôle l’appel indirect a53mm |
| `0x3A88318` | a53mm_context | RT | État global de 0x9A0 octets |
| `0x2C193C0` | Emplacement TMR 0x1E | ST | État de restauration TMR |
| `0x2C193D8` | Emplacement TMR 0x1F | ST | État de retrait de mappage TMR |
| `0x3BD8B80` | phys_avail[] | ST | Paires de disponibilité de la mémoire physique |
| `0x3BC5310` | s4_preserved_physmap[] | ST | Carte physique conservée pour S4 |
| `0x3599E80` | allproc | ST | Tête de la liste des processus |
| `0x2D58228` | bus_data_devices | RT | Liste chaînée des périphériques de bus |

### 12.3 Constantes

| Nom | Valeur | Description |
|---|---|---|
| Base DMAP | `0xFFFFF80000000000` | Constante statique (la valeur à l’exécution peut différer) |
| SYSCORE_AUTH_ID | `0x4800000000000007` | AUTHID accordant un accès complet au débogage A53 |
| MP4_COREDUMP_CMD | `0x20303000` | Valeur de commande déclenchant la sonnette A53 |
| Fenêtre SRAM A53 | `[0, 0xC0000)` = 768 Kio | Lisible via SDBGP READ_MEMORY |

---

## 13. Diagrammes de flux des données

### 13.1 Flux de lecture SDBGP (canal A)

```
x86 en espace utilisateur    noyau x86                    A53 (EL3)
     │                           │                           │
     │  open("/dev/mp4/dump")    │                           │
     │  avec AUTHID SYSCORE      │                           │
     │ ─────────────────────────>│                           │
     │                           │  IOCTL_START              │
     │                           │  (poignée de main session)│
     │                           │ ─────────────────────────>│
     │                           │  <── ACK de session ──────│
     │                           │                           │
     │  construit le paquet DECI5S│                           │
     │  dans le tampon noyau     │                           │
     │   • préambule GET_CONF    │                           │
     │   • commande READ_MEMORY │                           │
     │                           │                           │
     │  kernel_copyin(paquet     │                           │
     │    → tampon DMA partagé)  │                           │
     │                           │                           │
     │  écrit sonnette ZCN BAR2 :│                           │
     │   0xF7000 = IOMMU haut   │                           │
     │   0xF8000 = IOMMU bas    │  ───── sonnette ─────────>│
     │   0xF9000 = taille        │                           │
     │   mp4sc+0x164 = 0x20303000│                          │
     │   0xF6000 = 0x20303000   │                           │
     │                           │                           │
     │  kevent(EVFILT_READ)      │                           │
     │  ─── attente ────────────│  A53 lit le tampon via    │
     │                           │  TLB Syshub (G6→PA)       │
     │                           │  traite les commandes SDBGP│
     │                           │  écrit la réponse au tampon│
     │                           │  <── notif. événement ────│
     │                           │                           │
     │  kernel_copyout(tampon    │                           │
     │    → réponse)             │                           │
     │  analyse la réponse :     │                           │
     │   valide magic, seq,      │                           │
     │   trouve l’enregistrement │                           │
     │   mem_result, extrait     │                           │
     │   la charge utile         │                           │
```

### 13.2 Flux de commandes a53mm (canal B)

```
x86 pilote GPU              noyau x86 (a53mm)             A53 (EL3)
     │                           │                           │
     │  open("/dev/a53mm")       │  vérifie le verrou devkit │
     │ ─────────────────────────>│  verrou d’ouverture unique│
     │                           │  crée contexte par PID    │
     │                           │                           │
     │  give_dmem(0xC030AC02)    │  valide les emplacements  │
     │ ─────────────────────────>│  mappe PA hôte pour DMA   │
     │                           │  renvoie le décalage mappé│
     │                           │                           │
     │  construit tampon commandes│                           │
     │   [cmd map/unmap IOMMU]   │                           │
     │   [barrière 0xC084]       │                           │
     │                           │                           │
     │  submit(0xC030AC03)       │  vérifie contexte du PID  │
     │ ─────────────────────────>│  ajoute à l’anneau entrée│
     │                           │  signale l’A53            │
     │                           │  ──────────────────────> │
     │                           │                           │
     │                           │  A53 lit l’anneau entrée │
     │                           │  authid_gate_cmd_dispatch │
     │                           │   vérifie softc+0x4B0/4B8│
     │                           │  traite cmds IOMMU        │
     │                           │  écrit la complétion      │
     │                           │                           │
     │  poll(0xC004AC0D)         │                           │
     │ ─────────────────────────>│  vérifie zone complétion  │
     │  <── état complétion ─────│                           │
```

---

## 14. Références croisées : fonctions noyau → gestionnaires du firmware A53

| Fonction noyau | Décalage noyau | Gestionnaire du firmware A53 | Adresse SRAM A53 | Sous-système |
|---|---|---|---|---|
| a53mm_ioctl_dispatch | `0x834340` | authid_gate_cmd_dispatch | `0x04C02458` | Autorisation MMC |
| a53mm_call_indirect (anneau d’entrée) | `0x819AA0` | MmPipelineApp_updateRings | `0x04C0397C` | Pipeline MMC |
| sceSblMp4SyshubSetTlbs (sel 0x16) | `0xE42F70` | syshub_init_all (via écriture TLB) | — | Configuration Syshub |
| sceSblMp4SyshubDumpTlbs (sel 0x17) | `0xE430E0` | (gestionnaire de lecture TLB Syshub) | — | Requête Syshub |
| sceSblMp4SetDvmSdpControl2 (sel 0x19) | `0xE43340` | MmPipelineApp_submitDvmTlbi | `0x04C113F8` | Cohérence DVM |
| Lecture de /dev/mp4/dump (SDBGP) | — | Dispatch READ_MEMORY | (table de spécification) | Débogage |
| Lecture de /dev/mp4/dump (GET_MSGBUF) | — | Gestionnaire du journal circulaire de démarrage EL3 | — | Diagnostics |
| Lecture de /dev/mp4/dump (ADDRESS_TRANSLATION) | — | Exécuteur de l’instruction MMU AT | — | Débogage |
| Cycle de coredump (4× DumpTlbs) | — | Sérialiseur du TLB Syshub | — | Diagnostics |
| Commandes flash IOC (via le chemin IOC) | — | IOC_authidGatedFlashDispatch | `0x04C19124` | Flash NVMe |
| Traitement du pipeline IOC | — | IOC_executePipelineLoop | `0x04C19254` | Pipeline IOC |

---

## 15. Observations relatives à la sécurité

### 15.1 État d’autorisation partagé sans protection d’intégrité

La structure softc (mp4sc) contient l’AUTHID et la bitmap des permissions dans la mémoire ordinaire du noyau. Avec des capacités de lecture/écriture noyau, un attaquant peut :
- Lire l’AUTHID actuel et la bitmap des permissions
- Modifier l’AUTHID pour obtenir des permissions A53 plus élevées
- Modifier la bitmap des permissions pour déverrouiller des canaux supplémentaires

Aucun HMAC, scellement matériel ni contrôle d’intégrité ne protège ces champs.

### 15.2 Contournement du verrou devkit

Le sélecteur matériel à `image+0x18F446C` contrôle le verrou du mode devkit/retail. Modifier ce dword de 2 (retail) à 3 ou 4 (devkit) permet :
- D’ouvrir `/dev/a53mm` (l’interface de mappage IOMMU)
- De soumettre des commandes arbitraires à l’anneau d’entrée de l’A53

Cela nécessite une écriture dans le noyau, préalable à toute interaction avec l’A53.

### 15.3 Schéma de permutation de l’AUTHID

Chaque interaction avec l’A53 commence par le remplacement de l’AUTHID de l’appelant par SYSCORE (`0x4800000000000007`), l’exécution de l’opération, puis la restauration de la valeur initiale. Ce schéma est atomique pour chaque opération, mais n’est pas verrouillé : une opération concurrente pourrait observer un AUTHID inattendu.

### 15.4 Modèle de sécurité à deux canaux

Le firmware A53 applique séparément les règles d’autorisation sur **les deux** canaux :
- Canal A (SDBGP) : l’A53 lit l’AUTHID dans le contexte de session SDBGP
- Canal B (a53mm) : l’A53 lit l’AUTHID/la bitmap depuis softc+0x4B0/0x4B8

Les deux utilisent le même masque de bitmap de 26 bits (`& 0x3FFFFFF`) et les mêmes décalages softc. Cela suggère que le firmware A53 ne distingue pas les deux interfaces du noyau : il fait confiance à l’état d’autorisation présent dans softc.

### 15.5 Le TMR comme dernière ligne de défense

Même avec des accès de lecture/écriture noyau et le mode devkit, la cause des lectures entièrement composées de `0xFF` sur les
adresses candidates reste inconnue. Le noyau expose un état lié au TMR
(emplacements `0x2C193C0` / `0x2C193D8`), mais aucun élément actuel ne relie ces emplacements actifs
aux plages exprimées en G6 qui ont été testées. Ne considérez pas le TMR comme la cause établie
du blocage sans correspondance au niveau des plages et comparaison contrôlée des lectures.

---

*Ce document fait partie de l’analyse de sécurité A53 de la PS5, destinée à la rédaction d’un rapport de bug bounty.*
*Tous les constats proviennent de l’analyse de dumps existants ; aucun outil d’exploitation n’est inclus.*
