# Journal de tests — PS5 13.60 (hardware + analyse statique)

**Dernière mise à jour :** 2026-11-16 (session 3 de l'après-midi)
**Objectif :** lire la DRAM du A53 depuis le x86 (firmware, clés), puis le FPKG PS5 natif.
**Portée :** tout ce qui a été testé, tout ce qui a ÉCHOUÉ (important), tout ce qui est décodé, et la file de tests en attente.

---

## 1. Environnement

- Consoles : unités retail FW 13.60 (testeur ?? ; une unité de plus côté partenaire). 3 unités au total utilisées pour les runs kernel.
- Payloads : ELF ring-0 via la chaîne scene (loader → payload). Build : `prospero-clang --target=x86_64-sie-ps5` (SCE SDK 10.000 + sysroot ps5-payload-sdk v0.45).
- Sortie : `/data/*` console + notifications. Captures dans `workbench/hw-capture/`.
- Statique : Ghidra, projet `secret` - `kernel_13.60.elf` (kernel) et la capture SRAM ; **`a53_0100.elf` = firmware 1.00, fermé, jugé inutilisable comme référence 13.60 (décision du Senior)**.

## 2. Runs hardware (chronologique)

### Run 1 - Patchs 4-sites (répété, 5+ runs, 3 unités)
- Test : appliquer le jeu de patchs 4-sites (`0xC428CF`, `0xC42613`, `0xC42624`, `0xC4262B`, relatifs à la base image ; idempotent, avec vérification read-back).
- **Résultat : VERT.** Notification « patches active » à chaque run ; read-back conforme ; aucun effet secondaire observé (console stable).
- Conséquence : `/dev/mp4` déverrouillé (les 4 gates de `mp4_device_open` tombent).

### Run 2 - Dump SRAM complet + MDSR (payload `A53-1360?by_witchking.elf`, log `a53-dump-1360.txt`)
- Test : transport SDBGP via `mp40` (staging MDSR), dump de la fenêtre `[0, 0xC0000)`, puis segments DRAM G6.
- **Résultat : VERT pour la SRAM.** 768 Ko capturés (8 chunks, 0 refus). Fichiers : `a53-sram-full.bin`, `io_mdsr.txt`, `mm_mdsr.txt`.
- **Résultat : ROUGE pour la DRAM.** Tous les segments G6 (`0x88100000` a53.elf, `0x88400000+` contrôleurs) → **ÉCHEC st=0x20** (silence du transport, même pas un statut d'erreur structuré).
- Cross-validation : dump répété sur une 2e unité → **121/192 blocs 4K identiques octet à octet** ; les diffs séparent proprement le code firmware (déterministe) de l'état de boot (variable).

### Run 3 - Log de boot EL3 (GET_MSGBUF, 2 unités)
- Test : `MP4_GET_MSGBUF` avant tout trafic GET_CONF (chaque GET_CONF évince une ligne de log).
- **Résultat : VERT.** 36 Ko (boot frais, taille = référence) / 87 Ko (unité usée). Fichier : `a53-el3-log.txt`.
- Le log contient la **memory map propre du A53** (voir §4).

### Run 4 - Énumération spec + sondes mémoire
- Test : scanner la spec table (opcodes) dans la fenêtre SRAM + matrice mem_type + sondes DRAM.
- **Résultat : ROUGE.** Zéro pattern d'opcode écrit dans les 768 Ko (la spec table vit hors de la fenêtre lisible — les données du loader pointaient vers G6 `0x8801f000`). 3 mem_types lisibles : `0x020100`, `0x020000`, `0x020200` ; 5 refusés.
- **GET_SYSHUB_TLB (`0x01200111`) : réponse vide** (fichier de 8 octets).
- **ADDRESS_TRANSLATION (`0x01200011`) : aucune réponse** sur 13.60 production.

### Run 5 - Balayage authid (levier TMR/DVM-SDP)
- Test : ouvrir le device sous différents authids (`0x4800000000000007`, `0x03`, `0x04`, `0x05`), puis re-sonder la DRAM (hypothèse : la policy TMR suit l'authid de l'ouvreur, `softc+0x4b8`).
- **Résultat : ROUGE.** 0/6 pour tous — l'hypothèse authid ne débloque rien via SDBGP. (La théorie peut encore compter pour le chemin d'install, pas pour le transport debug.)

### Run 6 - Sonde d'écriture SDBGP (boucle fermée)
- Test : écrire un pattern de 16 octets dans la SRAM + relire.
- **Résultat : AMBRE.** Une réponse `status=0` est arrivée, mais le parser exigeait `transferred == requested` et a rejeté. Parser corrigé (accepter `status=0` quel que soit transferred).
- **État : à relancer** — le read-back décide. Meilleur signal à ce jour pour une primitive d'écriture A53.

### Run 7 - Mode DevKit (sélecteur → 3)
- Test : écrire le sélecteur hardware à 3 (`0xffffffff81af446c`, 1 dword, réversible) dans le payload combiné.
- **État : implémenté ; l'effet sur le chemin d'install PAS testé** (prochain run : tenter une vraie installation de package en mode devkit).

### Run 8 - Payload combiné `a53_full_psd.elf` (release `full-run`) — **EN ATTENTE DU TESTEUR**
- Contenu : patchs + mode devkit + log EL3 + SRAM complète + sondes DRAM + chasse à la direct-map (`[dm]`) + re-check final des patchs.
- **Le test de direct-map n'a JAMAIS tourné sur hardware** — c'est le test décisif manquant (voir §5).

## 3. Résultats négatifs PROUVÉS (ne pas re-tester tel quel)

1. SDBGP ne peut pas lire au-delà de `[0, 0xC0000)` — sur tous les mem_types, mode silence (pas de statut structuré 0x20 pour la DRAM).
2. La spec table SDBGP n'est pas dans la fenêtre SRAM lisible.
3. GET_SYSHUB_TLB : vide en production.
4. ADDRESS_TRANSLATION : ne répond pas en production.
5. **Mis à jour par S6 :** le dmap x86 a été mesuré et six PA candidats directs/hauts ont été sondés. Les candidats bas `0x88100000`/`0x88400000` ont renvoyé tout `0xFF` ; le host PA candidat `0x800000000` a renvoyé des octets mélangés. Ça prouve un host PA lisible, pas un alias A53.
6. Balayage authid : aucun effet sur le transport debug.
7. Le dmap x86 contient des entrées identity présentes pour les candidats bas `0x88100000`/`0x88400000` sur le boot mesuré, mais les lectures ont renvoyé tout `0xFF`. La relation de backing avec le G6 A53 reste non résolue.

## 4. Décodage du log de boot EL3 (notre carte du A53)

Source : `workbench/hw-capture/a53-el3-log.txt` (2 unités).

### Paramètres mm4p (lignes 91-107)
| Paramètre | Valeur |
|---|---|
| `mm4p_flags` | 1 (0 en 11.60 — fail0verflow l'étiquette « QAF ») |
| `mm4p_msi_address` | `0xfee00000` |
| Vecteurs MSI | loader0 `0x58`, io `0x59`, mm `0x5a`, loader1 `0x5b` |
| `mm4p_pasid_kernel` | 1 |
| `mm4p_mm_rings_ioma` | `0x50c00000` |
| `mm4p_mapper_page_table_ioma` | `0x54000000` |
| `mm4p_iommu_command_buffer_pa` | `0x15e40000` (host !) + taille `0x2000` |
| `[WAC] mm4p_amm_wac_ctrl` | 0 |

### Layout EL3 (format : `host PA/VA + taille -> G6`)
- a53.elf : G6 `0x88100000`, 0x171140 octets, chargé par le PSP (backing inconnu, `[0x0 + 0x0]`).
- Contrôleurs (G6 `0x88400000..0x884F0000`) : dev text/data, mm/io/controller dram text/data.
- `MAP :` (MMU A53, stage 1) : VA `0x6400000` → G6 `0x88420000` R-X, VA `0x6483000+` → RW, etc. **Le code des contrôleurs tourne au VA 0x6400000 et vit physiquement dans le G6.**
- `m_offSyshubIfDramPriv4K = 0x18000 (PA:0x1c000000)` — DRAM privée Syshub, côté host.
- `MP4_EL0_MM_VADDR_SHARED_HEAP_BASE = 0x04426000`.
- Plage de protection TMR : `0x0 + 0x5f0000`.

## 5. Décodages statiques kernel 13.60 (Ghidra, 2026-11-16)

### ABI A53MM (tout vérifié dans `kernel_13.60.elf`)
- Dispatcher : `a53mm_ioctl_dispatch` `0xffffffff80a34340`.
- `0xC030AC03` (appel buffer indirect, `0xffffffff80a19aa0`) — 48 octets, 6 slots u64 :
  `[0x00]` u32 contrôleur (<3) · `[0x08]` u64 adresse du buffer · `[0x10]` u32 longueur (1..0x1000000) · `[0x18]` u64 pointeur de complétion (future+8 ; 8 octets de résultat y sont copiés) · `[0x20]` u64 handle-out ptr (optionnel) · `[0x28]` u32 tag. **Aucune validation d'adresse quoi qu'il arrive.**
- Poll de complétion : **`0xC004AC0D`** (arg u32 handle) → dest + 8 octets de résultat.
- `0xC030AC02` (give_dmem, `0xffffffff80a196b0`) : PTE soumise = dword0 fixé `0x1d1`, dword1 `(mode<<28) | ((len>>7)&0xfffc000) | ((phys>>21)&0x3fff)` — **phys = index de granule 2 Mo 14-bit (< 32 Go)** ; mode 1 marque le bitmap à `proc+0x3130`.
- ISA de l'input-ring (`FUN_ffffffff80d95890`, append `FUN_ffffffff80d95a20`) : bits 8-11 de l'en-tête = **compte de dwords payload**. Trois commandes connues : `0x1d1` PTE-map (1 payload), `0x20c` indirect-call (2 payloads : addr_lo, len24), `0xc084` fence (0 payload). Séquence lue à `ir+0x50` AVANT l'append.
- Buffers : indirect irs `0xffffffff83c884d8 + i*0x68` ; anneau PTE `0xffffffff83c88440`.
- `0xC018AC0B` : offset mapper = pa - gameBudgetPA.

### Ancrages kernel (offsets depuis la base image `kdata_base - 0xED0000`)
| Objet | Adresse statique | Offset |
|---|---|---|
| Base DMAP | constante `MOV RAX,-0x80000000000` @ `0xffffffff80c4450a` (+2 sites) | - |
| `phys_avail[]` | `0xffffffff83dd8b80` | `0x3dd8b80` |
| `s4_preserved_physmap[]` | `0xffffffff83dc5310` | `0x3c5310` |
| son compteur | `0xffffffff83dc5300` | `0x3c5300` |
| `mp4_ioctl_8014410d_gate` | appelé au boot (getmemsize) ET dans le dispatch a53mm (kick de mailbox gated) | TBD |

### Ce que les docs disent du bloc (synthèse de `A53_KERNEL_API_13.60_AUDIT.md` + comparaison)
- Les handlers de lecture du kernel existent dans **tous** les firmwares 5.00→13.60 ; les paires (address,size) du coredump sont hardcodées = 0xC0000 (`mp4_coredump_entry`).
- La spec table de la référence 1.00 n'a **pas** d'entrée `0x01040021 READ_MEMORY` ; les mesures 13.60 publiques confirment que les lectures marchent dans la fenêtre → le bloc = la **fenêtre**, pas l'opcode.
- **WAC est l'ajout 13.60** : `mp4_map_system_page_table_wac`, `mp4_wac_index`, `mp4_wac_info`, `a53mm_mem_mapped_init`, la région `MM_CODE_WAC CROSS MAPPING` VA `0x04C80000` (0x12F58 octets), copies `MmcBootConfig → mm_fixed_code_wac`. Absent des logs 11.60. **C'est le candidat principal du « truc hardware » du Senior.**
- Leviers kernel identifiés : `dumpTlbs` (secure-mail sélecteur **0x17**, `0xffffffff80e42f70`) ; contrôle DVM/SDP (sélecteur **0x19**, `0xffffffff80e43340`, control = `v|v<<20|v<<40`, `v = softc+0x4b8*8+4` = fonction de l'authid de l'ouvreur) ; `hv_iommu_restore_pt_tmr/unmap` (VMMCALL 0x1e/0x1f) ; mapper PT IOMA `0x54000000` ; buffer de commandes IOMMU en RAM host `0x15e40000`.
- ISA côté A53 (référence 1.00, DWARF — **lead, pas production**) : `updateCommand_App` `0x060050f4` dispatche les opcodes app `0x21..0x25` = Map/Unmap/Remap/MultiMap/MapDirect.

## 6. Théorie de travail (Senior, soutenue par les preuves ci-dessus)

> Dans le A53, au boot, une couche s'initialise (MMU/Syshub/WAC) qui bloque les lectures de sa DRAM — pas un check de code, un truc hardware. Le kernel sait programmer cette couche. Si on lit les WAC / Syshub TLBs via le kernel et qu'on comprend où c'est, on peut la déverrouiller → lectures DRAM directes → firmware + clés.

Chaîne de déverrouillage concrète (par ordre de coût) :
1. **physmap/dmap** (pas de patch, risque zéro) : le carve-out RAM du A53 est-il visible du kernel ? Si oui → tout lire directement, question close.
2. **État WAC** : lire `mp4_wac_index`/`mp4_wac_info` dans les données kernel (notre RW).
3. **`dumpTlbs` (0x17)** : lire les Syshub TLBs comme le kernel le fait.
4. **Buffer de commandes IOMMU** : PA `0x15e40000` = RAM host ; le format PTE est décodé ; si les TLBs sont programmés via ce buffer, on écrit nos propres entrées (fenêtre DRAM) → re-sondes SDBGP en boucle fermée.
5. En parallèle : relancer la sonde d'écriture SDBGP (parser corrigé).

## 7. File de tests en attente

| # | Test | Payload | Décision attendue |
|---|---|---|---|
| T1 | dump physmap + phys_avail, classifier les PAs A53 | **a53_dram2.elf (BUILT, en attente de run)** | carve-out visible/invisible du kernel |
| T2 | lecture dmap `0xfffff80000000000 \| PA` si T1 visible (beacon ELF @ `0x88100000`) | **a53_dram2.elf** | lecture DRAM directe = OUI → dump complet, ou NON → §6.2 |
| T3 | Recon WAC (softc+0x18 → regbase, registres FW_DEBUG_*) | **a53_dram2.elf** | état WAC production |
| T5 | baseline de re-sonde SDBGP DRAM (3 sondes) | **a53_dram2.elf** | référence pour la boucle de déverrouillage |
| T4 | Lecture Syshub TLB (secure-mail sélecteur 0x17) | bloqué sur l'offset du stub `sceSblServiceMailbox` (outils find_sbl_*, workbench/sbl13/) | contenu des Syshub TLBs |
| T6 | vraie installation de package en mode devkit | a53_full_psd | Nœud 1 du chemin FPKG |
| T7 | mapper indirect (0xC030AC03 + poll 0xC004AC0D) | v3 si T2 négatif | le parser A53 exécute-t-il des buffers indirects |

### Notes de build dram v2 (2026-11-16)
- Runner : `a53_kernel_lib/main_dram2.c` → `a53_dram2.elf` (147 Ko), build via
  `build.ps1 -Main main_dram2.c -OutElf a53_dram2.elf` (flags de link corrigés : la libc.a SCE
  fournit le crt + kernel_copyout/copyin/payload_get_args ; pas de crt1.o explicite).
- Primitives prouvées seulement : kernel_copyout, les patchs 4-sites, les ioctls mp4. Le
  chemin secure-mail (T4) attend le stub userland `sceSblServiceMailbox`.
- Sorties attendues : `/data/a53-physmap.txt`, `/data/a53-physavail.txt`,
  `/data/a53-*dmap.bin`, `/data/a53-wac-regs.txt`.

## 8. Corrections de méthode (à retenir)

- **NE PAS rouvrir `a53_0100.elf`** comme référence : firmware 1.00, hors scope (décision du Senior). Si un travail statique côté A53 est nécessaire : notre capture SRAM (768 Ko, production) = la source correcte en version.
- La SRAM n'est pas la cible — la DRAM l'est. La SRAM ne sert que de transport validé pour les tests en boucle fermée.
- Ne jamais deviner un encoding : chaque valeur de payload vient d'un décodage statique ou d'une réponse mesurée.
- Toute écriture kernel : idempotente, read-back, réversible.


---

# SESSION 3 - 2026-11-16 après-midi (le breakthrough dmap + la chasse aux TLBs)

## S3.1 - Runs 9..17 (chronologique)

### Run 9 - a53_dram2.elf v2 (physmap, offsets corrigés par le testeur)
- Les offsets originaux du Senior avaient une coquille de transcription (0x3c5310 vs 0x3BC5310 image-relative).
  Le testeur a corrigé T1 lui-même ; résultats :
  - **raw physmap count=18** - 10 régions, total brut ~3,8 Go ; les régions incluent des plages
    high-PA (0x474600000 « hi-17G », 0x880000000 « hi-34G »)
  - **a53elf PA 0x88100000 / contrôleurs 0x88400000 : dans AUCUNE région physmap**
  - privdram 0x1c000000 et iommu-cmdbuf 0x15e40000 : COUVERTS (dans la région principale)
- Verdict : VERT pour la lecture physmap ; classification validée.

### Run 10 - a53_dram2 T2/T3 (dmap + WAC)
- T2 lectures dmap à la base statique 0xfffff80000000000 : **ÉCHEC pour tout** (rc=-1)
- T3 recon WAC : **VERT** - softc+0x18 → regbase == bar2 confirmé sur hardware ;
  FW_DEBUG_SIGNAL0 = 0x000160f6 (wac_index=0), SIGNAL1 = 0x0002cabe, CNT0..3 = 0x80,
  PUB_ECO0..3 capturés. io_flag=1 (mode MMIO).

### Run 11 - a53_mapper.elf (la sonde doorbell)
- **DIAGNOSTIC EBUSY :** a53mm_context.state = 0x0 (IDLE), modify_priv_td = 0x0, et la
  liste de contextes par-PID est VIDE → l'EBUSY de /dev/a53mm n'est PAS un état tenu
- mode devkit ON (sélecteur 0→3→restauré 0) marche proprement, mais **l'open reste EBUSY**
  → le gate d'open n'est pas le sélecteur
- Sonde d'écriture SDBGP (T7) : **NON confirmée** (rc=-1 propre)
- Conséquence : le décodage du handler d'open a53mm = tâche ouverte ; la théorie du gate
  devkit (kick gating) reste statique seulement.

### Run 12 - a53_dmaptry.elf v1 (base statique) - NÉGATIF DÉCISIF
- Les 10 lectures ont échoué Y COMPRIS les témoins (PA 0x0/0x1000/64M = RAM host normale)
- Verdict : **la constante statique 0xfffff80000000000 n'est PAS la base dmap du kernel**.

### Run 13 - a53_dmaptry.elf v2 (mesure de la base runtime) - **LE BREAKTHROUGH**
- Base dmap mesurée : pm_pml4(0xffffc8e522fad000) - pm_cr3(0x22fad000) =
  **0xffffc8e500000000** - MATCH : NON vs la constante statique
- lectures témoins : statique ÉCHEC / **dérivée LECTURE OK**
- **Dump PML4 (4 entrées seulement)** : [0] user low, [309] PT self-map, [401] = LE DMAP,
  [511] image kernel - sauvegardé /data/a53-pml4.txt
- Walks de page-tables : privdram 0x1c000000 → PDE 0x1c0001e3 (identité 2 Mo), iommu
  0x15e40000 → 0x15e001e3, **a53elf 0x88100000 → 0x880001e3 (MAPPÉ)**,
  contrôleurs → 0x884001e3 (MAPPÉ) ; 0x60000000/0x64000000 NOT-PRESENT
- Lectures sans gate : témoins OK, **privdram = DONNÉES RÉELLES**, iommu-cmdbuf = état d'anneau live,
  **fenêtre G6 (0x88100000/0x88400000/0x88420000) = 0xFF partout**
- Verdict : **le kernel n'exclut PAS les plages PA du A53 de ses page tables** ;
  le portique-1 x86 est OUVERT ; la traduction G6→PA vit dans le Syshub du A53.
- Note : le print « phys=0x0 » du walk = un masque 1Go utilisé pour les pages 2Mo (cosmétique).

### Run 14 - a53_dramdump.elf - le dump de 8 Mo
- dumpé PA 0x1c000000..0x1c800000 (8 Mo, ~30 s) : **19 en-têtes ELF trouvés** -
  TOUS sont des modules kernel x86-64 (machine=0x003E, type SCE 0xFE18) →
  **la région = la zone de staging des MODULES du kernel x86**, PAS le firmware du A53
- Sonde de la fenêtre G6 : **0/192 slots 64K non-0xFF** (totalement morte pour le x86)
- Sondes au-delà du carveout (0x1c800000..0x20000000) : données live à chaque pas de 1 Mo
  (incl. la chaîne ASCII « STATUS » @ 0x1f900000) — contenu de RAM host ordinaire
- Deux dumps de deux boots : **2048/2048 blocs 4K identiques octet à octet** (staging de
  modules déterministe)

### Run 15 - a53_fwscan.elf - CRASH (la leçon MCE)
- A scanné le physmap brut complet (~3,8 Go) à la recherche de la signature ELF AArch64
- **La console a CRASHÉ** (auto-reboot) - cause : les régions high-PA du physmap
  (hi-17G/hi-34G etc.) ne sont PAS de la RAM lisible ; un walk de page-table réussi +
  un accès physique à une cible non peuplée = **machine check**, irrécupérable par kernel_copyout
- Verdict : le scan x86 de toute la RAM = ANNULÉ définitivement. La liste physmap est une
  LISTE de mémoire de boot, pas une garantie de lisibilité.

### Run 16 - a53_coredump.elf (x3 tentatives) - la saga /dev/mp4/dump
- Le trigger (a53_read) marche (rc=0, status=0x0) ; le nœud dump :
  - v1 : open EPERM → cause trouvée : **le nœud vérifie l'authid de l'ouvreur** -
    dump_1360.c swappе vers SYSCORE_AUTH_ID 0x4800000000000007 avant l'open
  - v2 (swap ajouté) : open OK mais **read() = ENODEV (errno 19), 4 réessais identiques**
  - v3 (revoke + réessais + fix de fuite fd) : même ENODEV, plus cycle-2 EMFILE
    (les fds fuyés des runs antérieurs dans le même boot persistent à travers les payloads)
- **CAUSE RACINE (décodage statique) :** /dev/mp4/dump est un TRANSPORT IOCTL pour
  l'init de mailbox (IOCTL_START 0x800c410b / ALTER_STATE 0x40184115 / FINISH
  0x80084115→0x8008410f + kqueue), PAS une source de données. read() dessus est
  structurellement ENODEV. L'approche est morte DE PAR CONCEPTION, pas par bug.
- Preuve supplémentaire : le process de l'agent loader persiste à travers les payloads dans un boot
  (même delta d'image + report EMFILE).

### Run 17 - a53_respdump.elf - le buffer brut de réponses de mailbox
- buffer_slot = 0xffff88150193d6b8 ; deux snapshots de 8 Ko sauvegardés (c1/c2)
- Contenu : les deux en-têtes de commande connus (pointeurs kernel) + une table de 256 entrées
  de pointeurs vers 0xffffd8043930 - **AUCUN record TLB, aucun tag mDBG/PD5s**
- Verdict : le buffer de réponses de mailbox ≠ le buffer coredump. Les TLBs vivent dans le
  buffer COREDUMP (2 Mo, alloué par mp4_coredump_entry), peuplé seulement par la MACHINE
  À ÉTATS du coredump (multi-phase : chaque entrée avance les bits flags 0..3 et tire une
  doorbell différente - 0xf6000 puis 0xfb000 ; notre unique a53_read n'y participe jamais).

## S3.2 - Décodages statiques de l'après-midi (tous dans kernel_13.60.elf)

1. **Base DMAP** : la constante 0xfffff80000000000 existe dans l'image (3 sites) mais
   n'est PAS le dmap runtime. La vraie base = pm_pml4 - pm_cr3, randomisée par boot.
2. **Le builder de coredump** (mp4_coredump_entry, 2982 lignes) : une machine à états
   multi-phase (flags @ +0x4ec bits 0..3). Les paquets de phase construits en records
   {self=0x20, total=0x20, type, cmd_no, u64 arg0, u64 arg1}.
   **GET_SYSHUB_TLB (0x1200111) ×2 avec args (0,0) et (1,3)** - notre lib envoyait
   self=0x10 sans args : la réponse vide expliquée.
3. Le paquet de phase-2 embarque une **liste d'adresses de registres Syshub** (familles
   0x3d29xxxx, 0x3d01xxxx, 0x3c00xxxx, 0x3a00xxxx, 0x3b00xxxx, 0x3f03xxxx) et les
   variantes 0x1200113/0x2200113 jamais vues ailleurs - le lead de la carte de registres.
4. **Fix de la lib kernel (2026-11-16 ~16:00)** : a53_single_cmd_exchange a gagné un
   paramètre cmd_self_size ; a53_get_syshub_tlb_range(start, count) mirrorе maintenant le
   kernel EXACTEMENT ({self=0x20, total=0x20, args inline en u64}).
5. p_pid=0xBC et p_vmspace=0x200, vm_cr3=0x310 confirmés au runtime (walks dram10 +
   dmaptry). allproc image-relative = 0x3599E80 (la valeur data-relative 0x28C9E80 causait
   le bug « pid not found » - corrigé dans kernel_offsets_1360.h).

## S3.3 - Corrections de méthode (les nouvelles)

- **UN fichier payload par cycle de test** (la règle de l'équipe après la confusion de nommage).
- **Reboot complet après tout payload qui échoue avec une erreur de ressource** (les fuites de
  fd dans le process agent persistant du loader empoisonnent les runs suivants).
- **NE JAMAIS scanner des plages physiques non vérifiées** (le crash MCE). kernel_copyout
  survit aux PTEs manquantes, PAS à la mémoire physique manquante.
- Un payload « mort » achète quand même un négatif prouvé — le logger, archiver le fichier,
  ne jamais le re-lancer tel quel.


---

# SESSION 4 - 2026-11-16 soir (l'interface HV VMMCALL - l'objectif recadré)

**Cadrage (Senior) :** le chemin sdbgp/debug est MORT depuis ~12.40 - fermé définitivement,
jamais re-testé. La NOUVELLE variable : on peut maintenant atteindre l'HYPERVISEUR
(Byepervisor). Avant 5.00 l'accès direct x86 marchait parce que le HV ne l'imposait pas ;
5.00 = le renforcement TMR. L'objectif : comprendre CE QUE le HV impose sur le chemin
x86→DRAM-A53, et le débloquer par le canal sanctionné.

## S4.1 - La machinerie hv_restore_pt_tmr (kernel_13.60, décodée)

**Wrapper FUN_ffffffff80647220** (chaînes « hv_restore_pt_tmr failed ») :
```
pour sélecteur dans {0x1e, 0x1f}:
    FUN_ffffffff80ec5a50(sel, &ptr_out, &len_out)   // INTERROGER l'état TMR sauvegardé
    si ok : FUN_ffffffff80e26f10(sel, ptr)           // DISPATCHER le VMMCALL vers le HV
    en cas d'échec : log « hv_restore_pt_tmr[%d] failed: %d »
```
Sélecteurs : **0x1e = restore** (appelé au resume), **0x1f = unmap** (à la close).

**L'ABI VMMCALL** (FUN_ffffffff80e26f10, 9 instructions, vérifié au désassemblage) :
```
    mov rcx, rsi        ; RCX = pointeur vers la structure TMR
    mov eax, 0x14       ; EAX = 0x14 = le numéro de service VMMCALL (gestion TMR du HV)
    mov ebx, edi        ; EBX = le sélecteur (0x1e / 0x1f)
    vmmcall             ; -> L'HYPERVISEUR
```
**Le HV est appelable depuis le ring 0 avec une interface à 3 registres** - et nos payloads
tournent dans le contexte guest du kernel : le même VMMCALL est émissible depuis du code payload.

**La requête d'état TMR** (FUN_ffffffff80ec5a50) : deux SLOTS GLOBAUX en mémoire kernel :
```
slot[0x1e] @ 0xffffffff82e193c0   (image+0x2C193C0)
slot[0x1f] @ 0xffffffff82e193d8   (image+0x2C193D8)
chaque slot : { u64 ptr @ +0x10, u64 len @ +0x18 }   // la structure TMR SAUVEGARDÉE
```
La requête renvoie (ptr, len) pour le sélecteur demandé. **Les structures TMR que le HV
impose sont résidentes en mémoire kernel et lisibles au runtime** (kernel_copyout au ptr du
slot) — la policy mémoire imposée par le HV est dumpable AVANT de toucher le HV.

## S4.2 - Implications pour l'objectif

1. La policy TMR = des structures tenues en mémoire kernel, passées au HV par pointeur via
   le VMMCALL EAX=0x14. Les dumper = lire la policy mémoire imposée par le HV.
2. Le kernel lui-même RESTAURE les mappings TMR au resume — le chemin sanctionné existe
   et est appelable ; les paramètres sont dumpables d'abord.
3. C'était une hypothèse qu'un mapping TMR puisse couvrir une plage liée au A53. Le
   dump TMR S5.3 ultérieur n'a trouvé aucune plage G6 testée dans les trois entrées
   actives ; les preuves actuelles n'identifient pas le TMR comme la cause des lectures `0xFF`.

## S4.3 - Prochaines étapes (statique d'abord, puis UN run)

1. Dump runtime : les deux slots TMR (ptr+len) → les structures pointées → décodage offline.
2. Cross-reference : quelles entrées de structure couvrent les plages PA du A53 (0x88440000 etc.).
3. Le diff kernel 11.40↔11.60 repris (la région changée peut toucher cette machinerie).

---

# SESSION 5 - 2026-11-16 soir 2 (la machinerie TMR entièrement décodée)

## S5.1 - L'API maître : sceSblTmrMap(id, paddr, size) @ 0xffffffff80808080

- Valide : size >= 0x10000, paddr/size alignés 64K, l'id doit être posé dans le bitmap de
  validité 0xf1e0000656.
- Enregistre la région dans la **table de régions TMR @ image+0x36E10E0**
  (0xffffffff838e10e0) : 32 slots × stride 0x28 = {u32 id, u64 paddr @+8,
  u64 size @+0x10, u32 state @+0x18, u32 err @+0x1c} ; state 2 = mappé.
- Puis : gate FUN_80ec5a90 → tmrMap FUN_80ec5b20 →
  **NOTIFICATION DOUBLE** : VMMCALL vers le HV (EAX=0x14, EBX=sélecteur, RCX=ptr)
  + secure-mail service 2 vers le PSP (« SecReg(map TMR) ») + la mise à jour du cache de slots.
  Le dispatcher de rollback FUN_80e26f30(sélecteur) = l'unmap intégré.

## S5.2 - L'ABI VMMCALL étendue (via sceSblSvpMapPrdyTeeArea, FUN_80ec61a0)

```
VMMCALL : EAX=0x14, EBX=sélecteur, RCX=arg1, RDX=arg2 (les appelants posent RDX)
sélecteurs vus : 0x12 (plage PRDY TEE, args paddr+len), 0x1e (restore pt_tmr),
                0x1f (unmap), 0x24-0x27 (une plage gated)
validation : (paddr | len) & 0xffff == 0  (alignés 64K tous les deux)
codes secure-mail : 1 (map TMR), 3 (map PRDY TEE area)
```

## S5.3 - Le dump de la table TMR (a53_tmr_3, hardware 17:18)

```
slot[00] id=1   paddr=0x1e120000 size=0x20a0000 (32 MiB) state=2
slot[01] id=6   paddr=0x20400000 size=0x2010000 (32 MiB) state=2
slot[02] id=10  paddr=0x1d830000 size=0x10000   (64 KB)  state=2
3/32 slots utilisés ; AUCUNE plage G6 A53 dans la table
```
- Verdict : **le TMR ne cache pas le firmware du A53** (théorie éliminée proprement).
  Les 3 régions sont au host PA 467-544 Mo - près du cluster privdram - et les
  sondes dramdump montraient déjà des données LIVE à leurs bords (0x1e200000 = le
  pattern répété 04 90 07 90..., 0x1e300000 = données). Les régions sont lisibles par le
  dmap (dans la région physmap principale).
- Hypothèse de KATIO : le firmware/keystore du A53 peut vivre dans ces régions TMR -
  testable en les lisant via le dmap avec des scans de signatures.

## S5.4 - L'hypothèse x16 (Senior)

La région HAUTE du physmap 0x880000000..0x894380000 (32-36 Go) contient des candidats
numériques ×16 pour certaines valeurs G6 loggées :
- G6 0x88440000 (le beacon ELF de cragson) ×16 = 0x884400000 <- dedans
- G6 0x88100000 (chargement a53.elf) ×16 = 0x881000000 <- dedans
- le L2 PT 0x88001000 ×16 = 0x880001000 <- dedans
C'est une hypothèse d'alignement d'adresses, pas une traduction Syshub décodée. L'appartenance
de l'intervalle haut au `physmap`, les lectures réussies à un PA candidat, et les lectures
tout-`0xFF` à d'autres candidats ne prouvent pas un shift uniforme ni un alias.

## S5.5 - a53_firmware_3 (test fusionné, buildé, run en attente)

Un run, les deux hypothèses :
1. les ancres x16 : walks + sondes 16B + le dump du span firmware si le magic ELF
   apparaît (0x881000000..0x884E00000, ~3 Mo)
2. les régions TMR : re-lues depuis la table live, dump 1 MiB head de chacune avec des
   scans de densité ELF/AArch64 → /data/a53-tmr-region-<id>.bin

## S5.6 - Notes de méthode (session 5)

- L'approche polling-pendant-suspend a CRASHÉ 3 consoles (testeur 1 ×2, Axelv) -
  le payload est figé pendant le suspend et le wake est déjà fragile avec le hook HV
  (la note « system error » de Huevo). Lectures à froid > attrapes live sur ce setup.
- Une console KP sans MahsaVisor, stable avec (corrélation non confirmée -
  loggée pour la construction de patterns).
- La convention de nommage (règle du Senior) : un nom de base par test + un numéro
  incrémental (a53_tmr_1 → _2 → _3...) ; le testeur prend toujours le PLUS HAUT ;
  un payload par cycle de test ; le zip suit le même nom.

## S6 - STRIKE 4 : a53_mmu0 (hardware, testeur Axelv, 2026-11-17)

Reco lecture seule du déverrouillage G6, 5 parties. Payload + sources dans `workbench/dl/` (mmu0).
Build : toolchain publique ; console stable, patchs auto-vérifiés, aucune écriture.

**Résultats (run VERT, toutes les parties lecture seule) :**

| Partie | Test | Résultat |
|---|---|---|
| 1 | sonde dmap racine/firmware PAs (direct+x16, 64 Kio) | racine direct+x16 ALL-FF ; el3.loader direct ALL-FF ; **el3.loader x16 `0x800000000` LIVE** (4 Kio de zéros + 60 Kio high-entropy, 0 prologues) ; ctrl.dev direct ALL-FF, x16 ALL-00 |
| 2 | registres Syshub TLB `0x03230000` × mem_types 0x020000/0x020200/0x020100 | **refusés sur les trois** (status 0xffffffff) - les fenêtres debug testées n'atteignent pas l'MMIO A53 |
| 3 | SRAM `0x2180..0x21e0` vs encoding MMU de reset 1.00 | code runtime - `mov x1,#0x88000000` ABSENT → les offsets SRAM 1.00 ne se reportent pas sur 13.60 |
| 4 | dump SRAM complet via l'API debug `[0,0xC0000)` | baseline VERT re-capturée (`a53-mmu0-sram-full.bin`, 768 Ko) |
| 5 | DRAM via l'API debug (racine/el3.loader/ctrl.dev × 3 mem_types) | tout refusé/tout-FF - **le baseline du bloc** (rien de sauvé) |

**Findings clés :**
1. **Première lecture d'octets non-FF à un PA candidat numérique ×16** - le host PA
   `0x800000000` a renvoyé 64 Kio (4 Kio de zéros + 60 Kio de haute entropie). Ça confirme
   que le host PA candidat est lisible ; ça ne prouve pas qu'il aliasse G6/LMA
   `0x80000000`, n'identifie pas les octets comme du firmware, ni ne prouve un
   chiffrement. Le résultat 0-prologue n'est qu'un scan de pattern, pas un classificateur
   de code complet.
2. **La tête de section `.text.el3.loader` de la réf 1.00 = l'image des tables stage-1
   MMU du loader lui-même** (descripteurs → `0x88001000..0x88005000`, blocks →
   `0x80000000`/`0xc0000000`) - racine, sous-tables et block firmware liés en une
   seule structure livrée. La section n'est PAS le code du loader (0 prologues en tête).
3. **Le levier exige l'enum mem_type :** les trois types testés n'atteignent pas
   l'MMIO. La liste des types valides = dans les handlers `deci5s_sdbgp_context`
   symbolisés de la 1.00 - prochain décodage offline, puis mmu1 (save → modifier une
   entrée de routage via le chemin sanctionné → relancer les Parts 2/5 → mesurer le
   delta → restore).
4. **Le baseline SRAM a bougé :** ancienne vs nouvelle capture = 3386×64B blocs
   diffèrent (~217 Ko, 9 plages de pages `0x016000..0x0c0000` - les régions de données
   live ; régions de code stables). NOTE : une session parallèle (Claude) peut avoir
   modifié l'état console entre les captures - les tests doivent être sérialisés pour
   des baselines propres.

**Fichiers :** `E:\Download\Nouveau dossier\Nueva carpeta\` - a53-mmu0-el3loader_x16.bin,
a53-mmu0-reset.bin, a53-mmu0-sram-full.bin (+ a53-span-884.bin d'avant).

**Docs mis à jour :** golden reference (ligne alias x16 + update hardware STRIKE 4),
plan de déverrouillage MMU (mise à jour de statut section 5), campaign state, ce log.

## 9. Artefacts

- `workbench/hw-capture/a53-sram-full.bin` - 768 Ko SRAM, 2 unités, cross-validées
- `workbench/hw-capture/a53-el3-log.txt` - log de boot EL3 (×2)
- `workbench/hw-capture/a53-dump-1360.txt` - log du run MDSR/DRAM (st=0x20)
- `workbench/hw-capture/a53-syshub-tlb.bin` - 8 octets (réponse vide)
- `a53_kernel_lib/` - lib (read/msgbuf/syshub/translation/write-probe) + runners (`main.c`, `main_dram.c`, `main_full.c`)
- `a53_full_psd.elf` - payload combiné (release `full-run`, run en attente)
- `byepervisor-reborn_kenrel_hv_a53_dumper_enjoy/byepervisor-reborn/` - dumper HV scene (release `a53-dumper`)
- Projet Ghidra `secret` : labels du kernel 13.60 sauvegardés
- `docs/PS5_FPKG_CRITICAL_PATH_13.60_FR.md` - chemin critique FPKG (nœud par nœud)
