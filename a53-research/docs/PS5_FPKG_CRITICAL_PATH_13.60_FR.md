# Chemin critique FPKG PS5 — Firmware 13.60 (retail)

**Date :** 2026-11-16 (synthèse de session nocturne)
**Objectif :** installer et lancer un titre FPKG PS5 natif sur 13.60 retail.
**Portée :** la chaîne exacte, les données hardware-vérifiées de la nuit par nœud, les bloqueurs ouverts, et les prochaines actions priorisées.

---

## 1. La chaîne

```
[Fichier PKG] →1→ [Validation du package] →2→ [Montage : build/push métadonnées DevPFS]
                                                       ↓
                 ─────────────────────────────────────
[Game runtime lit] →3→ [Déchiffrement PFS : A53 XTS type 0x21 / Kraken 0x28]
                                                       ↓
                 ─────────────────────────────────────
[TMR / policy média] →4→ [Chargement & lancement SELF]
```

## 2. État nœud par nœud (toutes les données hardware-vérifiées 2026-11-15/16)

### Nœud 1 - Validation du package
- **Vérifié :** RW kernel sur 13.60 retail (jeu de patchs 4-sites, idempotent, write/read-back vérifié sur 5+ runs et 3 unités). Mode DevKit implémenté : écriture du sélecteur de type hardware (`0xffffffff81af446c` → 3, un dword, réversible).
- **Hypothèse en test :** le sélecteur DevKit-mode fait prendre au kernel les chemins d'installation de Sony même (un vrai DevKit installe des packages non-signés de par sa conception). **Non testé sur hardware** — premier check du prochain run.
- **Repli :** localiser le check FPKG retail 13.60 (la lignée d'offset 11.60 `0x36e971`) par analyse statique ; le vieux dump et le dump 13.60 sont tous deux dans le projet Ghidra.
- **Note :** la chaîne scene publique (Relapse → Byepervisor-Reborn → kstuff-lite 1.13 « fpkg » → ShadowMountPlus → Debug Package Installer) a des titres FPKG PS4 installés et lancés sur 13.60 avec les trophées (preuve vidéo publique). FPKG PS4 = résolu par la scene. **FPKG PS5 natif = ouvert** — c'est la vraie frontière.

### Nœud 2 - Montage / métadonnées DevPFS
- **Vérifié :** `devpfs_bind_packages` entièrement décompilé (`0xffffffff80855060`) ; le flux = open du vnode du package → `APR_BUILD_G6METADATA` (`0x2048bd01`, remplit le descripteur 0x80) → `DEVPFS_A53IOC_BUILDMETADATA` (`0x2080b068`, pousse vers l'A53). Helpers implémentés dans `src/main.c` (`devpfs_build_g6metadata`, `devpfs_a53ioc_buildmetadata`, `run_devpfs_stage`).
- **Vérifié :** le layout de la struct descripteur (0x80 octets, rôles des champs récupérés), et qu'un deuxième chemin de build existe (retry workspace-overlay, zero+flags=1).
- **Ouvert :** si le A53 accepte des métadonnées d'un package fake en mode devkit. Test : après le Nœud 1, lancer `run_devpfs_stage()` contre un package de test et lire le retour.

### Nœud 3 - Déchiffrement PFS (pipeline A53)
- **Vérifié sur hardware :**
  - Le chemin device mp4 est déverrouillé par nos patchs ; le transport SDBGP est entièrement caractérisé (format de packet, encoding de taille d'accès = width code 1/3/4/5/6, framing de réponse, lifecycle GET_CONF/READ/GET_MSGBUF).
  - Trois espaces de memory-types lisibles : `0x020100` (défaut), `0x020000`, `0x020200` (découverte — l'outillage connu en hardcodait un seul).
  - La fenêtre SRAM `[0, 0xC0000)` se lit entièrement ; l'image complète de 768 Ko est capturée deux fois sur deux unités et cross-validée (121/192 blocs 4K identiques octet à octet ; le diff sépare proprement le code firmware déterministe de l'état boot-variable).
  - Le log de boot EL3 capturé sur deux unités (36 Ko en fresh-boot = matche la référence ; 87 Ko sur une unité usée). Il contient les tables de layout propres du A53 : segment map, page maps EL3, plage de protection TMR (`0x0 + 0x5f0000`), adresse de chargement de `a53.elf` (G6 `0x88100000`, 0x171140), MM_MDSR/IO_MDSR (`0x88700000`/`0x88780000`), buffer de commandes IOMMU (PA `0x1c8f0000`, 0x2000), mapper page-table IOMA (`0x54000000`), DRAM privée (PA `0x1c00000`, 4 Mo).
  - Le helper de déchiffrement `a53io_decrypt_run()` est implémenté (acquire XTS → submit → wait → release en deux étapes) contre des fonctions internes au kernel (`0xffffffff8089ac30` et al.) — non testé en attente des Nœuds 1/2.
- **Ouvert :** les clés. Le PFS d'un package PS5 fake doit être déchiffrable par le pipeline A53. Où vivent les clés de titres (keystore A53 / champs du nœud PFS à `+0x474`) et quelles clés un système patché accepte pour un package re-chiffré — c'est l'inconnue spécifique au PS5-FPKG.
- **Résultats négatifs (scopés aux chemins testés) :** SDBGP ne peut pas lire au-delà de la fenêtre SRAM dans les runs de production testés ; GET_SYSHUB_TLB a renvoyé vide et ADDRESS_TRANSLATION n'a pas répondu. Le dmap x86 a des PTE identity bas présents pour `0x88100000`/`0x88400000`, mais les lectures ont renvoyé `0xFF`. Le PA haut candidat `0x800000000` a renvoyé des octets mélangés, sans preuve qu'il aliasse A53 G6/LMA `0x80000000`. Les preuves testées n'établissent donc pas d'alias A53 utilisable ni n'identifient la couche responsable du contenu renvoyé.

### Nœud 4b - L'architecture du mapper (mappée statiquement 2026-11-16)

Le mapper A53MM est un **IOMMU dont le jeu de commandes = des écritures PTE à travers un anneau en mémoire host** :

- **État par-process** (depuis `a53mm_give_direct_mem_to_mapper`, `0xffffffff80a196b0`) : bitmap d'allocation à `proc+0x3130` (`FUN_ffffffff80a19a10` marque les granules 2 Mo utilisés), contexte mapper à `proc+0xa560` (restauré au context swap via `FUN_ffffffff80ec6090`).
- **Résolution host VA→PA** : `FUN_ffffffff805d4c80(vmspace, 0, 0, pid, va, len, align, 0, &offset)` renvoie l'**offset physique** aligné 2 Mo des pages host pinnées — l'offset mapper remis au A53 = un offset *physique* de RAM host.
- **Format de commande** (construit dans `give_direct_mem`, ajouté par l'input-ring append `FUN_ffffffff80d95a20` dans l'anneau à `ir+0x20`, curseur `ir+0x36`, wrap-aware ; nibble de longueur aux bits 8-11 du dword de commande) :
  - `dword[0]` = une PTE de style x86 : `0x1d1 | phys` — present, **page 2 Mo (bit PS)**, accessed, global ; le bit W dépend de l'argument ioctl `mode` (mode 0 = read-only → le A53 voit la mémoire host accordée en lecture seule sauf mode 1).
  - `dword[1]` = packé `(phys >> 21 & 0x3fff) | (champs len) | (mode << 28)`.
- **Soumission** : l'anneau est flushé et l'IOMMU du A53 consomme les commandes depuis le buffer de commandes en mémoire host (PA `0x1c8f0000`, 0x2000, selon les mm4p boot params du log EL3). `a53mm_restore_context_locked` utilise le même chemin de soumission (`FUN_ffffffff80d95890`) pour la restauration de contexte complet.
- **Les page tables du mapper vivent dans l'espace IOMA** (`0x54000000` selon le log EL3) — atteignables par l'IOMMU du A53, pas host-mappées.

**Implication pour la question DRAM :** l'ISA de commandes est en forme de PTE, ce qui veut dire que le côté x86 *programme des traductions*. Si l'IOMMU accepte des PTE pour des granules hors des pages host accordées — c.-à-d. si rien ne valide la cible physique — une commande d'anneau fabriquée pourrait mapper une fenêtre d'espace d'adressage A53 sur de la mémoire physique *arbitraire*, y compris les pages derrière `a53.elf` (G6 `0x88100000`). Cette question de validation = la prochaine cible statique : le consommateur de commandes IOMMU côté A53 vit dans `a53.elf` (inatteignable), mais les points d'entrée côté x86 (`a53mm_call_indirect_buffer`, `0xffffffff80a19aa0`, pour `0xC030AC03`) acceptent des buffers de commandes façonnés par l'appelant — le test en boucle fermée soumettrait un mapping fabriqué via l'ioctl légitime et lirait en retour à travers lui.

### Nœud 4 - TMR / policy DVM-SDP

- **Vérifié statiquement :** `sceSblMp4SetDvmSdpControl2` (`0xffffffff80e43340`) envoie une requête SysMail de 16 octets (service 2, sélecteur `0x19`) avec une valeur de contrôle dérivée du contexte MP4 : `control = v | v<<20 | v<<40` où `v = *(int*)(softc+0x4b8)*8 + 4` — c.-à-d. un champ policy 20-bit répliqué en trois slots (trois engines : MM/IO/SHARED, matchant le layout du fixed-code). Deux call sites dans l'init/reset MP4 (`0xffffffff80e3446a`, `0xffffffff80e353a2`).
- **Vérifié statiquement (l'origine — 2026-11-16) :** `softc+0x4b8` = **l'authid du process qui a ouvert le device**, capturée à l'open du device (chemin `mp4_device_open`, `FUN_ffffffff8073f8f0` → `FUN_ffffffff80e476d0` : `softc->0x4b8 = *(int*)(ucred+0xbc)` ; une fonction sœur `FUN_ffffffff80e47730` la clone avec les flags du dev-type à `softc+0x580`). Le contrôle DVM/SDP = donc une **fonction déterministe de l'authid de l'ouvreur** : avec le `SYSCORE_AUTH_ID` du payload (`0x4800000000000007`), `v = 0x7*8+4 = 0x3c`.
- **Intel testeur :** *« le problème c'était TMR seulement »* — dans le contexte d'installation de game. TMR = le bloqueur suspecté des lectures média Nœuds 3/4.
- **Le levier :** la policy TMR/DVM-SDP suit l'authid de l'ouvreur. Le payload ouvre déjà le device sous un authid swappé (`auth_scope`) ; une sonde qui ouvre le device sous un authid *différent* (candidats authid dev-kit) et relance les lectures DRAM montrerait si la policy suit. Le champ authid est signé — les candidats sont testables un par un, en boucle fermée via les sondes DRAM existantes.
- **Ouvert :** la sémantique des trois slots 20-bit répliqués (mapping des engines), quelles valeurs d'authid la policy PSP accepte, et la gestion de la réponse côté PSP. La prudence délibérée tient : dériver les valeurs de la même math, jamais deviner.

### Nœud 5 - Chargement & lancement SELF
- **Entièrement ouvert.** Lancer du code de game non-signé comme game sur 13.60 retail = la pièce non résolue de toute la scene. Le mode DevKit = la première hypothèse à tester (les DevKits chargent nativement des dev-SELFs).

## 3. La branche PC (objectif séparé, mêmes fondations)

- **Dump déchiffré en jours, pas en années — deux routes :**
  - Route A (clés) : extraire les clés de titres du keystore A53 (exige la chaîne de recherche mémoire — mapper/write).
  - **Route B (sans clés) : la console déchiffre pour nous.** Hook `ppfs_a53io_decrypt_test` (`0xffffffff80da3be0`, le buffer de la sortie déchiffrée qui passe) avec le RW kernel ; drainer les buffers déchiffrés à travers le transport validé pendant que le système lit le game normalement. Un hook + une boucle de dump, construits sur la stack vérifiée de la nuit.
- L'émulation PS5 sur PC existe (les émulateurs communautaires font déjà tourner des titres) ; un dump déchiffré = le contenu dont ils ont besoin.

## 4. Prochaines actions priorisées

1. **Lancer le test DevKit-mode** (l'écriture sélecteur=3 est dans le payload courant) → puis tenter une vraie installation de package en mode devkit. Chaque mode d'échec mappe une couche de policy.
2. **Relancer la sonde d'écriture en boucle fermée** (parser corrigé pour accepter le résultat `status=0` ; le read-back décide). Une écriture SRAM confirmée ouvre le chemin de patch côté A53 (page tables EL3 aux coordonnées connues).
3. **Statique : résoudre le champ `softc+0x4b8`** (écrivains, sémantique) → détermine les valeurs de contrôle DVM/SDP → le levier TMR, avec la confirmation du testeur que TMR = le bloqueur.
4. **Statique : localiser le check FPKG retail 13.60** (le pendant 11.60 `0x36e971`) comme repli si le mode devkit ne couvre pas la validation de package.
5. **Design du hook Route B** (capture des lectures déchiffrées) — prêt à implémenter dès que les Nœuds 1-3 sont prouvés sur un vrai package.

## 5. Index des artefacts

- `a53-sram-full.bin` (768 Ko, deux unités, cross-validée) — l'image SRAM A53
- `a53-el3-log.txt` (×2 unités) — la memory map propre du A53
- `a53-el3-region.bin`, `a53-probe-*.bin` — captures de régions
- `liba53kernel.a` — lib read/msgbuf/syshub/translation/write-probe
- `a53_full_psd.elf` — payload combiné (patchs + mode devkit + dumps + sondes)
- `src/patch_engine.h` — moteur de patch vérifié (idempotent, context-aware)
- Projet Ghidra `secret` / `kernel_13.60.elf` — tous les labels sauvegardés
