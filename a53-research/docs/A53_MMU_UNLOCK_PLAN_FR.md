# EXTRACTION DU FIRMWARE A53 — PLAN DE DÉVERROUILLAGE MMU
**Date :** 2026-11-17 · **FW :** 13.60 retail · **Propriétaire :** Senior · **Statut : proposé, à gates ; preuves de traduction encore incomplètes**

---

## 0. LES DÉCOUVERTES QUI FONT CE PLAN (vérifiées sur la réf 1.00 symbolisée)

### 0.1 La capture SRAM n'est PAS le firmware complet
`a53-sram-full.bin` = la fenêtre SDBGP `PA_TO_EL3` `[0, 0xC0000)` (768 Ko).
Le désassemblage n'y trouve que **2 MSR/MRS** (contre **489** dans le vrai firmware)
et un en-tête de données (magic `0xfedcba98` @ +0x28). C'est le **stub de reset +
données résidentes + spec table des commandes** (`[0,0x28000)`), PAS le firmware
exécutable principal.

### 0.2 Où vit le vrai firmware (carte des sections de a53_0100.elf)
| Section | VMA (exécution) | LMA (chargement/physique) |
|---|---|---|
| `.reset.text` | 0x0 | 0x100000 |
| `.text.el3.loader` | 0x100000 | **0x80000000** |
| `.text.controller.dev` | 0x6000000 | **0x80200000** |
| `.text.mm` / `.text.io` | 0x4c00000 / 0x4e0c000 | (code des contrôleurs) |

Le firmware principal est chargé depuis la **DRAM G6 `0x80000000` / `0x80200000`**.

### 0.3 Candidat MMU d'exécution du FW 01.00 — non confirmé sur 13.60
```
0x2174: bl  el3_sram_boot        (VMA 0x6069430)
0x2194: mov x1, #0x88000000      ← RACINE DES PAGE TABLES
0x2198: msr ttbr0_el3, x1        ← TTBR0_EL3 = 0x88000000
0x21a0: msr mair_el3, x0
0x21a8: msr tcr_el3, x0          (valeur chargée depuis le littéral @0x22c0)
0x21c4: msr sctlr_el3, x0        ← 0x100F : MMU + caches I/D ON
```
Pour la **référence 01.00 uniquement**, la séquence de reset met TTBR0_EL3 à
`0x88000000`. La sonde SRAM `a53_mmu0` sur 13.60 n'a PAS trouvé le même encoding
de reset à ces offsets, donc la racine active de 13.60 reste inconnue.

### 0.4 LE BLOC, précisément
Les candidats de référence `0x88000000`, `0x80000000` et `0x80200000` renvoient
tout `0xFF` en sondes x86 directes bas-PA. Un candidat numérique ×16 au host PA
haut `0x800000000` a renvoyé des octets mélangés ; sa relation avec la mémoire
A53 de 13.60 est inconnue. Ne pas appeler ces observations « une fenêtre G6
confirmée » ou « une racine identifiée ».

### 0.5 Deux jeux de tables DIFFÉRENTS — ne pas les confondre
- **Tables mapper/pont** @ PA `0x54000000` (le pool « pagetable » écrivable, 356 vraies
  pages de PT) : mappent la mémoire HOST dans le A53 (`give_dmem`), cible dominante
  `0x80100000000`. LISIBLES/ÉCRIVABLES depuis le x86 AUJOURD'HUI.
- **Racine MMU d'exécution du A53** @ PA `0x88000000` : le VMA→PA propre du A53.
  Dans la G6 bloquée.

**Le levier de déverrouillage = le routage Syshub/IOMMU** qui gate la G6 depuis le
x86 — soit les tables mapper écrivables, soit les registres Syshub TLB @ `0x03230000`
(62 entrées, décodés de `syshub_tlb_get`), écrivables via secure-mail SetTlbs
(sélecteur 0x16).

---

## 1. OBJECTIF

Extraire le firmware A53 complet = le code G6-DRAM à `0x80000000` (el3.loader) et
`0x80200000` (controller.dev), plus la racine MMU d'exécution `0x88000000`.
Ces adresses lisent `0xFF` depuis le x86 aujourd'hui. Déverrouiller = rendre la G6
lisible (routage Syshub/IOMMU), puis dumper. Le stub de reset SRAM est déjà capturé.

---

## 2. PHASES (chacune avec un gate go/no-go)

### PHASE 0 — Décodage offline du chemin boot/MMU (ZÉRO risque console)
Sur `a53_0100.elf` (symbolisée) + `a53-sram-full.bin` :
- Décoder `el3_sram_boot` (VMA 0x6069430) : ce qu'il copie où, et comment la G6 est montée.
- Lire le littéral TCR_EL3 (@0x22c0) → granule + largeur VA → comment marcher la racine 0x88000000.
- Décoder la setup du routage Syshub/IOMMU : quel registre/table gate la G6 depuis le x86,
  et le chemin d'écriture sanctionné (SetTlbs sélecteur 0x16 / anneau PTE mapper).
- **GATE 0 :** on sait nommer (a) le registre/table exact qui gate la G6, (b) son chemin
  d'écriture, (c) les extents PA du firmware à dumper. Si aucun levier écrivable n'existe →
  stop, rapport.

### PHASE 1 — Offline : confirmer que la cible est vraiment bloquée & localiser le levier
- Re-confirmer que G6 `0x88000000`/`0x80000000` lit 0xFF depuis le x86 (mesures existantes).
- Depuis le pool mapper écrivable + le layout Syshub TLB, identifier l'entrée/registre qui
  routerait la G6 vers une fenêtre lisible par l'host.
- **GATE 1 :** un triple concret {levier, valeur-à-écrire, effet-attendu}. Si le seul
  levier = un registre non-écrivable → le plan a besoin du chemin secure-mail (aide Plan C).

### PHASE 2 — Canari (console, RÉVERSIBLE, une seule entrée/registre)
Payload `a53_mmu1` :
1. Sauvegarder l'entrée Syshub TLB / PTE mapper / valeur de registre originale (fichier de backup).
2. Écrire UNE modification qui route un petit sous-bloc G6 connu vers un alias lisible par l'host.
3. Lire ce sous-bloc depuis le x86 via le dmap : le 0xFF est-il devenu de vrais octets ?
4. Restaurer l'original immédiatement ; vérifier le revert.
- **GATE 2 :** le x86 lit de vrais octets G6 via le routage modifié. Si toujours 0xFF →
  le gate est ailleurs (re-décoder, NE PAS escalader). Timing de flush TLB confirmé ici.
- **Sécurité :** une entrée, sauvegardée, restaurée ; reboot disponible ; aucune écriture flash.

### PHASE 3 — Le déverrouillage + dump du firmware (console, seulement si GATE 2 passé)
Payload `a53_mmu2` :
- Étendre le routage aux extents complets du firmware (0x80000000 el3.loader taille 0x14c60 ;
  0x80200000 controller.dev taille 0x699c0 ; racine 0x88000000).
- Lectures dmap par chunks, walk-gatées, tailles exactes (MCE-safe) ; sauvegarde par région.
- Restaurer toutes les entrées/registres modifiés ; vérifier le revert.
- **GATE 3 :** dump du firmware propre + tout le routage restauré.

---

## 3. RÈGLES DURES (verrouillées)

1. **Offline avant console.** Les phases 0-1 ne coûtent rien et peuvent rendre 2-3 inutiles.
2. **Une modification à la fois.** Canari = un seul PTE, sauvegardé, restauré.
3. **Réversibilité partout.** Sauvegarder les originaux ; vérifier le revert ; le reboot = le reset.
4. **Sécurité MCE.** Walk-gate chaque chunk ; tailles exactes ; jamais lire des trous PA non vérifiés.
5. **Pas d'escalade sur un gate raté.** Si le canari échoue, re-décoder — ne pas pousser.
6. Un payload par cycle, numéroté, expédié en zip AVEC les sources.

---

## 4. INCONNUES HONNÊTES

- Quel registre Syshub / entrée mapper exact gate la G6 depuis le x86 ? (Phases 0-1.)
- Ce levier est-il écrivable avec nos primitives actuelles, ou seulement via secure-mail ? (Gate 1.)
- Le A53 valide-t-il ses tables de routage ? (Le canari le révèle gratuitement.)
- Timing de flush TLB/routage — quand une modification prend-elle effet ? (Le canari confirme.)
- Le FW 13.60 peut différer de la réf 1.00 : la racine PA / les LMA firmware doivent être
  re-confirmés sur 13.60 (le code de reset est comparable octet à octet ; vérifier avant d'écrire).

**Si les phases 0-1 montrent qu'aucun levier écrivable n'existe pour le gate G6, on ne
devine-écrit PAS. On rapporte et on passe par le chemin secure-mail / give_dmem (Plan C).**

---

## 5. RÉSULTATS STRIKE 4 (a53_mmu0, 2026-11-17, testeur Axelv) — mise à jour de statut

**Confirmé sur hardware (13.60) :**
- Bloc G6 : racine `0x88000000` (direct ET x16) = ALL-FF ; el3.loader direct `0x80000000` = ALL-FF ;
  ctrl.dev direct `0x80200000` = ALL-FF → **toutes les vues G6 directes bloquées.**
- **Vue x16 de el3.loader `0x800000000` = LIVE** (64 Ko : 4 Ko de zéros + 60 Ko high-entropy,
  0 prologues) → l'alias x16 est réel et lisible, mais les octets ne sont **pas du code en
  clair** — candidat chiffré-at-rest (cohérent avec l'analyse d'entropie : les blobs DRAM G6
  sont chiffrés classe-AES ou scrubbed pour le chemin x86). ctrl.dev x16 `0x802000000` = ALL-00.
- **Registres Syshub TLB `0x03230000` : refusés sur TOUS les trois mem_types testés**
  (status 0xffffffff) → les fenêtres debug testées n'atteignent PAS l'MMIO A53. Le levier ne
  peut pas être lu avec le jeu de mem_types actuel.
- SRAM 13.60 `0x2180..0x21e0` = code runtime, PAS l'encoding de reset 1.00 → **les offsets
  SRAM 1.00 ne se reportent pas sur la fenêtre SRAM 13.60** ; re-localiser le code de setup
  MMU sur 13.60 avant de s'y fier.

**Nouveau fait structurel (offline, réf 1.00) :** la tête de section `.text.el3.loader` =
l'image propre des tables stage-1 du loader : descripteurs de tables → `0x88001000..0x88005000`,
block entries → `0x80000000` (l'image firmware) et `0xc0000000`. Racine, sous-tables et
block image-firmware liés en une seule structure livrée.

**Ce que ça change dans le plan :**
1. **Le travail de levier Phases 0/1 se déplace vers l'enum mem_type :** le transport debug a
   PLUS de mem_types que les trois testés — la liste des types valides vit dans les handlers
   `deci5s_sdbgp_context` symbolisés de la 1.00 (décoder → menu complet des fenêtres →
   trouver le type qui atteint `0x03230000` et la DRAM G6). C'est l'étape concrète
   d'identification du levier.
2. **Phases 2/3 redéfinies :** lire l'état du routage exige le bon mem_type ; la modification
   (canari) cible ensuite le Syshub TLB via son chemin d'écriture sanctionné (secure-mail
   SetTlbs sélecteur 0x16 / anneau PTE mapper), PAS une écriture dmap vers la racine
   (racine = ALL-FF, non écrivable depuis le x86).
3. **Le chemin du firmware en clair :** la fenêtre x16 donne du chiffré. Si le maître debug
   route à travers le contrôleur mémoire propre du A53, une lecture debug réussie de la
   DRAM G6 (après déverrouillage du routage) renvoie du CLAIR — c'est l'objectif
   dump-via-debug. Le baseline Part-5 de mmu0 (tout refusé) = le « avant » ; le strike de
   modification relance la Part 4/5 et mesure le delta.
4. **Coordonner les sessions :** le baseline SRAM a bougé entre les captures (3386×64B
   blocs, ~217 Ko, 9 plages de pages 0x016000..0x0c0000 — régions data vivantes ; régions
   code stables). Si une session parallèle (Claude) modifie l'état de la console, les tests
   doivent être sérialisés — un baseline contaminé invalide la mesure du delta.

**Prochaine action offline :** décoder l'enum mem_type depuis les handlers `deci5s_sdbgp_context_*`
de la 1.00 (symbolisés) → le menu complet des fenêtres debug → identifier quel type atteint
l'MMIO A53 et la DRAM G6. Puis builder mmu1 : save → modifier UNE entrée de routage via le
chemin sanctionné → relancer le dump mmu0 (Parts 2/5) → mesurer le delta → restaurer.
