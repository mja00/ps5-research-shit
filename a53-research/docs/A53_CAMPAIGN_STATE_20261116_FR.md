# CAMPAGNE A53 — ÉTAT DES LIEUX
**Date :** 2026-11-17 · **Firmware :** 13.60 retail · **Statut : mi-campagne ; les affirmations de memory-map en revue de preuves**

---

## 1. OBJECTIF

Lire le monde du coprocesseur A53 sur PS5 retail FW 13.60 — son firmware, sa mémoire,
sa configuration — et comprendre pourquoi le chemin x86→A53 est bloqué. Puis utiliser
cette compréhension pour atteindre le pont partagé (mapper) en vue de l'objectif final FPKG.

---

## 2. CE QU'ON DÉTIENT (matériel capturé)

| Matériel | Taille | Source | État |
|---|---|---|---|
| **Capture SRAM A53** | 768 Ko | a53-sram-full.bin (hw-capture) | **1338 fonctions ARM64 prêtes au décodage** — le CODE du firmware A53, en clair |
| **Dump DRAM A53 (son monde)** | 238 Mo | run a53_pt1 (`/data/a53-pt-*.bin`) | pagetable (64 Mo) + pagetable2nd (192 Mo) + rings + mmprivate + iommummio + mmdriverparam + mmtrctail |
| **a53mm_context (live)** | 2 464 o | run a53_open1 | L'état global du driver x86, lu au runtime |
| **Captures « text » DRAM des contrôleurs** | ~536 Ko | run a53_firmware_6 | Tables structurées de records d'allocation ; pas des instructions de contrôleur. Leur relation de backing avec les plages VA DRAM du A53 n'est pas résolue. |
| **Outils chaîne PUP** | - | pup-decrypt + pup-unpacker | Prêts pour l'étude de la chaîne de boot |
| **Kernel 13.60 + Ghidra** | 45 Mo | Dump-Kernel-13.60/kernel_13.60.elf | Complètement indexé, liste d'offsets RT-vérifiée |

---

## 3. CE QU'ON A DÉCODÉ (côté kernel, FW 13.60)

### 3.1 Le driver a53mm (compilé DANS le kernel)
- **a53mm_context** @ image+`0x3A88318` (VA `0xffffffff83c88318`), 0x9a0 octets :
  - `+0x028` mutex d'état · `+0x118` machine à états (0=DORMANT, valeur live **2**) ·
  - `+0x320` current_owner (int, -1 = libre) · `+0x790` verrou single-open ·
  - `+0x850` flag « opened »
- **Records d'allocation** (nom/PA/taille/KVA) dans le contexte — lus sur le hardware :
  `pagetable` PA 0x54000000 64 Mo · `pagetable_2nd` PA 0x58000000 192 Mo ·
  `rings` PA 0x7f800000 · `MMPrivate` PA 0x06800000 · `MMDriverParam` PA 0x47f200000 ·
  `iommummio` PA 0xfdd88000 · `admincmdbuf` PA 0x0a200000 · `MMTrcTail` PA 0x0ba00000 ·
  `iommurb` PA 0x8a3420000 · `sdma0` PA 0x027f8000/0x64844000
- **Opens des devices :** les cdevsw de `a53mm` et `a53mmsys` ont `d_open = NULL` et un
  stub `d_fdopen` qui **rend 0 inconditionnellement**. L'EBUSY sur `/dev/a53mm` vient de
  la couche policy AU-DESSUS du driver (`mp4_device_open` : check credential → EPERM,
  capability 0x7d → EPERM, flag single-open → busy). Pas du driver.

### 3.2 Les commandes mapper (décodées)
- **`a53mm_give_direct_mem_to_mapper`** @ VA `0xffffffff80a196b0` — args
  `(pid, va, len, align, mode, out)` ; pinn les pages host, construit une PTE
  `{0x1d1|flags, mode<<28 | len<<7 | offset>>21}`, soumet à l'**anneau PTE**
  (contexte+`0x440`), puis secure-mail **"AmmGiveDmem" (code 0x51)**.
- **Ioctl 0xC030AC02 sur /dev/a53mm** mappe une plage VA host dans le mapper A53 —
  « the host retains its VA and can access the same bytes directly ».
- **Dispatch ioctl a53mmsys** (s'ouvre bien) : `0xC004B50C` lit current_owner,
  `0xC010B504` a53mm_unmap_shared_memory, `0xC018B507` liste les records contrôleurs
  (entrées de 0x28 octets depuis MMPrivate), `0xC018B508` traduction PA A53↔host
  (`m_gameBudgetPA_2M << 21 <= pa <= +num2MiBPaPages<<21`).

### 3.3 Primitives vérifiées
- `kernel_copyout` (dmap) marche sur toute RAM que le kernel mappe — 238 Mo prouvés.
- 4 patch sites RT-vérifiés (famille validator mp4), check d'auto-revert dans chaque payload.
- `resolve_kernel_base` marche sous KASLR (delta d'image mesuré par boot).

---

## 4. CE QU'ON A DÉCODÉ (côté A53)

### 4.1 Capture SRAM et la référence 1.00
La capture SRAM de 768 Kio = l'image SRAM 13.60 disponible, pas l'image firmware A53
complète. L'ELF FW 1.00 symbolisé est utile pour les noms et le comportement, mais ses
adresses/layout ne se transfèrent pas par un offset fixe. Le scan cross-image initial
n'a trouvé que trois matches exacts de fonctions entières ; les correspondances
sémantiques doivent être rapportées séparément des matches exacts.

### 4.2 Allocations de page-tables capturées — racine active non résolue
- 356 vraies pages de PT trouvées dans le pool « pagetable » (le reste = poison `0x12` +
  blobs privés high-entropy).
- **29 584 entrées valides / 1 871 PA cibles uniques.** Plages dominantes :
  - `0x80100000000` (21 915 entrées) — l'espace I/O du A53
  - `0x00000000-0x00ffffff` (1 854) — mémoire basse incl. la région EL3
  - `0x200000000` (1 246), `0x100000000` (591)
  - `0xff00000000`/`0xfd00000000` (599) — MMIO hauts
  - `0x61/0x63/0x6f000000` (216) — régions privées jamais sondées
- Ce sont des pages d'allocations nommées `pagetable`/`pagetable2nd` ; le dump contient
  des pages PTE-like, poison, zéro et high-entropy. Leur association avec la racine
  stage-1 CPU active du A53 ou un root mapper live spécifique n'est pas établie. Ne pas
  traiter le nom d'allocation ou les valeurs PTE-like comme la preuve qu'elles contrôlent
  la MMU d'exécution du A53.
- Présence dans les page-tables x86, une lecture réussie, et une adresse = un mapping
  A53 actif sont trois affirmations séparées. Voir les walks dmap mesurés et les valeurs
  de lecture dans `DMAP_FINDINGS_REPORT_EN.md` et le ledger des domaines d'adresses.

### 4.3 Résultats négatifs (honnêtes)
- **Aucun schedule de clé AES-128/256 nulle part** — SRAM (768 Ko) et les 238 Mo de DRAM
  scannés (outil keyfind, les deux tailles de clé, vérification complète du schedule).
  Ceci établit qu'aucun schedule correspondant n'existe dans les captures scannées ; la
  localisation des clés et l'état transitoire des registres restent non résolus.
- Régions high-entropy : histogramme d'octets quasi-uniforme (max ~1,3× la moyenne),
  aucune répétition de bloc 16 octets → cohérent avec du chiffrement fort ou un
  keystream par bloc, PAS un XOR à clé courte, PAS un pool de clés en clair.
- mmdriverparam (320 Ko) est high-entropy depuis l'octet 0 ; l'identité du contenu est
  non résolue. Chiffrement, compression suivie de chiffrement, remplissage aléatoire et
  d'autres interprétations ne sont pas distinguées par les preuves actuelles.

---

## 5. POURQUOI LE PONT EST LA CLÉ

Le modèle actuel a plusieurs couches distinctes d'adresses et de contrôle d'accès. Les
captures établissent que certaines allocations host sont lisibles depuis le x86 ; elles
n'établissent pas encore une chaîne complète mapper/IOMA/G6/host-PA ni ne prouvent que
les captures DRAM des contrôleurs correspondent aux plages d'exécution A53.

- Le x86 peut lire certaines allocations host, mais cela seul ne les identifie pas comme
  de la DRAM privée A53 ou des tables mapper actives.
- La racine mapper active, son domaine d'adresses, et sa relation avec les allocations
  de page-tables capturées restent à démontrer.
- Le chemin sanctionné d'entrée : ioctl 0xC030AC02 (a53mm) ou appeler
  `a53mm_give_direct_mem_to_mapper` directement dans le kernel (pas de gate open/owner
  nécessaire — le dispatch n'est qu'un emballage).

---

## 6. LES PLANS

### Plan A — identifier les tables de traduction pertinentes (priorité offline)
Les allocations `pagetable` capturées contiennent des pages candidats PTE-like, mais leur
propriété et leur racine active sont inconnues. Identifier le jeu de tables, le domaine
d'adresses, et le chemin de mise à jour/invalidation avant de proposer toute écriture ou remap.

```
Étape 1 (offline) : trouver les écrivains TTBR de 13.60 et prouver la propriété
                    racine/table active depuis les références code et les octets capturés
Étape 2 : dériver les chemins réels G6/host-PA et mapper-IOMA depuis le code et les données
Étape 3 : seulement après ces faits et un chemin réversible supporté établis,
          examiner si un canari hardware est justifié
```
Risques gérés : caching TLB (fenêtres de flush = moments suspend/resume, décodés) ; le
comportement d'intégrité et le caching TLB doivent être établis depuis le code avant tout
remap live. Un canari n'est pas présumé sûr ou réversible ; prouver d'abord un chemin de restauration.

### Plan B — Oracle de clé
Keyfind négatif → aucun schedule AES étendu correspondant trouvé dans les captures
scannées ; ça ne montre pas où sont stockées les clés. Un chemin crypto-oracle via la
mailbox est une hypothèse séparée et reste secondaire à la résolution de la carte.

### Plan C — Injection give_dmem
Appeler `a53mm_give_direct_mem_to_mapper` directement dans le kernel (l'« injection de
code qu'on sait appeler »). Complètement décodé, constructible à la demande. Le raccourci
vers le pont contournant entièrement le gate open a53mm.

---

## 7. LEÇONS VERROUILLÉES (ne pas ré-apprendre)

1. Lectures dmap : walk-gate chaque chunk (MCE = machine check sur les trous), tailles exactes seulement.
2. Un payload par cycle, numéroté ; le testeur prend le numéro le plus haut ; expédié en zip AVEC les sources.
3. Lectures à froid > attrapes live. Pas de payload dépendant du timing.
4. Reboot complet après tout payload en erreur de ressource (les fuites fd persistent dans le boot).
5. Payloads publics = 100% toolchain non-officielle (`-UseSonyClang` = privé seulement).
6. sdbgp comme *bug* est mort au 12.40 — mais comme *service consommé* il existe toujours ;
   le gate est la policy en amont, que les Plans A/C contournent.
7. Docs en anglais, dans `/docs/`. Les offsets kernel vivent dans `src/kernel_offsets_1360.h`
   (valeurs RT-vérifiées seulement — le vieux cluster ST était décalé de 32 Mo, corrigé le 2026-11-16).

---

## 8. AGENDA DE LA PROCHAINE SESSION

1. Auditer le code 13.60 et les tables capturées pour identifier la racine active et le propriétaire des tables.
2. Résoudre les lectures candidates de host-PA hauts et la relation G6↔host-PA.
3. Garder toute idée d'écriture/canari à gate tant que la traduction et le chemin de restauration ne sont pas prouvés.
4. Traiter l'oracle crypto et les findings de sécurité comme des hypothèses séparées en attente de leur propre revue de preuves.

---

## 9. UPDATE STRIKE 4 (a53_mmu0, hardware 2026-11-17)

Run de reco lecture seule (testeur Axelv). Détails complets : `A53_MMU_UNLOCK_PLAN_FR.md §5`
et `TEST_LOG_13.60_FR.md §S6`.

**Le headline :** un run hardware lecture seule a renvoyé des octets non-FF au host PA
candidat `0x800000000` (×16 numérique de la LMA de référence `0x80000000`), tandis que le
PA candidat direct renvoyait tout FF. Ceci confirme que le host PA candidat est lisible ;
ça ne prouve **pas** un alias A53 ni un chiffrement. Les vues sœurs (racine `0x88000000`
les deux vues, vues directes) = ALL-FF ; MMIO Syshub refusé sur tous les mem_types testés ;
les offsets SRAM 1.00 ne se reportent pas sur 13.60.

**Nouvelle couche de référence (docs de la session nocturne) :**
- `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` — le modèle de domaines d'adresses
  (x86 PA / dmap / A53 G6 / A53 VA / mapper IOMA) + table de force des preuves
- `A53_KERNEL_INTERFACE_MAP_EN.md` — le catalogue complet de l'interface kernel↔A53
  (transport SDBGP, mapper a53mm, Syshub/secure-mail, TMR, AUTHID, doorbell ZCN BAR2)
- `A53_SECURITY_FINDINGS_EN.md` — des findings de recherche nécessitant une revue au
  niveau des preuves avant de traiter toute étiquette de sévérité/exploitabilité comme établie
- `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` — aucun schedule de clé AES trouvé ;
  les identités des régions high-entropy et leurs transformations restent non résolues

**Prochaines actions révisées :**
1. Offline : décoder l'enum mem_type depuis les handlers `deci5s_sdbgp_context` de la 1.00
   → le menu complet des fenêtres debug → le type qui atteint l'MMIO A53 (`0x03230000`)
   et la DRAM G6 (le levier).
2. Builder `a53_mmu1` = save → modifier UNE entrée de routage (chemin sanctionné) → relancer
   le dump mmu0 (Parts 2/5) → mesurer le delta → restore. L'objectif dump-via-debug.
3. Évaluer le finding S-15 (ZCN PASID bypass) comme le chemin parallèle clés/flash.
4. Sérialiser les sessions de test (le baseline SRAM a bougé entre les captures ; une session
   parallèle peut avoir modifié l'état de la console).
