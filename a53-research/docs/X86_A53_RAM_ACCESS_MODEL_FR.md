# Le modèle d'accès RAM x86 ↔ A53 — document de vision complet

**Date :** 2026-11-17 (mis à jour avec le dmap mesuré et les preuves de PA candidats)
**Question :** qu'est-ce qui bloque EXACTEMENT le x86 de lire la DRAM du A53 sur 13.60 retail, et peut-on le désactiver ?
**Statut :** modèle + faits mesurés + expériences décisives classées. Rien ici n'est spéculation sauf si marqué `[H]` (hypothèse).

---

## 1. Le cadrage de l'utilisateur (l'axiome de travail)

- La MMU propre du A53 gouverne les accès **A53 → RAM**. Elle ne peut pas gouverner les accès **x86 → RAM**.
- Donc le bloc x86→DRAM-A53 vit du côté **x86** (ou dans une couche entre les cœurs x86 et la DRAM que le firmware x86 configure).
- Si le côté x86 le configure, **on peut le défaire** — on a le R/W kernel.
- Pourquoi n'a-t-il pas été défait avant ? Parce que l'**hyperviseur** était en travers (la modification du kernel n'était pas possible). Le bloc peut vivre dans l'**hyperviseur lui-même**.
- Objectif : une image à 100% de ce chemin. Ne pas avancer sur les autres fronts tant qu'on ne l'a pas (sauf si une alternative certaine-prouvée apparaît).

## 2. Les quatre couches du chemin (cœurs x86 → octets DRAM A53)

```
cœur x86
  → L1 : page tables MMU x86 (le dmap du kernel + kernel_copyout)
       → L2 : hyperviseur Sony / EPT (frontière VMMCALL)          [existence : prouvée ci-dessous]
            → L3 : fabric SoC / routage Syshub (côté contrôleur DRAM x86)
                 → L4 : DRAM physique — partagée avec le A53, ou séparée ?
```

### L1 - page tables MMU x86 (prouvé, partiellement)

- Le kernel a une direct map. La constante `MOV RAX, -0x80000000000`
  (= `0xfffff80000000000`) existe à `0xffffffff80c4450a`, `0xc46fe7`, `0xc4747a`
  (statique, vérifiée) — dans des clusters de code qui touchent aussi la logique `caddr1`/fixed-map.
- La base dmap runtime **a été mesurée** sur le boot capturé avec
  `pm_pml4_VA - pm_cr3` (`DMAP_FINDINGS_REPORT_EN.md`). Elle est randomisée par
  boot ; `0xfffff80000000000` n'est pas la base mesurée pour ce run.
- Mesuré à ce jour :
  - PA `0x1c000000` est mappé et `kernel_copyout()` a renvoyé des données non-nulles sur le run mesuré.
  - Les PA candidats bas `0x88100000` et `0x88400000` ont des entrées identity-map présentes, mais les lectures ont renvoyé tout `0xFF`.
  - Les tableaux bruts `physmap`/`phys_avail` = la couverture des listes allocateur/mémoire, pas le dump des page-tables x86 : le bas `0x88100000` peut être absent de ces listes tout en ayant une PTE dmap.
  - Le PA haut candidat `0x800000000` a renvoyé une lecture de 64 KiB au contenu mélangé. Ceci confirme que le host PA est lisible, pas qu'il aliasse A53 G6/LMA `0x80000000`.
- **Ce que L1 peut expliquer :** si un host PA a une PTE dmap. Une PTE présente plus une lecture réussie de tout `0xFF` n'identifie pas le device de backing ni ne prouve un alias A53.
- Les lectures tout-`0xFF` ne prouvent **pas** par elles-mêmes un bloc EPT ; les données actuelles ne localisent pas cette valeur à la MMU x86, l'hyperviseur, la fabric, ou une aperture non-peuplée.

### L2 - l'hyperviseur Sony / EPT (existence : prouvée par preuves statiques)

- Le kernel 13.60 **parle à un hyperviseur via des VMMCALLs** : le cluster hv_* —
  `hv_iommu_restore_pt_tmr`, `hv_iommu_unmap_pt_tmr` (sélecteurs 0x1e/0x1f),
  `hv_iommu_nptxo_load_area_map/unmap` (de la comparaison 11.60↔13.60↔14.10).
  VMMCALL = le kernel guest appelant une couche à plus haute privilège. **Il y a BIEN un hyperviseur sur retail** (le superviseur Sony).
- Les VMMCALLs établissent une interface à plus haute privilège, mais aucune preuve dans les sondes de memory-map actuelles n'attribue spécifiquement les résultats `0xFF` à l'EPT. Traiter la restriction EPT comme une hypothèse parmi les explications possibles fabric/aperture ou région de backing.
- Le chemin scene vers le HV existe : **Byepervisor-Reborn** (l'exploit HV 13.60, sur disque, déjà adapté par nous en `byepervisor_a53dumper.elf`). « Obtenir l'accès HV » = lancer le payload niveau HV — l'utilisateur a dit pouvoir le demander.

### L3 - fabric SoC / Syshub (côté contrôleur DRAM x86)

- Le Syshub TLB traduit **G6 → physique** pour les accès du A53 (sa propre vue). Selon l'axiome de l'utilisateur, ceci gouverne A53→DRAM-host, pas x86→A53.
- Chemins de programmation kernel pour lui (décodés, 13.60) :
  - secure-mail service 2 : sélecteur **0x16** = SetTlbs (records 0x20 octets),
    **0x17** = DumpTlbs (records 0x18 octets), **0x19** = contrôle DVM/SDP.
  - template de boot : le loader binaire WAC (`FUN_80e430d0(1, 0x3d, .)`) programme une entrée **id=0x15** depuis les champs binaires `{+0x18, +0x20, 0, +0x28}`.
  - buffer de commandes IOMMU au **host PA 0x15e40000** (0x2000) — RAM host que le kernel gère ; format de commande PTE décodé (`0x1d1 | phys(granule 14-bit)`).
- Ancres log EL3 : `m_offSyshubIfDramPriv4K = 0x18000 (PA:0x1c000000)` —
  la « DRAM privée » du A53 a une **adresse physique host** → L4 dit que la mémoire est (au moins en partie) de la DRAM host partagée.

### L4 - topologie physique

- Preuves que la DRAM A53 = la DRAM host : l'ancre PA DramPriv (ci-dessus), l'adresse MSI de style x86 (`0xfee00000`) dans les params mm4p, le buffer de commandes IOMMU étant de la RAM host ordinaire.
- `0x88100000` / `0x88400000` sont absents des listes brutes d'allocateur mais ont des entrées identity dmap présentes sur le boot mesuré. La plage haute candidate autour de `0x800000000` est dans l'intervalle physmap haut ; sa relation avec le G6 A53 n'est pas établie par l'appartenance aux listes.
- **Topologie la plus probable `[H]` :** la fenêtre DRAM G6 du A53 se mappe sur des plages physiques host via le Syshub TLB ; le boot x86 (kernel ou HV) retire ces plages host des listes de mémoire visibles du kernel. Les octets sont de la RAM physique atteignable par le CPU **si** une entrée de page table et l'EPT le permettent tous deux.

## 3. Historique firmware (fourni par l'utilisateur + docs)

- **Avant FW 5.00 :** le x86 pouvait lire la RAM du A53 (marchait).
- **FW 5.00 = premier patch :** l'import DVM/SDP (le chemin secure-mail sélecteur 0x19 apparaît) — les docs l'appellent « The 5.00 DVM/SDP import ».
- **FW 11.60 = deuxième patch :** les helpers page-table/IOMMU apparaissent (`mp4_map_iommu_full_discont`, `mp4_system_page_table_ktr_on/off`).
- **13.60 ajoute :** tout le système WAC (`mp4_map_system_page_table_wac`, `mp4_wac_index/info`, `a53mm_mem_mapped_init`, le cross mapping `MM_CODE_WAC` au VA 0x04C80000) et `mm4p_flags` 0→1 (« QAF »).
- On tient les kernels autour des deux patches sur disque (`oldkernel/` : 4.50, 4.51, 5.00, 10.60, 11.00-11.60, 14.10) → **les diffs sont du travail exécutable**, pas de la devinette. Ils montreraient exactement quel mécanisme chaque patch a introduit.

## 4. Ce qui explique chaque échec observé (état actuel)

| Observation | Expliqué par | Confiance |
|---|---|---|
| SDBGP refuse les adresses DRAM (silence) | routage A53/fabric pour le port debug (L3) — la table de routage à SRAM 0x6f200 route les registres seulement | élevée |
| Bas `0x88100000` / `0x88400000` absents des listes brutes d'allocateur mais présents dans le dmap | la couverture des listes mémoire diffère de la couverture des page-tables x86 ; leurs lectures dmap ont renvoyé tout `0xFF` | mesuré ; source de backing non résolue |
| PA privdram `0x1c000000` mappé et lisible | lecture dmap mesurée a renvoyé des données non-nulles | élevée pour ce boot |
| PA haut candidat `0x800000000` renvoie des octets mélangés | host PA lisible ; la relation avec LMA/G6 A53 reste non prouvée | lecture mesurée ; hypothèse d'alias |
| Si les lectures tout-`0xFF` sont causées par l'EPT | les observations actuelles ne localisent pas la cause | ouvert |
| `/dev/a53mm` EBUSY avec état idle + liste de contexte vide + devkit ON | un check du open-handler pas encore décodé | ouvert |
| Kick de mailbox indirect-call gated par le sélecteur devkit | byte-match statique + runtime du call de gate | élevée (statique), non testé de bout en bout |
| Écriture SDBGP SRAM : non confirmée (rc=-1 propre ce run) | l'encoding d'écriture mirroré peut être faux, ou les écritures sont gated côté A53 | ouvert |

## 5. Les expériences décisives, classées (elles produisent l'image à 100%)

1. **Complété pour le boot enregistré :** mesurer la base dmap runtime et marcher les PA candidats sélectionnés ; garder les valeurs exactes propres au boot dans `DMAP_FINDINGS_REPORT_EN.md`.
2. **Prochain offline :** réconcilier les lectures candidates hautes avec le manifest de captures, le log A53, le format d'entrée Syshub, et le data-flow du firmware. Ne pas assimiler une PTE x86 présente ou une lecture non-FF à un mapping A53.
3. Garder la cause des lectures tout-`0xFF` ouverte tant que les preuves ne distinguent pas le mapping x86, l'hyperviseur, la fabric/aperture, et les possibilités de mémoire de backing.
4. **Diffs kernel 4.50↔5.00 et 11.40↔11.60** — ce que chaque patch a introduit dans la construction des listes mémoire/dmap et le chemin mp4/A53MM. Ça transforme « le firmware l'a patché » en fonction et offset nommés à reverter.
5. **Décodage du open handler `/dev/a53mm`** — la condition EBUSY (le chemin mapper encore bloqué derrière).

## 6. Position actuelle (un paragraphe)

La base dmap runtime et les walks de PTE sélectionnés ont été mesurés sur un boot. Les PA candidats bas de valeur G6 étaient mappés mais renvoyaient tout `0xFF` ; un PA haut candidat `0x800000000` a renvoyé des données mélangées. Ces lectures n'établissent pas encore la relation G6↔host-PA ni n'identifient la couche responsable du contenu observé. La prochaine étape = la réconciliation offline de la provenance des captures et des champs de mapping Syshub, sans supposer que la présence d'une PTE prouve un alias A53.

## 7. Règle à venir (accordée avec l'utilisateur)

Aucun autre front ne s'ouvre tant que le chemin RAM x86↔A53 n'est pas entièrement compris (la liste §5 de ce document). Les sondes devkit-mode et mapper sont en pause sauf si elles servent §5. Le doc est mis à jour après chaque run décisif.
