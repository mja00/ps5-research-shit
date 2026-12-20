# Rapport des découvertes DMAP — run hardware 2026-11-16 (a53_dmaptry.elf v2)

**Console :** retail 13.60, delta image `0x5e420000`, pid de la payload 98.
**Payload :** `a53_dmaptry.elf` (mesure de la base + dump PML4 + marches 4 niveaux + lectures ungated).
**Doc compagnon :** `X86_A53_RAM_ACCESS_MODEL_EN.md` (ce rapport met à jour les §4/§5 du modèle).

---

## 1. La base du direct map est randomisée à chaque boot — mesuré

```
pm_pml4 = 0xffffc8e522fad000      (racine des page tables de notre process, VA)
pm_cr3  = 0x0000000022fad000      (son adresse physique)
base dmap = pm_pml4 − pm_cr3 = 0xffffc8e500000000
constante statique 0xfffff80000000000 → MATCH : NON
```

- Le kernel place son direct map dans une **fenêtre VA randomisée à chaque
  boot** (`0xffffc8e5_00000000` ce run ; les pointeurs heap du kernel partagent
  les bits hauts `0xffffc8e9…`).
- **Ce seul fait explique tous nos échecs dmap précédents** — y compris les
  témoins sur de la RAM hôte banale. La constante statique
  `0xfffff80000000000` trouvée dans l'image sert à autre chose (code de
  fixed-map/check), pas au dmap runtime.
- La formule runtime `pm_pml4 − pm_cr3` (depuis notre propre vmspace via
  allproc) est désormais LA méthode canonique. Tous les offsets utilisés sont
  vérifiés au runtime (`allproc` +0x3599E80 relatif à l'image, p_pid +0xBC,
  p_vmspace +0x200, vm_pml4 +0x308, vm_cr3 +0x310).

## 2. La PML4 du kernel — 4 entrées seulement (dumpée et sauvegardée)

```
PML4[  0] = 0x00f00000234a4067   mappings user bas
PML4[309] = 0x8000000022fad063   région self-map des page tables (VA 0x9a8…)
PML4[401] = 0x80f0000022470023   LE DIRECT MAP (VA 0xc88… = 0xffffc8e5…)
PML4[511] = 0x00f0000022485023   région haute de l'image kernel (0xffffffff…)
```

Sauvegardé dans `/data/a53-pml4.txt` (4096 o, entrées brutes).

## 3. Marches des page tables — ce que le x86 mappe réellement

| PA cible | PML4E | PDPE | PDE | Résultat |
|---|---|---|---|---|
| 0x04000000 (témoin 64M) | 401 P | 404 P | `0x040001e3` 2 Mo | **mappé**, identité |
| 0x1c000000 (privdram) | 401 P | 404 P | `0x1c0001e3` 2 Mo | **mappé**, identité |
| 0x15e40000 (buffer IOMMU) | 401 P | 404 P | `0x15e001e3` 2 Mo | **mappé**, identité |
| 0x60000000 (controller dev) | 401 P | 405 P | `0x0` | **absent** |
| 0x64000000 (controller VA) | 401 P | 405 P | `0x0` | **absent** |
| 0x88100000 (a53.elf G6) | 401 P | 406 P | `0x880001e3` 2 Mo | **mappé**, identité |
| 0x88400000 (controllers G6) | 401 P | 406 P | `0x884001e3` 2 Mo | **mappé**, identité |

- Toutes les entrées mappées sont des **pages 2 Mo en identité**
  (`P|RW|US|A|D|PS`) — le dmap couvre ces plages 1:1.
- **Correction du modèle précédent :** les PA de l'A53 ne sont PAS exclus des
  page tables du kernel. Le "absent de la physmap brute" concernait les
  **listes de l'allocateur mémoire** (physmap/phys_avail), pas les mappings
  dmap. Le dmap couvre `0x88000000+`.
- Note de bug d'affichage : la ligne `phys=0x…` de la marche utilisait un
  masque 1 Go pour des pages 2 Mo — cosmétique seulement ; les entrées
  ci-dessus sont correctes (ex. `0x880001e3` → phys `0x88000000`).

## 4. Les lectures — trois comportements distincts

| PA | Lecture | Contenu |
|---|---|---|
| 0x0 / 0x1000 / 0x04000000 | **LUE** | zéros / aléatoire / aléatoire — RAM hôte normale |
| 0x1c000000 (privdram) | **LUE** | `3c bc 85 ca 36 34 2f 1e 79 6b 7f e3 c4 53 c8 4f` — **vraies données** |
| 0x15e40000 (buffer IOMMU) | **LUE** | `40 00 06 00 00 00 00 00 fb 00 …` — **état de ring vivant** |
| 0x60000000 / 0x64000000 | échec | cohérent avec les PDE absents |
| 0x88100000 / 0x88400000 / 0x88420000 | **LUE** | `ff ff ff …` — **tout à 0xFF, trois sondes** |

## 5. Interprétation

1. **La fenêtre G6 lit du 0xFF via le dmap du x86.** Le log de boot EL3 dit
   que a53.elf est chargé en G6 `0x88100000` — mais l'adresse physique x86
   `0x88000000` renvoie un motif non peuplé. Donc la **translation G6→PA se
   fait dans le fabric de l'A53 (Syshub), pas côté x86**. Le mapping identité
   x86 en PA `0x88000000` pointe vers une fenêtre qui n'est simplement pas
   peuplée avec la DRAM de l'A53 (ou une aperture différente).
2. **La DRAM privée en PA `0x1c000000` contient des données réelles non
   nulles** — et le log EL3 l'ancre (`m_offSyshubIfDramPriv4K = 0x18000
   (PA:0x1c000000)`, 4 Mo). L'image a53.elf fait 1,5 Mo. **L'emplacement
   physique le plus probable du firmware A53 est dans cette carve-out** —
   la fenêtre G6 aliases peut-être DEDANS via la TLB Syshub.
3. Le buffer de commandes IOMMU lit un état de ring vivant (`0x00060040…`,
   `fb…`) — le ring côté hôte que l'IOMMU de l'A53 consomme. Directement
   utilisable pour le travail mapper plus tard.
4. `0x60000000`/`0x64000000` (les valeurs d'*espace virtuel* des controllers
   du log EL3) ne sont pas des adresses physiques pour le x86 — ce sont les
   VA côté A53 (cohérent avec les lignes `MAP:` du log EL3).

## 6. Réponses mises à jour aux questions ouvertes du modèle

| Question du modèle | Réponse (mesurée) |
|---|---|
| La base dmap est-elle fixe ? | Non — randomisée par boot ; mesurée via `pm_pml4 − pm_cr3` |
| Le kernel exclut-il les PA de l'A53 de ses page tables ? | **Non** — mappés en 2 Mo identité |
| Le blocage est-il en L1 (page tables x86) ? | **Non** — les lectures réussissent sur les PA mappés |
| Où sont les octets du firmware A53 ? | **Très probablement PA `0x1c000000+` (privdram)** — dump décisif en attente |
| Qu'y a-t-il en PA `0x88000000` pour le x86 ? | Une fenêtre mappée mais non peuplée (0xFF) — l'aliasing G6 est côté Syshub |
| Le HV/EPT (L2) bloque-t-il quelque chose ? | **Aucune preuve de blocage EPT** — mappé+lisible = les lectures renvoient des données |

## 7. Prochaine étape (payload prête : `a53_dramdump.elf`)

1. Dump PA `0x1c000000..0x1c800000` (8 Mo) avec scan ELF magie en direct →
   `/data/a53-privdram-dump.bin`.
2. Sondes sur la fenêtre G6 (pas de 64 K) — y a-t-il du non-0xFF quelque part ?
3. Sondes au-delà de la carve-out (pas de 1 Mo) — jusqu'où vont les données
   vivantes ?

Si la magie ELF apparaît dans le dump privdram → le x86 lit le firmware A53
directement. Le débloquement de la DRAM, par le chemin choisi par Senior, est
fait.
