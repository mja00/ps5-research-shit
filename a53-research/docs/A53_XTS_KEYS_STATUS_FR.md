# CLÉS SONY / XTS — ÉTAT DES LIEUX (l’essentiel en une page)
**Date :** 2026-11-17 · **FW :** 13.60 commercial · **Pour :** la question de l’équipe « qu’est-il arrivé aux clés Sony ? »

---

## 1. RÉPONSE DIRECTE

**Les clés XTS ne se trouvent dans aucune mémoire que nous avons capturée — cela a été vérifié deux fois.** Des analyses exhaustives (SRAM de 768 Ko + l’ensemble des dumps DRAM de 238 Mo, AES-128 ET AES-256, les deux ordres d’octets, vérification complète des relations entre sous-clés) n’ont trouvé **aucun programme de clés**. Les clés résident dans les **slots KMB matériels** du moteur cryptographique ZCN (Key Material Blocks) : elles ne peuvent pas être extraites par lecture mémoire. La mémoire A53 ne les révèle jamais non plus au repos.

**MAIS nous contrôlons déjà le chemin de DÉCHIFFREMENT XTS — nous n’avons pas besoin de voler la clé.**

## 2. CE QUE NOUS AVONS DÉCODÉ (le mécanisme XTS)

| Élément | Emplacement | Restriction |
|---|---|---|
| `a53io_decrypt_block_submit` (type `0x21` = XTS) | `0xffffffff8089ac30` | **interne au noyau, appelable en ring 0, AUCUN contrôle de propriétaire** (audit : 81 références) |
| attente/achèvement | `0xffffffff8089e1a0` | identique |
| acquisition / libération de l’index XTS | `0xffffffff80da3920` / `0x805e65e0`/`0x805e6a20` | identique |
| descripteur XTS | `{tag 0x0C, key_index, start_idx}` (16 o) | le contrôle côté soumission `(*p & 0x7B) == 8` est satisfait |
| flux de référence légitime | `ppfs_a53io_decrypt_test` `0xffffffff80da3be0` | reproduit le flux de notre payload |

Document complet : `A53IO_DECRYPT_STAGE3_13.60_EN.md` (versions FR/FA disponibles).

**Conséquence — la console EST l’oracle de déchiffrement :** le système modifié déchiffre à la demande les blocs XTS pour nous (route B du document FPKG). Avec un accès noyau en lecture/écriture, on peut accrocher `ppfs_a53io_decrypt_test` (le tampon de sortie déchiffrée qui transite) et récupérer les tampons pendant que le système lit le jeu. Aucune clé n’est nécessaire.

## 3. OÙ SE TROUVENT RÉELLEMENT LES CLÉS (moteur ZCN)

Le moteur cryptographique ZCN (base MMIO `0x022E0000`, 19 files virtuelles) exécute :
**AES-XTS (chiffrement disque) + SHA-256 (intégrité — malgré les noms « SHA-3 » dans les sources, constat S-18) + CMAC + ZLIB**, alimentés par les moteurs IDMA/ODMA.

- **Stockage des clés = slots KMB matériels** (Key Material Blocks). L’interface des slots existe dans le firmware (classe `A53::ZCN::*` confirmée par DWARF) ; la lecture mémoire ne révèle pas les clés — ces slots sont précisément la réponse de conception à nos analyses.
- Les régions à haute entropie de nos dumps (60 Mo dans `pagetable2nd`, 2,7 Mo dans `mmprivate`, 320 Ko dans `mmdriverparam`) sont du **chiffrement de classe AES ou des données nettoyées** — PAS des stockages de clés (vérifié : aucun programme de clés, aucune réutilisation du flot de clés, aucune signature de XOR à clé courte).

## 4. LES PISTES POUR ACCÉDER AUX CLÉS (par ordre de priorité)

1. **L’oracle (aucune clé nécessaire)** — `a53io_decrypt_run` (acquisition XTS → soumission → attente → libération) est appelable depuis n’importe quel payload. Pour un faux package rechiffré, la question est de savoir quel `key_index` le système accepte : c’est le sélecteur du champ `+0x474` du nœud PFS. **C’est l’inconnue propre au PS5-FPKG, pas l’extraction de clés.**
2. **S-15 + S-17 (canal vers les slots de clés)** — le **bit 26 de la commande ZCN remplace le champ PASID** (constat IMPORTANT) : les commandes avec PASID noyau atteignent le pipeline cryptographique. Combiné à l’**énumération KMB** (les erreurs d’accès illégal sont récupérables → sondage slot par slot), cela ouvre un **canal à texte clair choisi vers les slots de clés** : sonder ce que chaque slot KMB déchiffre sans jamais avoir besoin du programme de clés en mémoire.
   Document complet : `A53_SECURITY_FINDINGS_EN.md` S-15/S-17.
3. **Capture pendant l’utilisation** — si le firmware développe une clé en programme sur pile/tas pour chaque opération, un dump SDBGP en rafale de la fenêtre du pilote cryptographique SRAM pendant une boucle A53IO de déchiffrement pourrait la saisir temporairement. Un emplacement de payload, coût faible. (Nos dumps étaient des instantanés au repos : c’est le seul état que nous n’avons jamais échantillonné.)
4. **Non viable :** recherche de clés en mémoire (résultat négatif confirmé deux fois), analyse d’entropie (aucune clé dans les blobs), dump du ciphertext G6 (chiffré au repos pour le chemin x86).

## 5. CONSÉQUENCES POUR L’OBJECTIF FPKG

- **Nous n’avons jamais eu besoin des clés de la console** : il faut que le système accepte NOS clés (faux package rechiffré) ou qu’il déchiffre via l’oracle (route B).
- L’absence de contrôle de propriétaire sur le mécanisme XTS signifie que **l’étape 3 de la chaîne de déchiffrement est entièrement déverrouillée** ; les inconnues restantes sont les nœuds 1/2 (validation du package / acceptation des métadonnées DevPFS) et le nœud 5 (lancement SELF).
- Le canal vers les slots de clés (S-15/S-17) compte pour la branche d’émulation PC (extraire les clés de titre d’un dump déchiffré) — secondaire par rapport à l’objectif FPKG natif.

## 6. INDEX DES DOCUMENTS (où trouver chaque élément)

| Sujet | Document |
|---|---|
| Mécanisme de déchiffrement XTS (étape 3, signatures, flux) | `A53IO_DECRYPT_STAGE3_13.60_EN.md` |
| Résultats négatifs des recherches de clés + identité des régions | `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` §2, §6 |
| Architecture ZCN + stockage KMB | même document §8 + `A53_ZCN_CRYPTO_ENGINE_EN.md` |
| Contournement PASID S-15, énumération KMB S-17, SHA-256 S-18 | `A53_SECURITY_FINDINGS_EN.md` |
| Route oracle dans le plan FPKG (route B) | `PS5_FPKG_CRITICAL_PATH_13.60_EN.md` §3 |
| Pistes d’accès aux clés testées et abandonnées | `A53_PROVEN_TOOLKIT_BASE_EN.md` §6 |
