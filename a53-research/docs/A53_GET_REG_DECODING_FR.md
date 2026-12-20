# GET_REG DÉCODÉ — la porte sanctionnée vers l'état debug du A53
**Date :** 2026-11-17 · **FW :** 13.60 retail · **Statut :** format cracké (v6), marche d'inventaire en attente (v7)
**Compagnon :** `TEST_LOG_13.60_EN.md` §S6.2–S6.3 (la saga complète run par run)

---

## 1. POURQUOI CE COMMANDEMENT COMPTE

Le gate debug = un **check d'adresse dans le handler de lecture du A53** (prouvé
par le sweep memtype : le champ mem_type est ignoré, tout ≥ `0xC0000` refusé). Le
chemin d'écriture = fermé (les 4 encodings refusés). On ne peut pas forcer la porte.

**GET_REG (`0x01050020`) = la commande sanctionnée où le A53 gère son propre état
interne pour nous.** Aucun check de fenêtre dans cette famille de handlers. Et sa
réponse transporte un cadeau : l'inventaire de registres propre du A53 + la liste
des adresses de registres Syshub — la carte des registres qui gates G6.

## 2. LA SPEC TABLE DE PRODUCTION (1.00, décodée)

À VA `0x01151b0`, stride 0x20, entrées `{hash, cmd, argsize, handler}` — chaque
handler matche les symboles DWARF :

| cmd | argsize | handler | commande |
|---|---|---|---|
| `0x01010010` | 0x38 | `0x10cf7c` | GET_CONF |
| `0x01050020` | 0x28 | `0x10d264` | **GET_REG** |
| `0x01050030` | 0x28 | `0x10d39c` | GET_BACKTRACE |
| `0x01200011` | 0x48 | `0x10d50c` | ADDRESS_TRANSLATION |
| `0x01200021` | 0x30 | `0x10d644` | GET_MMU |
| `0x01200031` | 0x20 | `0x10d6a8` | GET_PMU |
| `0x01200111` | 0x20 | `0x10d8b8` | GET_SYSHUB_TLB |
| `0x01ff0001` | 0x68 | `0x10d9b4` | TEST |
| `0x01ffffff` | — | — | marqueur END |

**Ni READ_MEMORY ni WRITE en 1.00** — la famille `0x0104xxxx` = ajoutée après
(le write `0x01040031` de cragson = ère 12.40, EPROTO sur 13.60 ; `0x01040021` =
le read, accepté pour tout byte d'accès — le routing se fait par numéro de commande).

## 3. LE FRAMING DE RÉPONSE 13.60 (la découverte v3)

Notre framing supposé était faux. La vraie réponse :
- **Magic = ASCII `"PD5s"`** (pas notre `DECI5S_MAGIC = 0x7`)
- **Header = 0x44 octets** (pas la taille de notre struct)
- Le bloc de commande résultat `{self, total, type, cmd_no}` est à +0x44
- **Le locate robuste = la solution :** scanner la zone de réponse pour le u32 du
  type résultat attendu (`SDBGP_RESULT_OF(cmd_type)` = type | `0x02000000`) ; la
  struct de commande = 8 octets avant. Maintenant dans la lib (marche pour toute commande).

**Le bug de précédence (corrigé) :** le type-match de l'exchange était
`command.type == (cmd_type & 0xffffff) | 0x02000000` — le `==` lie plus fort que
le `|`, donc « found » était vrai pour la PREMIÈRE commande de réponse
indépendamment du type. Les reads marchaient par accident. Maintenant : match strict.

## 4. LE FORMAT DE RÉPONSE (cracké en v6)

```
commande résultat = {self=0x28, total=0x28+N*0x18, type=0x02050020, cmd_no=0,
                     status=1, 0, 0, 0, echo_a_echo, records_returned,
                     records[N]}
record (0x18 o) = {tag=0x10, id, marker=0, value}
```

- **echo_a (arg de requête +0x08) = le NOMBRE de records DEMANDÉ**
  (`0` → 0 records ; `1` → 1 record — confirmé live)
- **cmd+36 = le NOMBRE de records RENDUS**
- **Le handler IGNORE entièrement notre tableau d'ids** (plain et taggé `0xff01`
  tous les deux) — il marche SON PROPRE inventaire : première entrée =
  **id `0x27`, valeur `0xffffffffffffffff`** (-1 = invalide/illisible)
- Le texte de réponse (ce que la lib copie) commence à cmd+0x18 ; les records
  commencent à text+16 (= cmd+40)

## 5. CE QUE LA RÉPONSE NOUS A APPRIS (le dump v3, byte-exact)

- **L'inventaire des ids de registres :** `0x12..0x1e` taggés `0xff0100xx`
- **La liste des adresses de registres Syshub** (la famille `0x3f03xxxx`, la même
  que le coredump builder embarque) :
  `0x3f03c201, 0x3f03c208, 0x3f03c212, 0x3f03da11, 0x3f03da10, 0x3f03c200,
  0x3f03c290, 0x3f03c300, 0x3f03f200, 0x3f03f290, 0x3f03f300`
- Des blocs de commandes supplémentaires pour GET_BACKTRACE (`0x01050030`) et
  GET_MMU (`0x01200021`) voyagent dans le même buffer.

**Interprétation :** la réponse GET_REG = l'auto-description du sous-système
debug : son inventaire de registres, les adresses de registres Syshub qu'il
gère, et ses commandes sœurs. Les adresses Syshub = la carte des registres de
routage qui gates G6 — lue par la porte sanctionnée, sans fenêtre impliquée.

## 6. LA LIB (ce qui existe maintenant)

- `a53_get_reg_slots(ctx, ids, count, dst, max, &out)` — ids plain
- `a53_get_reg_slots_ex(ctx, ids, count, id_tag, echo_a, echo_b, dst, max, &out)`
  — contrôle complet (le tag et les echoes sont IGNORÉS par le handler
  aujourd'hui, gardés pour l'évolution du format)
- L'exchange : scan-locate + type strict + dumps de debug complets sur les deux
  chemins d'échec (`debug=1`)
- Règle du parser : les records commencent à `text+16`, le count =
  `records_returned` à `text+12`

## 7. OUVERT (v7 en attente + les suites)

1. **La marche d'inventaire (v7) :** echo_a = {4, 16, 64, 256} + sondes
   start-index echo_b — dumper chaque `{id, value}` de l'inventaire debug du
   A53. Les valeurs = l'état du gardien.
2. **La sémantique du -1 :** l'id `0x27` lit `-1` — id invalide, registre
   illisible, ou le curseur d'inventaire après la fin ?
3. **La chasse à la modification :** existe-t-il une commande sanctionnée qui
   CHANGE l'état debug (un SET_REG ? la commande TEST `0x01ff0001` ? les
   handlers GET_MMU/GET_CONF = décodables dans l'ELF 1.00 pour leur sémantique) ?
4. **La carte Syshub → le chemin de lecture :** une fois l'inventaire dumpé,
   croiser les adresses `0x3f03xxxx` avec le layout Syshub TLB (`0x03230000`,
   62 entrées) — l'état de routage du pont, lisible par la porte que le A53
   ouvre lui-même.

## 8. LE MODÈLE EN UNE LIGNE

> On a arrêté de frapper au mur. Le A53 nous ouvre ses propres carnets — on
> devait juste apprendre sa langue (`echo_a` = combien de lignes lire).
