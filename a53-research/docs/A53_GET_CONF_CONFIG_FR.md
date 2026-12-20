# GET_CONF DÉCODÉ — la config mm4p du A53 par la porte sanctionnée
**Date :** 2026-11-17 · **FW :** 13.60 retail · **Source :** run a53_spec1, Part 1 (`/data/a53-spec1-conf.bin`)
**Compagnon :** `TEST_LOG_13.60_EN.md` §S6.4

---

## 1. CE QUE C'EST

`GET_CONF (0x01010010)` — le plus grand argsize de la spec table (0x38) — renvoie
le **bloc de paramètres mm4p live du A53** (0x148 octets). Chaque champ décodé
matche le log EL3 de boot. **La policy de fenêtre est dans cette config, en clair.**

## 2. LA CONFIG DÉCODÉE (les premiers 0x148 octets)

| Offset | Valeur | Identité |
|---|---|---|
| +0x18 | `0x00031000` | **borne de fenêtre 1** (candidat borne du fixed-code) |
| +0x24 | `0x02010001` | l'encoding d'accès du READ (la paire `0x01040021`) |
| +0x28 | `0x000b6000` | **borne de fenêtre 2** — exactement où les données live de la SRAM finissent (la carte de diff) |
| +0x30 | `0x0000a000` | taille/offset de région |
| +0x38–40 | `0xb0, 0xd0, 0xb7` | tailles/offsets |
| +0x4c | `0xfee00000` | **l'adresse MSI** (`mm4p_msi_address`, log EL3 ✓) |
| +0x50–5c | `5a, 59, 58, 5b` | **les vecteurs MSI** (mm/io/loader0/loader1, log EL3 ✓) |
| +0x60 | 16 o | GUID `4519afca-fb949f4a-a4945822-64a14b45` |
| +0x7c | `"GNU\0"` | tag de build |
| +0xa8 | `"cex(1.110.2):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358"` | **la chaîne de build du firmware A53** |
| +0xe8+ | structs à en-tête `{0x18}` | sous-blocs (TBD) |

La fenêtre de lecture `[0, 0xC0000)` se décompose selon les bornes de segments de
la config : `0x31000` (fixed code) et `0xb6000` (fin des données) — matchant la
carte de diff SRAM exactement (les plages live finissent à 0xb6000 ;
0xb6000–0xc0000 = la page de queue).

## 3. LES AUTRES RÉSULTATS DU STRIKE 7

- **Les 20 commandes sdbgp inconnues ABSENTES** (`0x0105 40-f0`, `0x0106`,
  `0x0107`, `0x0108`) : la table 13.60 = les commandes 1.00 + la famille
  `0x0104xxxx` SEULEMENT. **Pas de SET_REG dans la table.**
- **`echo_a` = un MASQUE de filtre, pas un compte** ({1} → 1 record ;
  {4,16,64,256} → 0 records — les classes derrière ces bits sont vides).
- Le bloc GET_REG grossit avec le masque (total 0x1a8 @ echo_a=16) ; les
  records portent des valeurs `-1` en stride 0x18.

## 4. LES LEVIERS QUE ÇA OUVRE

1. **La chasse SET_CONF (spec2) :** les classes non testées
   `0x0102xxxx`/`0x0103xxxx` (le trou entre GET_CONF=0x0101 et GET_REG=0x0105).
   Un config-SET = les bornes de fenêtre écrivables par la porte sanctionnée.
2. **La localisation du bloc config :** si la config vit dans la fenêtre SRAM,
   les bornes sont directement patchables (spec2 Part 5 scanne le pattern
   `0x31000`+`0xb6000` dans la SRAM).
3. **Le GET_MMU direct** (spec2 Part 4) : l'état des page-tables du A53 —
   comment il mappe G6, sans aucune marche de registres.
4. **Les sections de config :** GET_CONF avec des args sélecteur peut exposer
   des paramètres liés au G6 au-delà des premiers 0x148 octets.

## 5. LE MODÈLE EN UNE LIGNE

> Le A53 nous a publié sa propre configuration — bornes, MSI, vecteurs, chaîne
> de build. Maintenant on chasse le stylo qui la modifie.
