# A53 13.60 CAMPAIGN PACKAGE — COMPLETE STATE
**Signed: DrSenior** · **Date: 2026-11-17** · **FW: PS5 retail 13.60**

---

## 🇬🇧 ENGLISH

This package = the complete state of the A53 reverse-engineering campaign on
retail PS5 FW 13.60: every document (4 languages), every source file, every
payload, and every hardware capture.

### Contents

| Path | What |
|---|---|
| `docs/` | 80 documents — the campaign knowledge base (EN/FR/FA/DE) |
| `a53_kernel_lib/` | 79 files — the source tree: the lib, the patch engine, every payload runner, the built ELFs |
| `a53-13.60-Senior-named.elf` | the named payload ELF (3 MB) |
| `dump/` | 130 files, 239 MB — the hardware captures: the A53's page tables, its private memory, the controller records |

### The headline results (read the docs for the full story)

1. **The A53's own config decoded** (`GET_CONF`): the mm4p parameters with the
   window bounds (0x31000 / 0xb6000), the MSI address/vectors, and the build
   string `cex(1.110.2):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358`
2. **The spec table decoded** — every command + handler matched to symbols;
   no READ/WRITE in 1.00, the 0x0104xxxx family = post-1.00
3. **GET_REG format cracked** — the sanctioned door to the A53's debug state;
   the response carries the register inventory + the Syshub register-address
   list (the 0x3f03xxxx family)
4. **The mem_type field is IGNORED** — the debug gate = an address check in
   the A53's read handler
5. **The proven-dead list** — the paths that will never work again, so nobody
   wastes another night on them (see `docs/A53_PROVEN_TOOLKIT_BASE_EN.md` §6)

### The reading order

`A53_PROVEN_TOOLKIT_BASE` → `TEST_LOG_13.60` → `A53_GET_CONF_CONFIG` →
`A53_GET_REG_DECODING` → `A53_MMU_UNLOCK_PLAN` → the rest.

**— DrSenior**

---

## 🇫🇷 FRANÇAIS

Ce paquet = l'état complet de la campagne de reverse-engineering du A53 sur
PS5 retail FW 13.60 : chaque document (4 langues), chaque fichier source,
chaque payload, et chaque capture hardware.

### Contenu

| Chemin | Quoi |
|---|---|
| `docs/` | 80 documents — la base de connaissances de la campagne (EN/FR/FA/DE) |
| `a53_kernel_lib/` | 79 fichiers — l'arbre source : la lib, le moteur de patch, chaque runner de payload, les ELF buildés |
| `a53-13.60-Senior-named.elf` | le payload ELF nommé (3 Mo) |
| `dump/` | 130 fichiers, 239 Mo — les captures hardware : les page tables du A53, sa mémoire privée, les records des contrôleurs |

### Les résultats majeurs (lisez les docs pour l'histoire complète)

1. **La config propre du A53 décodée** (`GET_CONF`) : les paramètres mm4p avec
   les bornes de fenêtre (0x31000 / 0xb6000), l'adresse/vecteurs MSI, et la
   chaîne de build `cex(1.110.2):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358`
2. **La spec table décodée** — chaque commande + handler matché aux symboles ;
   pas de READ/WRITE en 1.00, la famille 0x0104xxxx = post-1.00
3. **Le format GET_REG cracké** — la porte sanctionnée vers l'état debug du
   A53 ; la réponse transporte l'inventaire de registres + la liste des
   adresses de registres Syshub (la famille 0x3f03xxxx)
4. **Le champ mem_type est IGNORÉ** — le gate debug = un check d'adresse dans
   le handler de lecture du A53
5. **La liste des chemins morts** — ceux qui ne marcheront jamais, pour que
   personne ne perde une autre nuit dessus (voir `docs/A53_PROVEN_TOOLKIT_BASE_FR.md` §6)

### L'ordre de lecture

`A53_PROVEN_TOOLKIT_BASE_FR` → `TEST_LOG_13.60_FR` → `A53_GET_CONF_CONFIG_FR` →
`A53_GET_REG_DECODING_FR` → `A53_MMU_UNLOCK_PLAN_FR` → le reste.

**— DrSenior**

---

## 🇮🇷 فارسی

این بسته = وضعیت کامل کمپین مهندسی معکوس A53 روی PS5 ریتیل با FW 13.60: هر سند
(4 زبان)، هر فایل سورس، هر پیلود، و هر کپچر هاردوری.

### محتویات

| مسیر | چیست |
|---|---|
| `docs/` | 80 سند — پایگاه دانش کمپاین (EN/FR/FA/DE) |
| `a53_kernel_lib/` | 79 فایل — درخت سورس: کتابخانه، موتور پچ، هر runner ی پیلود، ELFهای بیلدشده |
| `a53-13.60-Senior-named.elf` | پیلود ELF ی نام‌دار (3 مگابایت) |
| `dump/` | 130 فایل، 239 مگابایت — کپچرهای هاردوری: جدول‌های صفحهٔ A53، حافظهٔ خصوصی‌اش، رکوردهای کنترلرها |

### نتایج اصلی (کل داستان در اسناد است)

1. **پیکربندی خودِ A53 دیکود شد** (`GET_CONF`): پارامترهای mm4p با مرزهای پنجره
   (0x31000 / 0xb6000)، آدرس/وکتورهای MSI، و رشتهٔ build
   `cex(1.110.2):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358`
2. **جدول spec دیکود شد** — هر فرمان + هندلر به سیمبل‌ها منطبق شد؛ نه
   READ/WRITE در 1.00، خانوادهٔ 0x0104xxxx = پس از 1.00
3. **فرمت GET_REG شکسته شد** — درِ مجاز به حالت دیباگ A53؛ پاسخ، فهرست
   رجیسترها + لیست آدرس‌های رجیستر Syshub را حمل می‌کند (خانوادهٔ 0x3f03xxxx)
4. **فیلد mem_type نادیده گرفته می‌شود** — گیت دیباگ = یک بررسی آدرس در
   هندلرِ خواندن A53
5. **لیست مسیرهای مرده** — مسیرهایی که دیگر هرگز کار نخواهند کرد، تا کسی شب
   دیگری را هدر ندهد (ببینید `docs/A53_PROVEN_TOOLKIT_BASE_FA.md` §6)

### ترتیب خواندن

`A53_PROVEN_TOOLKIT_BASE_FA` → `TEST_LOG_13.60_FA` → `A53_GET_CONF_CONFIG_FA` →
`A53_GET_REG_DECODING_FA` → `A53_MMU_UNLOCK_PLAN_FA` → بقیه.

**— DrSenior**

---

## 🇩🇪 DEUTSCH

Dieses Paket = der vollständige Zustand der Reverse-Engineering-Kampagne des
A53 auf der Retail-PS5 mit FW 13.60: jedes Dokument (4 Sprachen), jede
Quelldatei, jeder Payload und jede Hardware-Aufnahme.

### Inhalt

| Pfad | Was |
|---|---|
| `docs/` | 80 Dokumente — die Wissensbasis der Kampagne (EN/FR/FA/DE) |
| `a53_kernel_lib/` | 79 Dateien — der Quellbaum: die Lib, die Patch-Engine, jeder Payload-Runner, die gebauten ELFs |
| `a53-13.60-Senior-named.elf` | die benannte Payload-ELF (3 MB) |
| `dump/` | 130 Dateien, 239 MB — die Hardware-Aufnahmen: die Seitentabellen des A53, sein privater Speicher, die Controller-Datensätze |

### Die Hauptergebnisse (die ganze Geschichte in den Dokumenten)

1. **Die eigene Konfiguration des A53 dekodiert** (`GET_CONF`): die
   mm4p-Parameter mit den Fenstergrenzen (0x31000 / 0xb6000), die
   MSI-Adresse/Vektoren und der Build-String
   `cex(1.110.2):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358`
2. **Die Spec-Tabelle dekodiert** — jeder Befehl + Handler den Symbolen
   zugeordnet; kein READ/WRITE in 1.00, die 0x0104xxxx-Familie = nach 1.00
3. **Das GET_REG-Format geknackt** — die sanktionierte Tür zum Debug-Zustand
   des A53; die Antwort trägt das Register-Inventar + die
   Syshub-Registeradressliste (die 0x3f03xxxx-Familie)
4. **Das mem_type-Feld wird IGNORIERT** — die Debug-Sperre = eine
   Adressprüfung im Read-Handler des A53
5. **Die Liste der toten Pfade** — diejenigen, die nie funktionieren werden,
   damit niemand eine weitere Nacht daran verschwendet (siehe
   `docs/A53_PROVEN_TOOLKIT_BASE_DE.md` §6 — Anm.: die DE-Übersetzung folgt)

### Die Lesereihenfolge

`A53_PROVEN_TOOLKIT_BASE_EN` → `TEST_LOG_13.60_EN` → `A53_GET_CONF_CONFIG_DE` →
`A53_GET_REG_DECODING_DE` → `A53_MMU_UNLOCK_PLAN_EN` → der Rest.

**— DrSenior**
