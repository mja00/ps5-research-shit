# تحلیل گیت DevKit و قفل A53MM — فریم‌ور 13.60 (kernel_13.60.elf)

## خلاصهٔ مدیریتی

این گزارش تحلیل پیشین PPR/PFS و مسیر کرنلی A53 را ادامه می‌دهد. به پرسش طراحی پیلود
پاسخ می‌دهد: *«چه چیزی باید پچ شود تا مسیرها بدون قفل کار کنند؟»* بازبینی استاتیک
`kernel_13.60.elf` ی بارگذاری‌شده (پروژهٔ Ghidra ی `secret`، از طریق GhydraMCP API 3000)
برقرار می‌کند:

1. گیت DevKit در `0xffffffff80d178d0` یک بررسی سلکتور با دو مقایسه است. یک پچ دوبایتی آن را همیشه true برمی‌گرداند.
2. شاخهٔ ioctl بافر MP4 (`0x8014410d`) در `mp4_ioctl_dispatch` فقط به آن گیت و یک اعتبارسنج بازه وابسته است. هرگز وضعیت owner ی A53MM را لمس نمی‌کند.
3. مسیرهای task ی A53IO (دیررپت XTS ی type ی `0x21`، دی‌فشرده‌سازی Kraken ی type ی `0x28`) در هیچ نقطه‌ای از زنجیرهٔ enqueue/submit/wait مالکِ دسترسی A53MM را چک نمی‌کنند.
4. global ی مالک دسترسی A53MM (`DAT_ffffffff83c88638`) توسط مسیر بازیابی کانتکست A53MM نوشته می‌شود، نه توسط هیچ ioctl. تابع «قفل» می‌خواهد فراخواننده از قبل مالک باشد؛ هیچ‌چیز را باز نمی‌کند.
5. پس حداقلِ پیکربندی no-lock = یک پچ کد دوبایتی (گیت) + یک نوشتن dword ی داده (global ی owner). هیچ پچی داخل `a53mm_lock_region_with_pid` لازم نیست.

## حوزه و روش

همهٔ یافته‌ها از پروژهٔ Ghidra ی بازِ شامل `kernel_13.60.elf` (x86:LE:64، پایهٔ تصویر `0xffffffff80200000`) مشتق می‌شوند. دی‌کامپایل‌ها و دیس‌اسمبل‌ها از پل GhydraMCP (v3.0.0-rc.1، HTTP API 3000 روی پورت 8193) گرفته شدند. قرارداد آدرسِ دامپ‌های خام تیم: `آفست فایل = VA - 0xffffffff80200000`. هیچ آزمون دینامیکی انجام نشد.

## 1. گیت DevKit (`0xffffffff80d178d0`)

دی‌کامپایل پیشین این تابع به‌طور گمراه‌کننده `return 0` نمایش داده بود. دیس‌اسمبل
سطح-دستورالعمل حقیقتِ زمین است:

```
ffffffff80d178d0  55                 PUSH     RBP
ffffffff80d178d1  48 89 E5           MOV      RBP, RSP
ffffffff80d178d4  8B 0D 92 CB DD 00  MOV      ECX, dword ptr [0xffffffff81af446c]   ; سلکتور نوع هاردور
ffffffff80d178da  B8 01 00 00 00     MOV      EAX, 1
ffffffff80d178df  83 F9 03           CMP      ECX, 3                                ; 3 = DevKit
ffffffff80d178e2  74 0E               JZ       0xffffffff80d178f2                    ; return 1
ffffffff80d178e4  8B 0D 82 CB DD 00  MOV      ECX, dword ptr [0xffffffff81af446c]
ffffffff80d178ea  31 C0              XOR      EAX, EAX
ffffffff80d178ec  83 F9 04           CMP      ECX, 4                                ; 4 = DevKit Intdev
ffffffff80d178ef  0F 94 C0           SETZ     AL                                    ; 1 فقط اگر selector==4
ffffffff80d178f2  5D                 POP      RBP
ffffffff80d178f3  C3                 RET
```

معناشناسی مؤثر: `return (sel == 3) || (sel == 4)`. CEX ی ریتیل (سلکتور 1) از هر دو مقایسه می‌گذرد و 0 برمی‌گرداند.

همان global ی سلکتور توسط خانواده‌ای از گزاره‌های خواهرِ کوچک اطراف `0xffffffff80d17900`-`0xffffffff80d179a0` (`sel == 3`، `sel == 4`، `sel == 5` و غیره) و توسط `FUN_ffffffff80d16b20`، یک اعتبارسنج بازهٔ module-region با ماسک بیت (5 خواندن) خوانده می‌شود.

### پچ گیت

| | VA | آفست فایل | بایت‌های اصلی | بایت‌های پچ | اثر |
|---|---|---|---|---|---|
| حداقلی | `0xffffffff80d178df` | `0xB178DF` | `83 F9 03` | `EB 10` | `JMP` ی بی‌قید به `POP RBP`؛ تابع همیشه 1 برمی‌گرداند |

یک جایگزین معادل: جایگزینی `SETZ AL` در `0xffffffff80d178ef` (`0F 94 C0`) با `MOV AL,1` (`B0 01`).

گیت ~100 call site در سراسر کرنل دارد (گزاره‌های development-mode در سراسر ماژول‌های MP4، A53MM و SBL)، پس یک نقطهٔ پچ واحد اهرمِ بالاست.

## 2. dispatch ی ioctl ی MP4 (`mp4_ioctl_dispatch`، ورودی `0xffffffff80e42430`)

شاخهٔ `0x8014410d` (اسکالر فقط در `0xffffffff80e425d8` داخل این تابع پیدا شد) نیازمند است:

- طول آرگومان ioctl یعنی `0x14` (`*param_3 == 0x14`)،
- اشاره‌گر بافر غیر-NULL در آفست آرگومان +16 (`piVar4[4]`)،
- گیت DevKit غیرصفر برگرداند،
- اعتبارسنج `FUN_ffffffff802b86b0(...)` یعنی true برگرداند (caveatها را ببین).

در موفقیت فیلدهای ring/base/size را ذخیره و شیء تکمیل را سیگنال می‌کند (`FUN_ffffffff806fa9b0`). **هیچ فراخوانی A53MM، هیچ خواندن owner، هیچ قفلی در هیچ‌جای این dispatch نیست.** قفل TMR و مسیر SysMail توسط این شاخه لمس نمی‌شوند.

## 3. مدل مالکِ دسترسی A53MM

### global ی مالک

`DAT_ffffffff83c88638` = PID ی «current owner» ی وضعیت دسترسی A53MM (`a53mm_context.current_owner`، فایل منبع `sys/mp4/x86/kernel/modules/a53mm/a53mm.c`).

- **نوشته‌ها** (از 81 ارجاع): `a53mm_module_load` (`0xffffffff80a2f9f7`)، `FUN_ffffffff80a30220` (`0xffffffff80a30604`)، `FUN_ffffffff80a33610` (`0xffffffff80a33834`)، `a53mm_restore_context_locked` (`0xffffffff80a33cdc`)، `FUN_ffffffff80a33da0` (`0xffffffff80a340c8`).
- `a53mm_restore_context_locked` (`0xffffffff80a33da0`، دیاگ‌های `@@@ a53mm_restore_context_locked @@@`، `A53MM_STATE_SWAPPING_IN`) می‌گذارد `DAT_ffffffff83c88638 = *(int *)(*(long *)(proc + 8) + 0xbc)` — یعنی مالک، PID ی پروسه‌ای می‌شود که کانتکست A53MM اش swap in می‌شود. این مسیر چرخهٔ حیات پروسه است، نه ioctl.

### `a53mm_lock_region_with_pid` (`0xffffffff80837680`)

معناشناسی اصلاح‌شده (نقشهٔ گزارش پیشین این را معکوس کرده بود):

1. هم‌ترازی صفحهٔ 16 کیوبایتیِ `addr`/`size` را می‌خواهد (`& 0x3fff == 0`)، وگرنه `EINVAL`.
2. می‌خواهد PID ی فراخواننده از قبل با `DAT_ffffffff83c88638` برابر باشد:

```
ffffffff80837753  44 39 3D DE 0E 45 03  CMP  dword ptr [0xffffffff83c88638], R15D
ffffffff8083775a  75 3E                 JNZ  0xffffffff8083779a        ; «pid is not current owner» -> EINVAL
```

3. پروسه را lookup می‌کند، اگر `proc + 0x3150` (priv_on_exit_done) غیرصفر باشد رد می‌کند، بازهٔ VA را با مرزهای VM ی پروسه اعتبارسنجی می‌کند، سپس قفل درونی mapper را صدا می‌زند (`FUN_ffffffff80837900`).

**نتیجه: تابع بدون مالکیتِ قبلی no-op است. صدا زدنش با PID ی پیلود به همان شکل `EINVAL` برمی‌گرداند.** برای دورزدن بررسی مالکیت بدون لمس global ی owner، `JNZ` در `0xffffffff8083775a` (آفست فایل `0x63775A`) را به `90 90` پچ کن.

### dispatcher ی ioctl ی A53MMSYS (`a53mmsys_ioctl_dispatch`)

شاخه‌هایی که global ی owner را می‌خوانند و اجرایش می‌کنند (`DAT_ffffffff83c88638 == curpid`، خطای `0x23` وگرنه):

| فرمان | اثر |
|---|---|
| `0xc008b509` | toggle ی suspend/resume ی mapper برای owner |
| `0xc010b50b` | copyout ی snapshot ی mapper ی 0x200 بایتی (gated ی owner) |
| `0xc018b508` | ترجمهٔ PA برای owner (از فیلدهای budget ی `m_gameBudgetPA_2M` استفاده می‌کند) |
| `0xc020b501` | wrapper ی قفل/بازکردن ناحیه → `a53mm_lock_region_with_pid` / `a53mm_unlock_region_with_pid` |

فرمان‌های دیگر (`0xc004b50c` خواندن owner، `0xc018b506`/`0xc018b507`/`0xc020b506`/`0xc020b50a`/`0xc028b502`/`0xc028b505`/`0xc070b503`) مسیرهای وضعیت/متادیتا/ادمین بدون مقایسهٔ owner هستند.

## 4. مسیرهای task ی A53IO هیچ قفلی نمی‌خواهند

audit ی cross-reference ی `DAT_ffffffff83c88638` **صفر ارجاع** از ماژول A53IO نشان می‌دهد (`a53io_enqueue_async_request` در `0xffffffff807c0670`، `a53io_wait_completion` در `0xffffffff807c0080`، `a53io_decrypt_block_submit` در `0xffffffff8089ac30`، `a53io_decompress_kblocks` در `0xffffffff8089b2e0`). پس زنجیره‌های submit ی دیررپت (`0x21`) و Kraken (`0x28`) بدون هیچ مالکیت A53MM قابل‌رانندگی‌اند.

## 5. SysMail ی `0x19` — دست نزن

`sceSblMp4SetDvmSdpControl2` (`0xffffffff80e43340`) یک پیام 16 بایتی با سلکتور `0x19` می‌سازد و از طریق `FUN_ffffffff807b44a0` (SecReg/SysMail، ترنسپورت 2) می‌فرستد، سپس بافر را پاک می‌کند. NOP-کردن این فراخوان ریسک واگرایی وضعیت سمت PSP دارد (پانیک ممکن). توصیه پابرجاست: سر جایش بگذار.

## 6. پیکربندی حداقلی no-lock

| # | اقدام | VA | آفست فایل | بایت‌ها |
|---|---|---|---|---|
| 1 | گیت → همیشه true | `0xffffffff80d178df` | `0xB178DF` | `83 F9 03` → `EB 10` |
| 2 | global ی owner → PID ی پیلود | `0xffffffff83c88638` | `0x1C88638` | نوشتن dword (داده، نه کد) |

### جایگزین جراحی فقط برای `0x8014410d` (بدون پچ گیت، شعاع برخورد صفر)

اعتبارسنج `FUN_ffffffff802b86b0` حل شد (ببین §7): بدنهٔ تابع **padding ی INT3 در تصویر 13.60 ی شِپ‌شده است** (در برابر ELF ی خام در آفست فایل `0xB86B0` تأیید شد، نه یک مصنوع import ی Ghidra). پس `CALL` از `mp4_ioctl_dispatch` به INT3 اشاره می‌کند — مسیر `0x8014410d` در شکل تحویل روی هر نوع هاردور کد مرده است. پچ جراحی سه دستورالعمل داخل `mp4_ioctl_dispatch` را جایگزین می‌کند و گیت مشترک را دست‌نخورده می‌گذارد:

| # | دستورالعمل | VA | آفست فایل | اصلی | پچ | اثر |
|---|---|---|---|---|---|---|
| 1 | gate-result ی `JZ EINVAL` | `0xffffffff80e42613` | `0xC42613` | `0F 84 B3 01 00 00` | `90` ×6 | نتیجهٔ گیت نادیده گرفته می‌شود |
| 2 | `CALL` ی اعتبارسنج | `0xffffffff80e42624` | `0xC42624` | `E8 87 60 47 FF` | `90` ×5 | فراخوانی INT3 حذف می‌شود (اجباری — ببین §7) |
| 3 | validator-result ی `JZ EINVAL` | `0xffffffff80e4262b` | `0xC4262B` | `0F 84 9B 01 00 00` | `90` ×6 | `AL` ی کهنه دیگر کشنده نیست (`EAX` در `0xffffffff80e42631` دوباره بار می‌شود) |

فقط با این سه NOP، شاخهٔ `0x8014410d` کاملاً باز می‌شود **بدون** پچ گیت مشترک DevKit و **بدون** هیچ نوشتن owner ی A53MM. نوشتن owner (اقدام #2 در جدول اصلی) فقط اگر پیلود ioctlهای mapper ی A53MMSYS را هم براند لازم می‌ماند.

### گیت ی `mp4_device_open` (`0xffffffff80e428a0`)

`mp4_dispatch_log.txt` (objdump ی پارتنر) یک نقطهٔ پچ چهارم بالادستِ dispatcher را سر و کله زد: مسیر باز شدن دستگاه. جریان:

```
0xffffffff80e428b8  call FUN_ffffffff80819080     ; بررسی cred/priv (rcx+0x140)
0xffffffff80e428c2  je   fail (return 1)
0xffffffff80e428ca  call FUN_ffffffff807f2cc0     ; بررسی فلگ‌های debug ی کرنل (0x8102 / 0xA202)
0xffffffff80e428cf  je   0xffffffff80e4290e       ; debug فعال → همهٔ گیت‌های HW را رد شو
0xffffffff80e428d3  call FUN_ffffffff807f3050
0xffffffff80e428d8  jne  fail
0xffffffff80e428dc  call FUN_ffffffff807f30c0
0xffffffff80e428e5  call FUN_ffffffff80d17920     ; sel == 4
0xffffffff80e428ee  call mp4_ioctl_8014410d_gate  ; sel == 3 || 4
0xffffffff80e428f7  call FUN_ffffffff80d178b0     ; sel == 2 (سومین نوع HW)
0xffffffff80e42900  call FUN_ffffffff80cdc9a0(0x7d)  ; بررسی priv
0xffffffff80e4290e  <موفقیت: set ی softc 0x850 = 1، بایت 0x4e1 = 1، return 0>
```

معناشناسی گیت‌ها تأیید شد: `FUN_ffffffff80d178b0` = `return (sel == 2)`؛ `FUN_ffffffff807f2cc0` = بررسی فلگ‌های debug در برابر `0xffffffff81c6c068` (`== 0x8102 || == 0xA202`). روی ریتیل هر گیت HW رد می‌کند.

پچ (1 بایت): `0xffffffff80e428cf`، آفست فایل `0xC428CF`: `74 3B` → `EB 3B` — همیشه مسیر debug-فعال را بگیر، با پریدن از روی بررسی cred و هر سه گیت هاردور به‌علاوهٔ بررسی priv. بایت‌های اصلی در `mp4_dispatch_log.txt` تأیید شدند؛ در `src/main.c` گنجانده شده (`apply_nolock_patches`، restore پشتیبانی می‌شود).

اختیاری: bypass ی بررسی-owner داخل `a53mm_lock_region_with_pid` (`0xffffffff8083775a`، `75 3E` → `90 90`) اگر پیلود پچ کد را به نوشتن داده ترجیح دهد. توجه: نوشتن داده در swap-out ی کانتکست A53MM دوباره له می‌شود؛ اگر پیلود کار mapper ی طولانی‌مدت می‌کند، hook کردن `a53mm_restore_context_locked` یا بازنویسی global بعد از هر swap را ترجیح بده.

### چه چیزهایی را پچ نکنیم

| هدف | دلیل |
|---|---|
| `sceSblMp4SetDvmSdpControl2` / سلکتور SysMail ی `0x19` (`0xffffffff80e43340`) | واگرایی وضعیت سمت PSP؛ پانیک ممکن |
| رابط هاردوری TMR | قفل نوشتن سمت-x86 از 5.00؛ رویکرد قدیمی `pwn_mp4` دیگر viable نیست |
| خودِ مسیر `JNZ` ی گیت | زائد — پچ ی `EB 10` از قبل return 1 را اجباری می‌کند |

## 7. آیتم‌های باز / هشدارها

- `FUN_ffffffff802b86b0` (اعتبارسنجِ فراخوانی‌شده میان گیت و setup ی ring در شاخهٔ `0x8014410d`) — **حل شد**: آدرس فقط بایت‌های `0xCC` را در تصویر بارگذاری‌شده دارد، و ELF ی خام در آفست فایل `0xB86B0` تأییدش می‌کند (mapping ی sanity-checkشده در برابر `a53mm_lock_region_with_pid` در `0x637680` که دقیقاً با Ghidra match است). تابع از build ی 13.60 حذف (strip) شده در حالی که call site اش باقی مانده. نتیجه: مسیر `0x8014410d` به شکل تحویل مرده است؛ `CALL` ی اعتبارسنج باید NOP شود تا شاخه کار کند (جدول پچ جراحی در §6).
- `FUN_ffffffff8085a970` = `build_g6metadata_pkg`: wrapper ی لاغری که ioctl ی vnode ی `0x2048bd01` (`APR_BUILD_G6METADATA`) را از طریق op ی vnode ی DevPFS صادر می‌کند، که descriptor ی `0x80`-بایتی را پر می‌کند. پس Plan B («خودمان ioctlها را بفرستیم») دو فراخوانی از طریق vnode ی DevPFS می‌خواهد: build (`0x2048bd01`) سپس push-to-A53 (`0x2080b068`).
- پچ «always success» ی `DEVPFS_A53IOC_BUILDMETADATA` (`0x2080b068`) بافر خروجی `0x80`-بایتی را در مسیر موفقیتِ ساختگی uninitialized می‌گذارد؛ کد پایین‌دستی آن فیلدهای خروجی را می‌خواند (`local_b0`، اندازه‌های `local_b8`/`local_a8`/`local_98` در `devpfs_bind_packages`). قبل از ارسالِ آن مسیر اعتبارسنجی کن.
- هشدار گزارش پیشین پابرجاست: نتایج `devpfs_bind_packages` (فراخوانی‌های bind ی `FUN_ffffffff8089c230`/`FUN_ffffffff8089c5f0`) از شاخهٔ ioctl جداست.

## آدرس‌های کلیدی

| شیء | VA | آفست فایل* |
|---|---|---|
| گیت DevKit | `0xffffffff80d178d0` | `0xB178D0` |
| نقطهٔ پچ گیت (`CMP ECX,3`) | `0xffffffff80d178df` | `0xB178DF` |
| سلکتور نوع هاردور | `0xffffffff81af446c` | `0x1AF446C` |
| dispatch ی ioctl ی MP4 | `0xffffffff80e42430` | `0xC42430` |
| اسکالر ی `0x8014410d` | `0xffffffff80e425d8` | `0xC425D8` |
| global ی owner ی A53MM | `0xffffffff83c88638` | `0x1C88638` |
| owner-write (بازیابی کانتکست) | `0xffffffff80a33da0` / نوشتن در `0xffffffff80a340c8` | `0x833DA0` / `0x8340C8` |
| Owner CMP در lock_region | `0xffffffff80837753` | `0x637753` |
| نقطهٔ پچ owner ی JNZ | `0xffffffff8083775a` | `0x63775A` |
| `a53mmsys_ioctl_dispatch` | `0xffffffff80a35640` (ورودی تقریبی) | - |
| `sceSblMp4SetDvmSdpControl2` | `0xffffffff80e43340` | `0xC43340` |
| `a53io_decrypt_block_submit` | `0xffffffff8089ac30` | `0x69AC30` |
| `a53io_enqueue_async_request` | `0xffffffff807c0670` | `0x5C0670` |
| `a53io_wait_completion` | `0xffffffff807c0080` | `0x5C0080` |

\* آفست فایل = VA - `0xffffffff80200000`.

## محدودیت‌های شواهد

- فقط تحلیل استاتیک؛ هیچ تأیید runtime، هیچ اجرای پیلود، هیچ دسترسی به حافظهٔ محافظت‌شده.
- `FUN_ffffffff802b86b0` حل‌نشده باقی می‌ماند (مرزهای تابع در Ghidra خراب).
- گزاره‌های خواهر DevKit (خانوادهٔ `0xffffffff80d17900`) توسط پیکربندی توصیه‌شده پچ نمی‌شوند؛ گیت‌های دیگر در جای دیگرِ کرنل همچنان CEX را رد خواهند کرد. گسترهٔ پچ دوبایتی مسیر `0x8014410d` ی `mp4_ioctl_dispatch` و ~100 فراخوانندهٔ عمومی گیت است که فقط «is devkit» ی true می‌خواهند.
