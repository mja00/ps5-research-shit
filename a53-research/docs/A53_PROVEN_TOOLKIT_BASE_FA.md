# کمپاین A53 — پایهٔ ابزارهای اثبات‌شده
**تاریخ:** 2026-11-17 · **فریم‌ور:** 13.60 ریتیل · **هدف:** مرجعِ تمیزِ واحد از هر ابزار/مسیرِ اثبات‌شده، به‌تفکیک مسیر حمله. قبل از ساختن هر چیز جدید این را بخوان. هر چیز اثبات‌نشده با `[U]` برچسب خورده و هر چیز مُرده در §6 است (دوباره آزمایش نکن).

---

## 1. مسیرهای اثبات‌شده

### مسیر A — x86 → DRAM ی host (مسیر خواندن dmap) ✅ اثبات‌شده
قوی‌ترین پایماپی که داریم. خواندن ring-0 کرنل از هر RAM ی که کرنل مپ می‌کند.

| پایماپ | کجا | وضعیت |
|---|---|---|
| `resolve_kernel_base()` | patch_engine.h | ✅ امن برای KASLR، در هر boot اندازه‌گیری می‌شود |
| `apply_nolock_patches()` | patch_engine.h | ✅ 4 سایت، idempotent، چک auto-revert |
| `kread(addr, buf, n)` / `kwrite` | patch_engine.h | ✅ RW ی کرنل هر جا |
| `measure_dmap_base(mypid, &pml4_pa)` | runnerها | ✅ `pm_pml4 - pm_cr3`، در هر boot رندوم |
| `walk_present(base, pml4_pa, va)` | runnerها | ✅ گیت ایمنی MCE (اجباری قبل از هر خواندن dmap) |
| `kernel_copyout(base \| pa, buf, len)` | کتابخانه | ✅ **238 مگابایت اثبات‌شده** (run ی pt1) |

**PAهای host اثبات‌شدهٔ قابل‌خواندن (13.60، یک boot):**
| PA | چیست | وضعیت |
|---|---|---|
| `0x1c000000` (4 مگابایت) | privdram = staging ماژول‌های کرنل x86 | ✅ دادهٔ غیرصفر |
| `0x06800000` (8,3 مگابایت) | MMPrivate — حلقهٔ شمارنده‌های زندهٔ کنترلرها | ✅ (0x200000-0x8080000 دامپ شد) |
| `0x0a200000` / `0x0ba00000` | admincmdbuf / MMTrcTail | ✅ مقادیر زندهٔ کوچک |
| `0x54000000` (64 مگابایت) | استخر «pagetable» — 356 صفحه PT واقعی + poison ی `0x12` | ✅ دامپ کامل |
| `0x58000000` (192 مگابایت) | «pagetable2nd» — صفحات PT + **60 مگابایت تودهٔ high-entropy** | ✅ دامپ کامل |
| `0x7f800000` (64 کیلوبایت) | rings | ✅ descriptorها در حالت سکون |
| `0x47f200000` (320 کیلوبایت) | MMDriverParam — blob ی 100% high-entropy | ✅ |
| `0xfdd88000` (16 کیلوبایت) | iommummio — سایهٔ رجیسترهای IOMMU | ✅ |
| **`0x800000000`** | نمای x16 از LMA ی A53 یعنی `0x80000000` | ✅ **LIVE** (4 کیلوبایت صفر + 60 کیلوبایت high-entropy، صفر prologue) — محتوا کدِ متن‌آشکار نیست |

### مسیر B — x86 → SRAM ی A53 (ترنسپورت debug ی SDBGP) ✅ اثبات‌شده
| پایماپ | کجا | وضعیت |
|---|---|---|
| `a53_context_init()` / `a53_read_raw(ctx, off, dst, len)` | a53_kernel_lib.c | ✅ پنجرهٔ `[0, 0xC0000)`، mem_type پیش‌فرض `PA_TO_EL3` |
| حلقهٔ chunk ی 4 کیلوبایتی → کپچر کامل | runnerها | ✅ 768 کیلوبایت کپچر ×3 (دو دستگاه، cross-validated) |
| جدول spec/فرمان‌ها | SRAM ی `[0, 0x28000)` | ✅ ساختار دیکودشده {sram_offset, cmd, handler} |
| `a53_write` (حلقهٔ تأیید 16B) | کتابخانه | `[U]` rc=-1 تمیز در آخرین run — انکودینگ یا گیت سمت A53 |

### مسیر C — ماتریس mem_type (پنجره‌های ترنسپورت debug) ⚠️ جزئی
| mem_type | به چه چیزی رسید | وضعیت |
|---|---|---|
| `0x020100` (PA_TO_EL3) | فقط SRAM ی `[0,0xC0000)` | ✅ اثبات‌شده |
| `0x020000` | در آدرس‌های پایین قابل‌خواندن؛ **در MMIO ی Syshub یعنی `0x03230000` و DRAM ی G6 رد شد** | ⚠️ جزئی |
| `0x020200` | همان پروفایل | ⚠️ جزئی |
| انواع ناشناخته | **اهرم** — enum کامل در handlerهای `deci5s_sdbgp_context_*` ی 1.00 با سیمبل است | `[U]` دیکود بعدی |

### مسیر D — فراخوانی‌های تابع کرنل ring-0 ✅ دیکودشده، آمادهٔ رانندگی
| هدف | VA (13.60) | گیت |
|---|---|---|
| زنجیرهٔ `a53io_decrypt_run` (XTS ی type ی `0x21`) | `a53io_decrypt_block_submit` یعنی `0xffffffff8089ac30` | **هیچ بررسی owner** — با audit ی 81-ارجاعی اثبات شد |
| دی‌فشرده‌سازی Kraken (type ی `0x28`) | `a53io_decompress_kblocks` یعنی `0xffffffff8089b2e0` | بدون بررسی owner |
| `a53mm_give_direct_mem_to_mapper(pid,va,len,align,mode,out)` | `0xffffffff80a196b0` | حلقهٔ PTE + secure-mail ی "AmmGiveDmem" ی 0x51 |
| ioctl ی `0xC030AC02` روی /dev/a53mm | بازهٔ VA ی host → mapper ی A53 | «the host retains its VA and can access the same bytes directly» |
| ioctlهای a53mmsys | `0xC004B50C` یعنی owner، `0xC010B504` یعنی unmap، `0xC018B507` یعنی لیست (rec ی 0x28 از MMPrivate)، `0xC018B508` یعنی ترجمهٔ PA ی A53↔host | gated ی owner جایی که ذکر شده |
| مرحلهٔ DevPFS | build ی `0x2048bd01` → push ی `0x2080b068` (`run_devpfs_stage()`) | در src/main.c پیاده‌سازی شده |

### مسیر E — runnerهای پیلودِ اثبات‌شده (هر run چه برقرار کرد)
| پیلود | چه چیزی اثبات کرد | فایل‌ها |
|---|---|---|
| `dram2` / `dramdump` | ماتریس dmap؛ gating ی phys_avail؛ 19 ELF ی ماژول کرنل x86 در privdram | a53-*dmap.bin |
| `pt1` | دامپ 238 مگابایتیِ تخصیص‌ها (دنیای A53) | a53-pt-*.bin |
| `open1` | خواندن زندهٔ a53mm_context → نقشهٔ تخصیص {نام، PA، اندازه، KVA} | a53mm-ctx-*.bin |
| `mmu0` | ماتریس پروب 6-PA؛ بیس‌لاین رد Syshub؛ بیس‌لاین SRAM؛ el3loader_x16 ی LIVE | a53-mmu0-*.bin |
| `firmware_6` | extents ی DRAM ی ctrl (جداول رکورد تخصیص، stride ی 0x178) | a53-ctrl-*.bin |
| `tlb`/`tlb2` | GET_SYSHUB_TLB = پاسخ ساختاری خالی | a53-tlb-*.bin |
| `coredump` ×3 | /dev/mp4/dump = فقط ترنسپورت ioctl (START/ALTER_STATE/FINISH) | a53-dump-*.bin |

## 2. آفست‌های کلیدی (13.60، RT-تأییدشده — لیست اصلی: `src/kernel_offsets_1360.h`)

```
پایهٔ image: kdata_base - 0xCC0000 (runtime؛ resolve_kernel_base() با KASLR کنار می‌آید)
a53mm_context        image+0x3A88318  (0x9a0 بایت: +0x118 وضعیت، +0x320 owner، +0x790 lock، +0x850 فلگ opened)
A53MM_GIVE_DMEM      image+0xA196B0   (VA ی Ghidra یعنی 0xffffffff80a196b0)
A53MM_DISPATCH       image+0xA34340   A53MM_CALL_IND یعنی 0xA19AA0
mp4_device_open      VA ی 0xffffffff80e428a0  نقطهٔ پچ ی 0xC428CF (74 3B -> EB 3B)
4 سایت پچ            0xC42613 / 0xC42624 / 0xC4262B / 0xC428D1 (patch_engine.h را ببین)
سلکتور HW            image+0x18F446C  (devkit = 3)
رجیسترهای Syshub TLB PA ی A53 یعنی 0x03230000 (62 ورودی ×0x10؛ status در +0x3e0؛ attr در +0x4d8)
TMR: sceSblTmrMap    VA ی 0xffffffff80808080؛ جدول زنده image+0x36E10E0 (32 slot ×0x28)
حلقهٔ PTE (mapper)   a53mm_context+0x440
allproc              image+0x3599E80 (walk: +0xBC یعنی pid، +0x200 یعنی vmspace، +0x308 یعنی pml4، +0x310 یعنی cr3)
```

## 3. ساخت و ارسال (حلقه‌ای که کار می‌کند)

```powershell
# build (toolchain ی عمومی — قاعدهٔ پیلودهای ارسالی)
cd a53_kernel_lib
powershell -ExecutionPolicy Bypass -File build.ps1 -Main main_X.c -OutElf a53_X.elf

# بسته‌بندی (قرارداد dl/: elf خام + zip فقط-سورس)
Copy-Item a53_X.elf ..\workbench\dl\a53_X.elf
Compress-Archive main_X.c, a53_kernel_lib.h, a53_kernel_lib.c, ..\src\patch_engine.h, ..\src\kernel_offsets_1360.h -> ..\workbench\dl\a53_X.zip

# اجرا (تستر)
ncat 192.168.1.73 9021 < a53_X.elf
# خروجی: کنسول کامل + کپچرهای /data/*.bin
```
قواعد: یک پیلود در هر چرخه، شماره‌دار (خانواده_N، تستر بالاترین را می‌گیرد)؛ zip = فقط سورس‌ها؛ ELF خام در `dl/`؛ reboot کامل بعد از هر پیلود با خطای منبع.

## 4. اهرم‌های فعال (رتبه‌بندی‌شده، با گیتشان)

1. **دیکود enum ی mem_type** (آفلاین، handlerهای `deci5s_sdbgp_context_*` ی 1.00) → پنجرهٔ debug ای که به MMIO ی A53 یعنی `0x03230000` + DRAM ی G6 می‌رسد. *گیت: نوع را نام ببر، سپس پروب کن.* — اهرمِ هدفِ dump-via-debug.
2. **قناری mmu1** = save → تغییر «یک» ورودی مسیریابی از مسیر مجاز (secure-mail ی SetTlbs با sel ی 0x16 / حلقهٔ PTE ی mapper) → اجرای دوباره Partهای 2/5 ی mmu0 → اندازه‌گیری دلتا → restore. *گیت: فقط بعد از اینکه اهرم 1 مسیر قابل‌نوشتن را نام برد.*
3. **پروب bypass ی PASID ی S-15 ی ZCN** (یافته‌های امنیتی) — بیت 26 ی فرمان PASID را override می‌کند؛ + شمارش KMB ی S-17 (خطاهای دسترسی غیرمجاز قابل‌بازیابی‌اند) = کانال chosen-plaintext به key slotها. *گیت: اول دیکود استاتیک.*
4. **تزریق Plan C** — فراخوانی `a53mm_give_direct_mem_to_mapper` در کرنل؛ کاملاً دیکودشده، در صورت نیاز قابل‌ساخت. مسیر پشتیبان، بدون وابستگی.

## 5. قبل از ساختن بدان (وضعیت نقشه)

- بایت‌های DRAM ی G6 ی قابل‌مشاهده از x86 **متن‌آشکار نیستند** (el3loader_x16 = high-entropy، بدون ARM64) — کاندید رمزشده-at-rest یا ناهمگونی هویت ناحیه. خواندن G6 بیشتر از طریق dmap چیفرت می‌دهد، نه فریم‌ور.
- سرِ سکشن `.text.el3.loader` ی مرجع 1.00 = تصویر جداول stage-1 ی MMU ی لودر (descriptorها → `0x88001000..0x88005000`، blockها → `0x80000000`/`0xc0000000`).
- استخر `pagetable` (0x54000000) = جداول mapper/پل (host↔A53)، نه MMU ی اجرای A53؛ هدف غالب `0x80100000000`.
- گیت open ی a53mm: fdopen ی درایور بی‌قید 0 برمی‌گرداند؛ EBUSY = لایهٔ policy ی بالادست.
- SRAM: نواحی کد پایدار؛ ~9 بازهٔ صفحه (0x016000..0x0c0000) = دادهٔ runtime ی زنده (بین کپچرها تغییر کرد). **سشن‌های تست را سریالی کن** — یک سشن موازی ممکن است وضعیت کنسول را تغییر داده باشد.

## 6. اثبات‌شده که مُرده — دوباره آزمایش نکن ❌

| مسیر | نتیجه | کِی |
|---|---|---|
| نماهای مستقیم G6 (`0x88100000`، `0x88400000`، `0x884200000`+ مستقیم) | ALL-FF | چندین بار اندازه‌گیری شد |
| ریشهٔ `0x88000000` (مستقیم و x16) از طریق dmap | ALL-FF | mmu0 |
| MMIO ی Syshub با mem_typeهای 0x020000/0x020200/0x020100 | رد شد (0xffffffff) | mmu0 |
| فرمان GET_SYSHUB_TLB | ساختاری خالی `{0x10, 0}` | tlb/tlb2 |
| scheduleهای کلید AES همه‌جا (SRAM + 238 مگابایت DRAM، هر دو ترتیب) | منفی | keyfind ×2 |
| EBUSY ی open ی a53mm به‌عنوان مشکل درایور | گیت بالادست است (fdopen ی 0 برمی‌گرداند) | استاتیک + open1 |
| خواندن‌های sdbgp ی DRAM در runهای تولیدی | سکوت ترنسپورت | Run 2 |
| پیلودهای وابسته به تایمینگ (polling/suspend) | 3 کنسول کرش کرد | سشن 5 |

## 7. کتاب‌های جریان کار (مراجعِ اول برای خواندن)

- `A53_MMU_UNLOCK_PLAN_FA.md` — نقشهٔ بازکردن قفل + وضعیت STRIKE 4
- `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_FA.md` — دفتر کلِ دامنه‌های آدرس
- `A53_KERNEL_INTERFACE_MAP_FA.md` — هر رابط کرنل↔A53
- `A53_SECURITY_FINDINGS_FA.md` — 18 یافته (S-15/S-17 = اهرم رمزنگاری)
- `TEST_LOG_13.60_FA.md` — هر چه تست شد، شکست خورد، دیکود شد (S1-S6)
- `docs/*_EN.md`، `docs/*_FR.md` — نسخه‌های انگلیسی/فرانسوی اسناد هسته
| پیمایش enum mem_type (256 نوع 0x02XX00) | فیلد نادیده گرفته می‌شود - گیت آدرس را در handler خواندن A53 بررسی می‌کند | STRIKE 5 (پیگیری mmu0) |
