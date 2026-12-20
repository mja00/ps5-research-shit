# دیررپت XTS ی A53IO (Stage 3) — فریم‌ور 13.60

همراهِ `DEVKIT_GATE_AND_A53MM_NOLOCK_ANALYSIS_13.60_FA.md`. مسیر رمزنگاری A53IO ی
استفاده‌شده توسط پیلود بعد از مجموعه پچ‌ها را مستند می‌کند. همهٔ آفست‌ها به‌صورت
استاتیک در پروژهٔ Ghidra ی `secret` / `kernel_13.60.elf` تأیید شده‌اند.

## یافتهٔ کلیدی

`a53io_decrypt_block_submit` **در کرنل است و در ring-0 قابل‌فراخوانی** — درخواست 0x21
هرگز از یک ABI ی کاربر عبور نمی‌کند. پیلود مستقیم صدا می‌زند؛ هیچ ساخت ساختارِ درخواستی
لازم نیست (تابع خودش می‌سازد، bounce-buffer می‌کند، در صف می‌گذارد، و handle برمی‌گرداند).
در این مسیر **هیچ بررسی مالکیتِ دسترسی وجود ندارد** (auditشده روی هر 81 ارجاع به global ی owner ی a53mm).

## اهداف فراخوانی ring-0 (VA — پایهٔ `0xffffffff80200000`)

| Helper | VA | آفست فایل | یادداشت |
|---|---|---|---|
| `a53io_decrypt_block_submit` | `0xffffffff8089ac30` | `0x69AC30` | submit، یک handle برمی‌گرداند |
| wait/تکمیل | `0xffffffff8089e1a0` | `0x69E1A0` | کد وضعیت + مقدار payload برمی‌گرداند |
| گرفتن ایندکس XTS | `0xffffffff80da3920` | `0xBA3920` | فراخواننده فیلد `+0x474` از گرهٔ PFS را به‌عنوان سلکتور می‌دهد |
| آزادی ایندکس XTS (1) | `0xffffffff805e65e0` | `0x3E65E0` | `release(1, index & 0xFFFF)` |
| آزادی ایندکس XTS (2) | `0xffffffff805e6a20` | `0x3E6A20` | `release2(index & 0xFFFF, 2)` |

## امضاها

```c
int a53io_decrypt_block_submit(u64 src, u64 size, u64 dst,
                               struct a53io_xts_desc *desc,
                               u64 keydesc, u32 param6, u32 *out_handle);

int a53io_wait(u32 handle, u16 *out_sc, u32 *out_val);   /* wrapper روی 0x69E1A0 */

int a53io_get_xts_index(u32 sel, u32 *out_index);
int a53io_put_xts_index(u32 index);                      /* آزادی دو-مرحله‌ای */
```

## descriptor ی XTS (16 بایت، روی stack توسط فراخوانندهٔ مجاز ساخته می‌شود)

```c
struct a53io_xts_desc {
    uint32_t tag;        /* 0x0C — از بررسی سمت submit می‌گذرد (*p & 0x7B) == 8 */
    uint32_t key_index;  /* از helper ی acquire */
    uint64_t start_idx;  /* ایندکس شروع بلوک */
};
```

اعتبارسنجی سمت submit (از `a53io_decrypt_block_submit`): dword ای که آرگومان descriptor
به آن اشاره می‌کند باید `(*p & 0x7F) == 5 || (*p & 0x7B) == 8` را برآورده کند؛ tag ی
`0x0C` شرط دوم را برآورده می‌کند (`0x0C & 0x7B == 8`).

## محدودیت‌ها و رفتار

- `src`/`dst` باید 16 کیوبایت align باشند. اگر align نباشد **و** `size < 0x10001`، تابع
  به‌طور شفاف از طریق pool ی A53IO bounce-buffer می‌کند (alloc ی `FUN_ffffffff807bc0c0`،
  free ی `FUN_ffffffff807bc1b0`) و قبل از تکمیل کپی برمی‌گرداند.
- اندازه‌های = `0x10001` با آدرس‌های align‌نشده رد می‌شوند (`EINVAL`).
- `keydesc` (حالت کلید خام): اشاره‌گر به `{u32 flags; (pad); u64 key_ptr}`. دو بیت بالا
  `0b01` → آماده‌سازی کلید 8 بایتی، وگرنه 32 بایت (`FUN_ffffffff807bc3b0`). `0` = کلید از
  جدول ایندکس XTS می‌آید.
- هدر درخواست (داخلی ساخته می‌شود): type ی `0x21`، اشاره‌گر payload، slot id، pid ی
  پروسهٔ thread ی فراخوان، curthread، اشاره‌گر cred. ناحیهٔ payload
  (فقط مرجع، دستی نسازید): `+0x60` یعنی src_pa، `+0x68` یعنی size، `+0x70` یعنی dst_pa،
  `+0x78` یعنی desc ptr، `+0x80` یعنی keydesc ptr، `+0x88/+0x90` اصلی‌های bounce.

## جریان پیلود (آینهٔ `ppfs_a53io_decrypt_test` یعنی `0xffffffff80da3be0`)

```
1. key_index = a53io_get_xts_index(sel, &key_index)
2. desc = { tag: 0x0C, key_index, start_idx }
3. rc = a53io_decrypt_block_submit(src, size, dst, &desc, 0, 0, &handle)
4. rc = a53io_wait(handle, &sc, &val)          /* sc == 0 → موفقیت */
5. a53io_put_xts_index(key_index)              /* همیشه، حتی در شکست */
```

در `src/main.c` پیاده‌سازی شده به‌عنوان: `a53io_get_xts_index`، `a53io_decrypt_block`،
`a53io_wait`، `a53io_put_xts_index`، و ترکیبی `a53io_decrypt_run(src, size, dst, sel, start_idx, &sc, &val)`.

## زنجیرهٔ کامل (stageهای 1→3)

```
پچ‌های کرنل (4 سایت، src/main.c یعنی apply_nolock_patches)
  → مسیر پچ‌شدهٔ mp4_device_open (دستگاه روی هر نوع HW باز می‌شود)
  → DevPFS: ساخت 0x2048bd01 → push ی 0x2080b068 (run_devpfs_stage)
  → a53io_decrypt_run (type ی 0x21) — بدون owner ی a53mm، بدون gate، بدون lock
```

## محدودیت‌های شواهد

- فقط تحلیل استاتیک؛ رفتار روی هاردور تا اولین run تأییدنشده.
- `param6` در تنها call site ی auditشده مقدار `0` دیده شد؛ معناشناسی تأییدنشده.
- رفتار اتمام bounce-pool زیر submitترهای هم‌زمان audit نشده.
