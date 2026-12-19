// Minimal PS5 homebrew test ELF for our jitshm ELF loader.
//
// Calling convention (minimal first test, matches elf_loader.js):
//   entry(notify_fn, request)
//     rdi = notify_fn  (sceKernelSendNotificationRequest, from native_context.targets.notify_fn)
//     rsi = request    (a 0xc30 buffer the loader allocated + zeroed)
// It fills the notification request, shows an on-screen toast, and returns a magic value.
//
// Built as a freestanding static-PIE so it carries a PT_LOAD + PT_DYNAMIC with
// R_X86_64_RELATIVE relocations (exercises the loader's relocation path).
typedef unsigned long  u64;
typedef unsigned int   u32;
typedef unsigned char  u8;

typedef u64 (*notify_t)(u64, u64, u64, u64);

static const char g_msg[]  = "Homebrew ELF ran via our loader! :3";
static const char g_icon[] = "cxml://psnotification/tex_icon_system";

// A mutable pointer table in .data holds absolute addresses, so in a PIE each
// entry needs a R_X86_64_RELATIVE relocation. Reading the strings through this
// table proves the loader rebased the relocs (else the text is garbage).
const char *g_tab[2] = { g_msg, g_icon };

static void scopy(u8 *d, const char *s) { while (*s) *d++ = (u8)*s++; *d = 0; }

u64 hb_entry(notify_t notify, u8 *request) {
  *(u32 *)(request + 0x10) = 0xffffffff;
  *(u32 *)(request + 0x2c) = 1;
  scopy(request + 0x2d,  g_tab[0]);
  scopy(request + 0x42d, g_tab[1]);
  notify(0, (u64)request, 0xc30, 0);
  return 0x1337c0de;
}
