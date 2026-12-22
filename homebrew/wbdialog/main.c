// Opens the probe page in the web-browser common dialog so it runs inside COMMON_DIALOG_2 (NPXS40093).
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <ps5/klog.h>

#ifndef PS5_URL
#define PS5_URL "https://manuals.playstation.net/document/en/ps5/index.html"
#endif

#define COMMON_DIALOG_MAGIC 0xC0D1A109u

typedef struct {
  uint64_t size;
  uint8_t reserved[36];
  uint32_t magic;
} CommonDialogBaseParam;

// Layout from SharpProspero's PS5 interop (328 bytes, url at +64).
typedef struct {
  CommonDialogBaseParam base;
  uint64_t size;
  int32_t mode;
  int32_t user_id;
  const char *url;
  void *callback_init_param;
  uint16_t width, height, position_x, position_y;
  uint32_t parts;
  uint16_t header_width, header_position_x, header_position_y, pad;
  uint32_t control;
  void *ime_param;
  void *webview_param;
  uint32_t animation;
  uint8_t reserved[202];
  uint16_t tail_pad;
} WebBrowserDialogParam;

_Static_assert(sizeof(CommonDialogBaseParam) == 48, "base param size");
_Static_assert(sizeof(WebBrowserDialogParam) == 328, "dialog param size");

int sceUserServiceInitialize(void *);
int sceUserServiceGetInitialUser(int *);
int sceUserServiceGetForegroundUser(int *);
int sceSysmoduleLoadModule(uint32_t);
int sceSysmoduleLoadModuleInternal(uint32_t);

// Ids from the 14.00 libSceSysmodule name table (entry id sits 0x10 before its name pointer).
#define SYSMODULE_INTERNAL_COMMON_DIALOG 0x80000018u
#define SYSMODULE_WEB_BROWSER_DIALOG 0xabu

// stdout dies with the elfldr socket, so keep a copy we can pull back over FTP.
static FILE *g_log;

#define LOG(...)                   \
  do {                             \
    printf(__VA_ARGS__);           \
    klog_printf(__VA_ARGS__);      \
    if (g_log) {                   \
      fprintf(g_log, __VA_ARGS__); \
      fflush(g_log);               \
    }                              \
  } while (0)

static void *
sym(void *lib, const char *name) {
  void *p = dlsym(lib, name);
  if (!p) {
    LOG("[wbdialog] dlsym %s: %s\n", name, dlerror());
  }
  return p;
}

int
main() {
  g_log = fopen("/data/wbdialog.log", "w");
  int user_id = -1;
  int rc = sceUserServiceInitialize(0);
  LOG("[wbdialog] UserServiceInitialize rc=0x%x\n", rc);
  rc = sceUserServiceGetInitialUser(&user_id);
  LOG("[wbdialog] GetInitialUser rc=0x%x user=0x%x\n", rc, user_id);
  if (rc) {
    rc = sceUserServiceGetForegroundUser(&user_id);
    LOG("[wbdialog] GetForegroundUser rc=0x%x user=0x%x\n", rc, user_id);
  }

  // A bare dlopen of the dialog sprx hangs; sysmodule loads it with its dependencies first.
  rc = sceSysmoduleLoadModuleInternal(SYSMODULE_INTERNAL_COMMON_DIALOG);
  LOG("[wbdialog] LoadModuleInternal(CommonDialog) rc=0x%x\n", rc);
  rc = sceSysmoduleLoadModule(SYSMODULE_WEB_BROWSER_DIALOG);
  LOG("[wbdialog] LoadModule(WebBrowserDialog) rc=0x%x\n", rc);

  void *cd = dlopen("libSceCommonDialog.sprx", RTLD_LAZY);
  if (!cd) {
    LOG("[wbdialog] dlopen CommonDialog: %s\n", dlerror());
    return 1;
  }
  LOG("[wbdialog] dlopen CommonDialog ok\n");
  void *wb = dlopen("libSceWebBrowserDialog.sprx", RTLD_LAZY);
  if (!wb) {
    LOG("[wbdialog] dlopen WebBrowserDialog: %s\n", dlerror());
    return 1;
  }

  int (*cd_init)(void) = sym(cd, "sceCommonDialogInitialize");
  int (*wb_init)(void) = sym(wb, "sceWebBrowserDialogInitialize");
  int (*wb_open)(WebBrowserDialogParam *) = sym(wb, "sceWebBrowserDialogOpen");
  int (*wb_status)(void) = sym(wb, "sceWebBrowserDialogUpdateStatus");
  int (*wb_term)(void) = sym(wb, "sceWebBrowserDialogTerminate");
  if (!cd_init || !wb_init || !wb_open || !wb_status || !wb_term) {
    return 1;
  }

  LOG("[wbdialog] CommonDialogInitialize rc=0x%x\n", cd_init());
  rc = wb_init();
  LOG("[wbdialog] WebBrowserDialogInitialize rc=0x%x\n", rc);

  WebBrowserDialogParam param;
  memset(&param, 0, sizeof(param));
  param.base.size = sizeof(param.base);
  // The service validates the magic against the block's own address, so it must be set in place.
  param.base.magic = (uint32_t)(COMMON_DIALOG_MAGIC + (uintptr_t)&param.base);
  param.size = sizeof(param);
  param.mode = 1;
  param.user_id = user_id;
  param.url = PS5_URL;

  rc = wb_open(&param);
  LOG("[wbdialog] WebBrowserDialogOpen(%s) rc=0x%x\n", PS5_URL, rc);
  if (rc) {
    wb_term();
    return 1;
  }

  // Keep the owning process alive while the dialog runs; it closes when this process exits.
  int last = -1;
  for (int i = 0; i < 1800; i++) {
    int st = wb_status();
    if (st != last) {
      LOG("[wbdialog] status=%d t=%ds\n", st, i / 2);
      last = st;
    }
    if (st == 3) {
      break;
    }
    usleep(500000);
  }
  wb_term();
  LOG("[wbdialog] done\n");
  return 0;
}
