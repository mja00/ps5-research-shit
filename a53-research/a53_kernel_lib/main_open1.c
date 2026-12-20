/* a53_open1.elf — probe the /dev/a53mm open gate and unblock it.
 *
 * Decoded from the 13.60 kernel (Ghidra, verified against a53mm.c assert strings):
 *   a53mm_context  = kernel .data @ base+0x3C88318, size 0x9a0
 *     +0x028  "a53mm state mtx" mutex
 *     +0x118  state machine (module_load sets 1; asserts name DORMANT/SWAPPING_IN)
 *     +0x320  current_owner (int, -1 at init)
 *     +0x790  single-open lock
 *     +0x850  "opened" flag (mp4_device_open sets 1 on first open; busy if held)
 *   mp4_device_open: credential check (cred+0x140) -> EPERM; capability 0x7d
 *   check -> EPERM; then the single-open lock/flag -> busy.
 *   The a53mm cdevsw d_fdopen itself returns 0 (success) — the gate is the
 *   policy layer + the single-open flag.
 *
 * This payload:
 *   1. reads a53mm_context before/after an open() attempt (the deltas identify
 *      the refusing check),
 *   2. if the open fails while flag_0x850 == 1, zeroes the flag via kwrite and
 *      retries — the sanctioned path (the driver's own open logic) then runs.
 */

#include "a53_kernel_lib.h"
#include "../src/patch_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define A53MM_CTX_OFF   0x3A88318ull   /* image-relative, verified 13.60 (VA 0xffffffff83c88318) */
#define A53MM_CTX_SIZE  0x9a0
#define CTX_MTX         0x028
#define CTX_STATE       0x118
#define CTX_OWNER       0x320
#define CTX_OPENLOCK    0x790
#define CTX_OPENFLAG    0x850

static uint8_t ctx_before[A53MM_CTX_SIZE];
static uint8_t ctx_after[A53MM_CTX_SIZE];

static uint32_t rd32(const uint8_t *c, uint32_t off) {
    uint32_t v; memcpy(&v, c + off, 4); return v;
}
static uint64_t rd64(const uint8_t *c, uint32_t off) {
    uint64_t v; memcpy(&v, c + off, 8); return v;
}

static void dump_fields(const char *tag, const uint8_t *c) {
    printf("[%s] state(+0x118)=%u owner(+0x320)=%d openflag(+0x850)=%u "
           "openlock(+0x790)=%016llx mtx=%016llx\n",
           tag, rd32(c, CTX_STATE), (int32_t)rd32(c, CTX_OWNER),
           rd32(c, CTX_OPENFLAG),
           (unsigned long long)rd64(c, CTX_OPENLOCK),
           (unsigned long long)rd64(c, CTX_MTX));
}

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    printf("saved %s (%zd/%zu)\n", path, n, len);
    return n == (ssize_t)len ? 0 : -1;
}

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int mode);

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG open1: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG open1: running");

    uint64_t ctx_va = g_kernel_base + A53MM_CTX_OFF;
    if (kread(ctx_va, ctx_before, sizeof(ctx_before)) != 0) {
        printf("[!] kread a53mm_context failed\n");
        notify("KFPKG open1: kread FAIL");
        return 20;
    }
    printf("[+] a53mm_context @ 0x%016llx read\n", (unsigned long long)ctx_va);
    dump_fields("BEFORE", ctx_before);

    errno = 0;
    int fd = open("/dev/a53mm", O_RDWR);
    int oe = errno;
    printf("[*] open(/dev/a53mm, O_RDWR) = %d (errno=%d %s)\n",
           fd, oe, strerror(oe));

    if (kread(ctx_va, ctx_after, sizeof(ctx_after)) == 0) {
        dump_fields("AFTER ", ctx_after);
        save_file("/data/a53mm-ctx-before.bin", ctx_before, sizeof(ctx_before));
        save_file("/data/a53mm-ctx-after.bin", ctx_after, sizeof(ctx_after));
        if (memcmp(ctx_before, ctx_after, sizeof(ctx_before)) == 0)
            printf("[*] context unchanged by the open attempt\n");
        else
            printf("[*] context CHANGED by the open attempt\n");
    }

    if (fd < 0) {
        uint32_t flag = rd32(ctx_before, CTX_OPENFLAG);
        if (flag == 1) {
            printf("[*] open flag held (1) — zeroing it and retrying\n");
            uint32_t zero = 0;
            if (kwrite(ctx_va + CTX_OPENFLAG, &zero, 4) != 0) {
                printf("[!] kwrite flag failed\n");
                notify("KFPKG open1: kwrite FAIL");
                return 21;
            }
            errno = 0;
            fd = open("/dev/a53mm", O_RDWR);
            oe = errno;
            printf("[*] RETRY open = %d (errno=%d %s)\n", fd, oe, strerror(oe));
        } else {
            printf("[*] open flag was %u — the refusal is upstream "
                   "(policy/credential layer), not the single-open flag\n", flag);
        }
    }

    if (fd >= 0)
        close(fd);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG open1: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG open1: done");
    printf("[+] open1 run complete\n");
    return 0;
}
