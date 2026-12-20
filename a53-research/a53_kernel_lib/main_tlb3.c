/* a53_tlb3.elf — read the Syshub TLB REGISTERS directly (bypass the empty
 * command response).
 *
 * Decoded from the 1.00 reference (syshub_tlb_get @ 0x11468c):
 *   base = 0x03230000 (A53-side MMIO)
 *   entry[id] = 4 words @ base + (id-1)*0x10 + {0,4,8,0xc}   (ids 1..62)
 *   status[id] = base + (id-1)*4 + 0x3e0
 *   attr[id]   = base + (id-1)*4 + 0x4d8
 * The A53's GET_SYSHUB_TLB command serializes these but returns "0 entries"
 * (the active flags read 0 at idle). Reading the REGISTERS raw via the debug
 * transport shows the true state — the mem_type selects the window: our
 * proven-readable types (0x020000/0x020200/0x020100) have never been probed
 * at the Syshub register addresses.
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

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int mode);

#define SYSHUB_TLB_BASE  0x03230000u
#define SYSHUB_TLB_BYTES 0x5e0u     /* entries (0x3e0) + status (0xf8) + attr (0x68) */

static const uint32_t mem_types[] = { 0x020000u, 0x020200u, 0x020100u };

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu bytes)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static void print_tlb_words(const uint8_t *b, uint32_t bytes) {
    /* entries: 62 x 0x10 */
    int shown = 0;
    for (uint32_t id = 1; id <= 62 && shown < 24; ++id) {
        const uint8_t *e = b + (id - 1) * 0x10u;
        uint32_t w0, w1, w2, w3;
        memcpy(&w0, e + 0, 4);
        memcpy(&w1, e + 4, 4);
        memcpy(&w2, e + 8, 4);
        memcpy(&w3, e + 12, 4);
        if (w0 || w1 || w2 || w3) {
            printf("  TLB[%02u] = %08x %08x %08x %08x\n", id, w0, w1, w2, w3);
            ++shown;
        }
    }
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG tlb3: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG tlb3: running");

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 init failed: %s\n", strerror(errno));
        notify("KFPKG tlb3: A53 init FAIL");
        return 30;
    }
    ctx.trace_walk = 1;
    ctx.debug = 0;

    static uint8_t buf[0x800u];
    int any_ok = 0;
    for (size_t t = 0; t < sizeof(mem_types) / sizeof(mem_types[0]); ++t) {
        printf("=== mem_type 0x%06x: Syshub TLB registers @ 0x%08x (%u B) ===\n",
               mem_types[t], SYSHUB_TLB_BASE, SYSHUB_TLB_BYTES);
        memset(buf, 0xCC, sizeof(buf));
        ctx.mem_type_override = mem_types[t];
        ctx.last_status = -1;
        int rrc = a53_read_raw(&ctx, SYSHUB_TLB_BASE, buf, SYSHUB_TLB_BYTES);
        ctx.mem_type_override = 0;
        if (rrc != 0) {
            printf("  read refused (status=0x%x)\n", (unsigned)ctx.last_status);
            continue;
        }
        /* alive check: not all-FF/all-00 */
        int ff = 1, z = 1;
        for (uint32_t i = 0; i < SYSHUB_TLB_BYTES; ++i) {
            if (buf[i] != 0xFF) ff = 0;
            if (buf[i] != 0x00) z = 0;
        }
        if (ff || z) {
            printf("  read OK but content is %s — dead window\n",
                   ff ? "all-FF" : "all-00");
            continue;
        }
        any_ok = 1;
        printf("  *** REGISTERS READ — live TLB state! ***\n");
        print_tlb_words(buf, SYSHUB_TLB_BYTES);
        char path[48];
        snprintf(path, sizeof(path), "/data/a53-syshub-regs-%06x.bin",
                 mem_types[t]);
        save_file(path, buf, SYSHUB_TLB_BYTES);
    }
    if (!any_ok) {
        printf("[!] no mem_type reached the Syshub registers — the window "
               "policy holds\n");
    }

    a53_context_destroy(&ctx);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG tlb3: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG tlb3: done");
    printf("[+] tlb3 run complete\n");
    return 0;
}
