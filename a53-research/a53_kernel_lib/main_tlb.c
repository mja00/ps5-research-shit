/* a53_tlb.elf — the Syshub TLB reader, kernel-mirror format.
 *
 * Why this should work now: our earlier attempt sent GET_SYSHUB_TLB as
 * {self=0x10, no args} and the response was EMPTY. The kernel's coredump
 * builder (bytes-verified) sends {self=0x20, total=0x20, type=0x01200111,
 * cmd_no, u64 start, u64 count} — args inline. This run sends:
 *   V1 (start=1, count=3)   — the exact kernel mirror
 *   V2 (start=0, count=0)   — the kernel's other variant
 *   V3 (start=1, count=20)  — the range extension (DumpTlbs-style chunks)
 * Each response = 0x20-byte records {id, tlb0..tlb3, sub, attr1}: the
 * G6->physical remap table, i.e. where the A53 firmware lives in host PA.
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

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu bytes)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static void print_records(const uint8_t *recs, size_t bytes) {
    size_t n = bytes / 0x20u;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t *r = recs + i * 0x20u;
        uint32_t id, t0, t1, t2, t3, sub, attr;
        memcpy(&id, r + 0x00, 4);
        memcpy(&t0, r + 0x04, 4);
        memcpy(&t1, r + 0x08, 4);
        memcpy(&t2, r + 0x0c, 4);
        memcpy(&t3, r + 0x10, 4);
        memcpy(&sub, r + 0x14, 4);
        memcpy(&attr, r + 0x18, 4);
        printf("  TLB[%02zu] id=%-3u tlb0=%08x tlb1=%08x tlb2=%08x tlb3=%08x "
               "sub=%08x attr=%08x\n",
               i, id, t0, t1, t2, t3, sub, attr);
    }
    if (bytes % 0x20u != 0) {
        printf("  (tail %zu bytes not record-aligned)\n", bytes % 0x20u);
    }
}

static void run_variant(a53_context *ctx, int v, uint32_t start,
                        uint32_t count) {
    printf("=== variant %d: start=%u count=%u ===\n", v, start, count);
    static uint8_t recs[0x20u * 64u];
    memset(recs, 0xCC, sizeof(recs));
    size_t got = 0;
    int rc = a53_get_syshub_tlb_range(ctx, start, count, recs, sizeof(recs),
                                      &got);
    printf("[tlb v%d] rc=%d bytes=%zu\n", v, rc, got);
    if (rc == 0 && got > 0) {
        print_records(recs, got);
        char path[48];
        snprintf(path, sizeof(path), "/data/a53-tlb-v%d.bin", v);
        save_file(path, recs, got);
    } else if (rc == 0) {
        printf("  (empty response — 0 record bytes)\n");
    }
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG tlb: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG tlb: running");

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 init failed: %s\n", strerror(errno));
        notify("KFPKG tlb: A53 init FAIL");
        return 30;
    }
    ctx.trace_walk = 1;
    ctx.debug = 0;

    run_variant(&ctx, 1, 1u, 32u);   /* covers ids 1..32 — includes the WAC
                                      * boot entry id 0x15 = 21 (the previous
                                      * ranges (1,3)/(1,20) missed it) */
    run_variant(&ctx, 2, 21u, 1u);   /* the exact WAC boot entry id */
    run_variant(&ctx, 3, 0u, 2u);    /* ids 0..1 (the low boundary) */

    a53_context_destroy(&ctx);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG tlb: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG tlb: done");
    printf("[+] tlb run complete\n");
    return 0;
}
