/* a53_respdump.elf — dump the RAW mailbox response buffer.
 *
 * Rationale: the response the lib parses (cmd[0] GET_CONF result @ +0x40,
 * cmd[1] READ result @ +0x188) is only the parsed prefix. The kernel's
 * coredump builder appends diagnostic records (including the Syshub TLBs —
 * DumpTlbs x4 per coredump cycle) to the same response buffer. The lib's
 * parser stops after the known commands; the raw buffer has never been
 * looked at past them.
 *
 * This payload: init -> two read cycles -> after each, kernel_copyout the
 * raw response region around ctx->buffer_slot (the kernel-side buffer the
 * A53 wrote) -> save raw -> offline parse for TLB records.
 * No dump node, no revoke, no authid swap — the lib's normal flow only.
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

#define SNAP_BEFORE 0x100u
#define SNAP_LEN    0x2000u    /* 8 KB around the buffer slot */

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu bytes)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static void hexdump_rows(const uint8_t *b, size_t len, uint64_t base_va) {
    for (size_t i = 0; i + 16 <= len; i += 16) {
        printf("  %016llx:", (unsigned long long)(base_va + i));
        for (int j = 0; j < 16; ++j) printf(" %02x", b[i + j]);
        printf("\n");
    }
}

static void capture_response(a53_context *ctx, const char *path, int cycle) {
    printf("=== response capture %d ===\n", cycle);
    /* one normal read: SRAM sanity (the transport's proven path) */
    uint8_t buf[0x40];
    memset(buf, 0xCC, sizeof(buf));
    ctx->last_status = -1;
    int rrc = a53_read_raw(ctx, 0x0u, buf, sizeof(buf));
    printf("[trigger] a53_read rc=%d status=0x%x\n", rrc,
           (unsigned)ctx->last_status);

    uint64_t slot = ctx->buffer_slot;
    printf("[buffer] slot = 0x%016llx (iommu=0x%016llx size_slot=0x%016llx)\n",
           (unsigned long long)slot, (unsigned long long)ctx->iommu_slot,
           (unsigned long long)ctx->size_slot);
    if (slot < 0xffff000000000000ull) {
        printf("[!] buffer slot not a kernel VA — skipped\n");
        return;
    }

    static uint8_t snap[SNAP_LEN];
    memset(snap, 0, sizeof(snap));
    uint64_t start = slot - SNAP_BEFORE;
    if (kernel_copyout(start, snap, SNAP_LEN) == 0) {
        printf("[raw] response region read OK — head:\n");
        hexdump_rows(snap, 128, start);
        save_file(path, snap, SNAP_LEN);
        /* look for additional command records past the parsed ones */
        static const uint8_t tags[][6] = { "PD5s(", "mDBG" };
        for (size_t t = 0; t < 2; ++t) {
            for (size_t i = 0; i + 5 <= SNAP_LEN; ++i) {
                if (memcmp(snap + i, tags[t], 5) == 0) {
                    printf("[tag] '%.5s' @ slot%+lld\n", tags[t],
                           (long long)(start + i - slot));
                }
            }
        }
    } else {
        printf("[!] raw response read FAILED\n");
    }
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG respdump: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG respdump: running");

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 init failed: %s\n", strerror(errno));
        notify("KFPKG respdump: A53 init FAIL");
        return 30;
    }
    ctx.trace_walk = 1;
    ctx.debug = 0;

    capture_response(&ctx, "/data/a53-resp-c1.bin", 1);
    capture_response(&ctx, "/data/a53-resp-c2.bin", 2);

    a53_context_destroy(&ctx);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG respdump: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG respdump: done");
    printf("[+] response capture complete — pull a53-resp-c1.bin, "
           "a53-resp-c2.bin\n");
    return 0;
}
