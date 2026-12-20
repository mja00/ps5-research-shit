/* a53_coredump.elf — capture the FULL raw mp4 coredump stream.
 *
 * Static evidence (kernel_13.60.elf): mp4_coredump_entry builds the dump
 * buffer (2 MB alloc) containing the SDBGP READ records + "mDBG" diagnostic
 * records, and calls the Syshub DumpTlbs wrapper (FUN_ffffffff80e43330 ->
 * sceSblMp4SyshubDumpTlbs, selector 0x17) FOUR times — the Syshub TLB
 * contents (the G6->PA translation map) are part of every dump cycle.
 * The previous captures only kept the memory-record payloads; this run
 * saves the ENTIRE published stream raw for offline parsing.
 *
 * Flow: patches -> a53 init -> trigger one read cycle (forces a coredump
 * build+publish) -> read /dev/mp4/dump fully (up to 4 MB) -> save raw ->
 * also trigger + save a second cycle (to see what varies).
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

#define DUMP_PATH  "/dev/mp4/dump"
#define MAX_CAPTURE (4u * 1024 * 1024)

/* the dump node checks the opener's authid — swap to SYSCORE before open
 * (same as the proven dump_1360.c flow), restore afterwards. revoke()
 * clears any stale holder/publication state (also from dump_1360.c). */
#define SYSCORE_AUTH_ID 0x4800000000000007ULL
extern uint64_t kernel_get_ucred_authid(uint32_t pid);
extern int kernel_set_ucred_authid(uint32_t pid, uint64_t auth);
extern int revoke(const char *) __attribute__((weak));

static ssize_t read_full(int fd, uint8_t *buf, size_t max) {
    size_t got = 0;
    while (got < max) {
        ssize_t n = read(fd, buf + got, max - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    return (ssize_t)got;
}

static void hexdump_head(const uint8_t *b, size_t n) {
    for (size_t i = 0; i + 16 <= n; i += 16) {
        printf("  %04zx:", i);
        for (int j = 0; j < 16; ++j) printf(" %02x", b[i + j]);
        printf("\n");
    }
}

static int capture_cycle(a53_context *ctx, const char *path, int cycle) {
    printf("=== cycle %d ===\n", cycle);
    /* force one coredump build+publish via the normal read path */
    uint8_t sram[0x40];
    memset(sram, 0xCC, sizeof(sram));
    ctx->last_status = -1;
    int rrc = a53_read_raw(ctx, 0x0u, sram, sizeof(sram));
    printf("[trigger] a53_read rc=%d status=0x%x\n", rrc,
           (unsigned)ctx->last_status);

    /* revoke + swap-authid open (dump_1360.c sequence) */
    if (revoke != NULL) (void)revoke(DUMP_PATH);
    errno = 0;
    uint32_t mypid = (uint32_t)getpid();
    uint64_t orig_auth = kernel_get_ucred_authid(mypid);
    int swapped = kernel_set_ucred_authid(mypid, SYSCORE_AUTH_ID) == 0;
    printf("[auth] swap to SYSCORE: %s (orig authid=0x%llx)\n",
           swapped ? "OK" : "FAILED", (unsigned long long)orig_auth);
    int fd = open(DUMP_PATH, O_RDONLY);
    int osaved = errno;
    if (swapped) kernel_set_ucred_authid(mypid, orig_auth);
    if (fd < 0) {
        printf("[!] open(%s) failed: %s (errno=%d)\n", DUMP_PATH,
               strerror(osaved), osaved);
        return -1;
    }
    /* ALWAYS close (the leaked fd caused cycle-2 EMFILE), with retries for
     * the async publication (first read returned ENODEV once) */
    uint8_t *buf = malloc(MAX_CAPTURE);
    if (buf == NULL) { close(fd); return -1; }
    memset(buf, 0, MAX_CAPTURE);
    ssize_t got = -1;
    int saved_errno = 0;
    for (int attempt = 1; attempt <= 4; ++attempt) {
        if (attempt > 1) usleep(250000);
        errno = 0;
        got = read_full(fd, buf, MAX_CAPTURE);
        saved_errno = errno;
        if (got > 0) break;
        printf("[read] attempt %d: rc=%zd errno=%d (%s)\n", attempt, got,
               saved_errno, saved_errno ? strerror(saved_errno) : "ok");
    }
    close(fd);
    if (got <= 0) {
        printf("[!] read failed after retries: %s\n",
               saved_errno ? strerror(saved_errno) : "empty stream");
        free(buf);
        return -1;
    }
    printf("[capture] %zd bytes from %s\n", got, DUMP_PATH);
    hexdump_head(buf, got < 64 ? (size_t)got : 64);

    /* quick tags */
    const char *tags[] = { "PD5s", "mDBG", "TLB", "SYSHUB" };
    for (size_t t = 0; t < sizeof(tags) / sizeof(tags[0]); ++t) {
        const uint8_t *p = buf;
        size_t len = (size_t)got;
        int count = 0;
        for (size_t i = 0; i + 4 <= len && count < 6; ++i) {
            if (memcmp(p + i, tags[t], strlen(tags[t])) == 0) {
                printf("[tag] '%s' @ 0x%zx\n", tags[t], i);
                ++count;
            }
        }
    }

    int dfd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (dfd >= 0) {
        ssize_t w = write(dfd, buf, (size_t)got);
        close(dfd);
        printf("[saved] %s (%zd bytes)\n", path, w);
    }
    free(buf);
    return 0;
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG coredump: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG coredump: running");

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 init failed: %s\n", strerror(errno));
        notify("KFPKG coredump: A53 init FAIL");
        return 30;
    }
    ctx.trace_walk = 1;
    ctx.debug = 0;

    capture_cycle(&ctx, "/data/a53-coredump-c1.bin", 1);
    capture_cycle(&ctx, "/data/a53-coredump-c2.bin", 2);

    a53_context_destroy(&ctx);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG coredump: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG coredump: done");
    printf("[+] coredump capture complete — pull a53-coredump-c1.bin, "
           "a53-coredump-c2.bin\n");
    return 0;
}
