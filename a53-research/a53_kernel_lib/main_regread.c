/* a53_regread.elf (v6) — the GET_REG FORMAT SWEEP.
 *
 * v5 result: the exchange LOCATES the result block now (scan-locate works,
 * {self=0x28, total=0x28, type=0x02050020, cmd_no=1}), but the data = 16
 * zero bytes = "0 records" — our ids were rejected. Hypothesis (from the
 * v3 dump): the A53's own register inventory lists ids TAGGED as
 * 0xff0100xx; our plain ids are invalid to the 13.60 handler.
 *
 * v6 = the format sweep, one exchange per variant:
 *   1. plain 39 ids, echo={0,0}          (v5 reference)
 *   2. TAGGED 0xff010000|id, echo={0,0}  (the inventory encoding)
 *   3. plain, echo={1,0}                 (echo field candidates)
 *   4. tagged, echo={1,0}
 *   5. minimal: count=1, id=0 plain
 *   6. minimal: count=1, id=0 tagged
 * The variant that returns records ({0x10, id, marker, value}) wins.
 * Read-only, zero risk.
 */

#include "a53_kernel_lib.h"
#include "../src/patch_engine.h"
#include "a53_mmupatch.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int mode);

#define N_SLOTS   31
#define N_SPECIAL 8
#define N_IDS     (N_SLOTS + N_SPECIAL)

static const uint32_t specials[N_SPECIAL] = {
    0x1f, 0x21, 0x1001, 0x1002, 0x100a, 0xc010, 0xc01b, 0xc01c
};

static uint8_t resp[0x2000];

static void try_variant(a53_context *ctx, const char *name,
                        const uint32_t *ids, uint32_t count,
                        uint32_t tag, uint32_t ea, uint32_t eb) {
    memset(resp, 0xCC, sizeof(resp));
    size_t out = 0;
    errno = 0;
    int rc = a53_get_reg_slots_ex(ctx, ids, count, tag, ea, eb,
                                  resp, sizeof(resp), &out);
    printf("[%s] rc=%d out=%zu\n", name, rc, out);
    if (rc != 0) { printf("  errno=%d(%s)\n", errno, strerror(errno)); return; }
    /* response command layout (v6 decode):
     *   text = cmd+0x18: {0,0, echo_a_echo, records_returned, records...}
     *   records = 0x18 B each: {tag=0x10, id, marker, value} */
    if (out < 16) { printf("  (too short)\n"); return; }
    uint32_t echo_e = 0, returned = 0;
    memcpy(&echo_e, resp + 8, 4);
    memcpy(&returned, resp + 12, 4);
    printf("  echo_echo=%u records_returned=%u\n", echo_e, returned);
    uint32_t maxr = returned;
    if (maxr > 64) maxr = 64;
    for (uint32_t r = 0; r < maxr; ++r) {
        size_t off = 16 + (size_t)r * 0x18;
        if (off + 0x18 > out) break;
        uint32_t tag2, id; uint64_t marker, value;
        memcpy(&tag2, resp + off, 4);
        memcpy(&id, resp + off + 4, 4);
        memcpy(&marker, resp + off + 8, 8);
        memcpy(&value, resp + off + 16, 8);
        if (tag2 != 0x10) { printf("  record %u: bad tag 0x%x — stop\n", r, tag2); break; }
        const char *flag = (value == 0xffffffffffffffffull) ? "  (-1: invalid/unreadable)" : "";
        printf("   rec[%u] id=0x%04x value=0x%016llx%s\n", r, id,
               (unsigned long long)value, flag);
    }
    if (returned > 0) {
        char nmsg[64];
        snprintf(nmsg, sizeof(nmsg), "%s", "KFPKG regread: RECORDS");
        notify(nmsg);
    }
}

int main(void) {
    int prc = a53_mmupatch_run_start("regread");
    if (prc != 0) return prc;

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        printf("[!] A53 ctx init failed: %s\n", strerror(errno));
        notify("KFPKG regread: ctx FAIL");
        a53_mmupatch_run_end("regread");
        return 30;
    }
    ctx.trace_walk = 0;
    ctx.debug = 1;

    uint32_t ids[N_IDS];
    for (int k = 0; k < N_SLOTS; ++k) ids[k] = (uint32_t)k;
    for (int k = 0; k < N_SPECIAL; ++k) ids[N_SLOTS + k] = specials[k];
    uint32_t one = 0;

    /* echo_a = the requested record count (v6 decode); echo_b = maybe the
     * start index. The handler walks ITS OWN inventory, ignoring our ids. */
    try_variant(&ctx, "w1 req4  start0", ids, N_IDS, 0, 4, 0);
    try_variant(&ctx, "w2 req16 start0", ids, N_IDS, 0, 16, 0);
    try_variant(&ctx, "w3 req64 start0", ids, N_IDS, 0, 64, 0);
    try_variant(&ctx, "w4 req1  start1", ids, N_IDS, 0, 1, 1);
    try_variant(&ctx, "w5 req1  start2", ids, N_IDS, 0, 1, 2);
    try_variant(&ctx, "w6 req2  start0", ids, N_IDS, 0, 2, 0);
    try_variant(&ctx, "w7 req64 start1", ids, N_IDS, 0, 64, 1);
    try_variant(&ctx, "w8 req256 start0", ids, N_IDS, 0, 256, 0);

    /* save the last response for offline */
    {
        int fd = open("/data/a53-regread.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) { write(fd, resp, sizeof(resp)); close(fd); }
    }

    a53_context_destroy(&ctx);
    a53_mmupatch_run_end("regread");
    return 0;
}
