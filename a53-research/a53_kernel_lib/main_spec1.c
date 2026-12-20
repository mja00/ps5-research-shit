/* a53_spec1.elf — STRIKE 7: the spec-table hunt (KATIO's 3 treasures + the
 * inventory sweep). ALL READ-ONLY exchanges, zero risk.
 *
 * Part 1: the GET_CONF call (0x01010010, argsize 0x38 = the largest in the
 *         table) — KATIO's hypothesis: it returns the WINDOW BOUNDS the read
 *         handler checks. Scan-locate the result (0x02010010), dump the
 *         payload, flag 0xC0000/0x28000-class values.
 * Part 2: the multi-block walk on a GET_REG exchange with echo_a=16 — the v3
 *         dump showed GET_BACKTRACE (0x02050030) and GET_MMU (0x02200021)
 *         blocks riding in the same buffer. GET_MMU = the A53's page-table
 *         state = the most direct view of how the A53 maps G6. Walk the raw
 *         response for EVERY result block and dump each payload.
 * Part 3: the command-existence probe sweep (KATIO's list): unknown
 *         0x0105/0x0106/0x0107/0x0108xxxx commands — a 0x28-byte zero request
 *         each; the scan-locate finds the expected result type = EXISTS.
 *         If SET_REG exists in the 13.60 table, the routing table becomes
 *         writable through the sanctioned door.
 * Part 4: the echo_a inventory sweep (the v7 content): {4, 16, 64, 256} +
 *         start-index probes — walk the A53's own debug-register inventory.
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

static uint8_t buf[0x4000];

static void flag_constants(const uint8_t *b, size_t len) {
    for (size_t k = 0; k + 4 <= len; k += 4) {
        uint32_t w;
        memcpy(&w, b + k, 4);
        if (w == 0xc0000u) printf("    [+%02zx] 0x000c0000 <== THE WINDOW SIZE!\n", k);
        else if (w == 0x28000u) printf("    [+%02zx] 0x00028000 <== spec region!\n", k);
        else if ((w & 0xffff0000u) == 0x3f030000u)
            printf("    [+%02zx] Syshub reg 0x%08x\n", k, w);
        else if (w == 0xffffffffu) printf("    [+%02zx] -1\n", k);
    }
}

static void dump_head(const uint8_t *b, size_t len, size_t head) {
    if (head > len) head = len;
    for (size_t k = 0; k < head; k += 16) {
        printf("    +%03zx ", k);
        for (size_t j = 0; j < 16 && k + j < head; ++j)
            printf("%02x ", b[k + j]);
        printf("\n");
    }
}

/* walk a raw response area and dump EVERY 0x02xxxxxx result block found */
static void walk_blocks(const uint8_t *b, size_t len) {
    static const uint32_t known[] = {
        0x02050020u, /* GET_REG */
        0x02050030u, /* GET_BACKTRACE */
        0x02200021u, /* GET_MMU */
        0x02200011u, /* ADDRESS_TRANSLATION */
        0x02200031u, /* GET_PMU */
        0x02010010u, /* GET_CONF */
        0x02200111u, /* GET_SYSHUB_TLB */
        0x02ff0001u, /* TEST */
    };
    int blocks = 0;
    for (size_t p = 0; p + 12 <= len; p += 4) {
        uint32_t t;
        memcpy(&t, b + p + 8, 4);
        if ((t & 0xff000000u) != 0x02000000u) continue;
        uint32_t cself = 0, ctotal = 0;
        memcpy(&cself, b + p, 4);
        memcpy(&ctotal, b + p + 4, 4);
        if (ctotal < 0x10u || p + ctotal > len || cself == 0) continue;
        int known_cmd = 0;
        for (size_t k = 0; k < sizeof(known) / sizeof(known[0]); ++k)
            if (t == known[k]) { known_cmd = 1; break; }
        printf("  [block @+%03zx] self=0x%x total=0x%x type=0x%08x%s\n",
               p, cself, ctotal, t, known_cmd ? "" : " (UNKNOWN TYPE!)");
        size_t payload = ctotal - 0x10u;
        if (payload > 0x80u) payload = 0x80u;
        dump_head(b + p + 0x10, payload, payload);
        flag_constants(b + p + 0x10, payload);
        ++blocks;
    }
    printf("[*] %d result block(s) walked\n", blocks);
}

int main(void) {
    int prc = a53_mmupatch_run_start("spec1");
    if (prc != 0) return prc;

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        printf("[!] A53 ctx init failed: %s\n", strerror(errno));
        notify("KFPKG spec1: ctx FAIL");
        a53_mmupatch_run_end("spec1");
        return 30;
    }
    ctx.trace_walk = 0;
    ctx.debug = 0;

    uint32_t ids[N_IDS];
    for (int k = 0; k < N_SLOTS; ++k) ids[k] = (uint32_t)k;
    for (int k = 0; k < N_SPECIAL; ++k) ids[N_SLOTS + k] = specials[k];

    /* ---- PART 1: GET_CONF — the window bounds candidate ---- */
    printf("=== PART 1: GET_CONF (0x01010010, args 0x38 zeros) ===\n");
    {
        uint8_t args[0x38];
        memset(args, 0, sizeof(args));
        memset(buf, 0xCC, sizeof(buf));
        size_t out = 0;
        errno = 0;
        int rc = a53_exchange_raw(&ctx, 0x01010010u, 0x38u, args,
                                  sizeof(args), buf, sizeof(buf), &out);
        printf("[*] GET_CONF rc=%d errno=%d(%s) out=%zu\n",
               rc, errno, strerror(errno), out);
        if (rc == 0) {
            dump_head(buf, out, 0x80);
            flag_constants(buf, out);
            int fd = open("/data/a53-spec1-conf.bin",
                          O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) { write(fd, buf, out); close(fd);
                printf("saved /data/a53-spec1-conf.bin\n"); }
        } else {
            printf("[*] GET_CONF refused — the 13.60 table may lack it or "
                   "the args layout differs\n");
        }
    }

    /* ---- PART 2: the multi-block walk (GET_REG echo_a=16) ---- */
    printf("=== PART 2: multi-block walk (GET_REG echo_a=16) ===\n");
    {
        uint32_t args_len = 0x18u + N_IDS * 4u;
        uint8_t *args = malloc(args_len);
        memset(args, 0, args_len);
        uint32_t ea = 16, eb = 0;
        memcpy(args + 0x08, &ea, 4);
        memcpy(args + 0x0c, &eb, 4);
        memcpy(args + 0x10, (uint32_t[]){ N_IDS }, 4);
        for (int k = 0; k < N_IDS; ++k) {
            uint32_t v = ids[k];
            memcpy(args + 0x18 + k * 4u, &v, 4);
        }
        memset(buf, 0xCC, sizeof(buf));
        size_t out = 0;
        errno = 0;
        int rc = a53_exchange_raw(&ctx, 0x01050020u, 0x10u + args_len,
                                  args, args_len, buf, sizeof(buf), &out);
        printf("[*] GET_REG(raw) rc=%d out=%zu\n", rc, out);
        if (rc == 0) {
            walk_blocks(buf, out);
            int fd = open("/data/a53-spec1-regblocks.bin",
                          O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) { write(fd, buf, out); close(fd);
                printf("saved /data/a53-spec1-regblocks.bin\n"); }
        }
        free(args);
    }

    /* ---- PART 3: the command-existence probe sweep ---- */
    printf("=== PART 3: command-existence probes ===\n");
    {
        static const uint32_t probes[] = {
            0x01050010u, 0x01050040u, 0x01050050u, 0x01050060u,
            0x01050070u, 0x01050080u, 0x01050090u, 0x010500a0u,
            0x010500b0u, 0x010500c0u, 0x010500d0u, 0x010500e0u,
            0x010500f0u, 0x01060010u, 0x01060020u, 0x01060030u,
            0x01060040u, 0x01070010u, 0x01070020u, 0x01080010u,
        };
        uint8_t args[0x28];
        memset(args, 0, sizeof(args));
        int exists = 0;
        for (size_t k = 0; k < sizeof(probes) / sizeof(probes[0]); ++k) {
            memset(buf, 0xCC, sizeof(buf));
            size_t out = 0;
            errno = 0;
            int rc = a53_exchange_raw(&ctx, probes[k], 0x28u, args,
                                      sizeof(args), buf, sizeof(buf), &out);
            if (rc == 0) {
                printf("  [EXISTS] 0x%08x (out=%zu)\n", probes[k], out);
                ++exists;
            } else {
                printf("  [absent]  0x%08x (errno=%d)\n", probes[k], errno);
            }
        }
        printf("[*] %d unknown command(s) exist\n", exists);
        if (exists > 0)
            printf("[!] re-run with the exist list decoded — a SET_REG "
                   "candidate = the routing-table lever\n");
    }

    /* ---- PART 4: the echo_a inventory sweep ---- */
    printf("=== PART 4: the echo_a inventory sweep ===\n");
    {
        static const struct { uint32_t ea, eb; const char *n; } sw[] = {
            { 4, 0, "req4 start0" }, { 16, 0, "req16 start0" },
            { 64, 0, "req64 start0" }, { 256, 0, "req256 start0" },
            { 1, 1, "req1 start1" }, { 1, 2, "req1 start2" },
        };
        for (size_t k = 0; k < sizeof(sw) / sizeof(sw[0]); ++k) {
            uint32_t args_len = 0x18u + N_IDS * 4u;
            uint8_t *args = malloc(args_len);
            memset(args, 0, args_len);
            memcpy(args + 0x08, &sw[k].ea, 4);
            memcpy(args + 0x0c, &sw[k].eb, 4);
            memcpy(args + 0x10, (uint32_t[]){ N_IDS }, 4);
            for (int j = 0; j < N_IDS; ++j) {
                uint32_t v = ids[j];
                memcpy(args + 0x18 + j * 4u, &v, 4);
            }
            memset(buf, 0xCC, sizeof(buf));
            size_t out = 0;
            int rc = a53_exchange_raw(&ctx, 0x01050020u, 0x10u + args_len,
                                      args, args_len, buf, sizeof(buf), &out);
            printf("[*] %s rc=%d out=%zu\n", sw[k].n, rc, out);
            if (rc == 0 && out >= 0x18) {
                /* records start at text+16; walk what came back */
                uint32_t returned = 0;
                memcpy(&returned, buf + 12, 4);
                printf("    records_returned=%u\n", returned);
                uint32_t maxr = returned; if (maxr > 80) maxr = 80;
                for (uint32_t r = 0; r < maxr; ++r) {
                    size_t off = 16 + (size_t)r * 0x18u;
                    if (off + 0x18 > out) break;
                    uint32_t tag2, id; uint64_t value;
                    memcpy(&tag2, buf + off, 4);
                    memcpy(&id, buf + off + 4, 4);
                    memcpy(&value, buf + off + 16, 8);
                    if (tag2 != 0x10) break;
                    printf("    rec[%u] id=0x%04x value=0x%016llx%s\n", r,
                           id, (unsigned long long)value,
                           value == 0xffffffffffffffffull ? " (-1)" : "");
                }
            }
            free(args);
        }
    }

    a53_context_destroy(&ctx);
    a53_mmupatch_run_end("spec1");
    printf("[+] spec1 complete\n");
    return 0;
}
