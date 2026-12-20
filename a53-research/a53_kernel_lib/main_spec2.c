/* a53_spec2.elf — STRIKE 8: the config-SET hunt + the mask/class sweeps.
 * ALL READ-ONLY exchanges (the probes send zero-filled requests), zero risk.
 *
 * Part 1: the untested class probes — 0x0102xxxx / 0x0103xxxx (the gap
 *         between GET_CONF=0x0101 and GET_REG=0x0105) + the rest of
 *         0x0104xxxx. A SET_CONF here = the window bounds writable through
 *         the sanctioned door.
 * Part 2: the echo mask sweep {1,2,3,7,0xf,0xff,0xffff,0xffffffff} — the
 *         GET_REG record classes (v7 proof: echo_a = a filter mask).
 * Part 3: GET_CONF with selector args — args[0] = {0,1,2,3,4}: different
 *         config sections (the G6-related params may be in another section).
 * Part 4: the DIRECT calls: GET_MMU (0x01200021, the page-table state!),
 *         GET_BACKTRACE (0x01050030), GET_PMU (0x01200031).
 * Part 5: the SRAM scan for the config block: find 0x00031000 followed by
 *         0x000b6000 in the SRAM window = the window-policy structure
 *         located in memory.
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

static void dump_flag(const uint8_t *b, size_t len, size_t head) {
    if (head > len) head = len;
    for (size_t k = 0; k < head; k += 16) {
        printf("    +%03zx ", k);
        for (size_t j = 0; j < 16 && k + j < head; ++j) printf("%02x ", b[k + j]);
        printf("\n");
    }
    for (size_t k = 0; k + 4 <= len; k += 4) {
        uint32_t w;
        memcpy(&w, b + k, 4);
        if (w == 0xc0000u) printf("    [+%02zx] 0x000c0000 <== WINDOW!\n", k);
        else if (w == 0x31000u) printf("    [+%02zx] 0x00031000 <== bound1!\n", k);
        else if (w == 0xb6000u) printf("    [+%02zx] 0x000b6000 <== bound2!\n", k);
        else if ((w & 0xffff0000u) == 0x3f030000u)
            printf("    [+%02zx] Syshub reg 0x%08x\n", k, w);
    }
}

int main(void) {
    int prc = a53_mmupatch_run_start("spec2");
    if (prc != 0) return prc;

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        printf("[!] A53 ctx init failed: %s\n", strerror(errno));
        notify("KFPKG spec2: ctx FAIL");
        a53_mmupatch_run_end("spec2");
        return 30;
    }
    ctx.trace_walk = 0;
    ctx.debug = 0;

    uint32_t ids[N_IDS];
    for (int k = 0; k < N_SLOTS; ++k) ids[k] = (uint32_t)k;
    for (int k = 0; k < N_SPECIAL; ++k) ids[N_SLOTS + k] = specials[k];

    /* ---- PART 1: the untested class probes (SET_CONF hunt) ---- */
    printf("=== PART 1: class probes 0x0102/0x0103 + rest of 0x0104 ===\n");
    {
        static const uint32_t probes[] = {
            0x01010020u, 0x01010030u,             /* GET_CONF siblings */
            0x01020010u, 0x01020020u, 0x01020030u, /* class 0x02: SET_CONF? */
            0x01030010u, 0x01030020u, 0x01030030u, /* class 0x03 */
            0x01040010u, 0x01040041u, 0x01040051u, 0x01040061u,
        };
        uint8_t args[0x28];
        memset(args, 0, sizeof(args));
        for (size_t k = 0; k < sizeof(probes) / sizeof(probes[0]); ++k) {
            memset(buf, 0xCC, sizeof(buf));
            size_t out = 0;
            errno = 0;
            int rc = a53_exchange_raw(&ctx, probes[k], 0x28u, args,
                                      sizeof(args), buf, sizeof(buf), &out);
            if (rc == 0) {
                printf("  [EXISTS] 0x%08x (out=%zu)\n", probes[k], out);
                dump_flag(buf, out, 0x40);
                char path[48];
                snprintf(path, sizeof(path), "/data/a53-spec2-cmd-%08x.bin",
                         probes[k]);
                int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { write(fd, buf, out); close(fd); }
            } else {
                printf("  [absent]  0x%08x\n", probes[k]);
            }
        }
    }

    /* ---- PART 2: the echo mask sweep ----
     * CRASH LESSON (strike 8): echo_a is a COUNT-like field on the A53 side.
     * 0xffff = 65535 requested records x 24 B = 1.5 MB > the ~1 MB mailbox
     * buffer -> the A53 handler overran its buffer and the console died.
     * CAP: stay under 0xff (255 x 24 B = 6 KB). NEVER send 0xffffffff
     * (the A53's "invalid" sentinel) into any field. */
    printf("=== PART 2: echo mask sweep (GET_REG) ===\n");
    {
        static const uint32_t masks[] = { 1u, 2u, 3u, 5u, 7u, 0xfu, 0x3fu, 0xffu };
        uint32_t args_len = 0x18u + N_IDS * 4u;
        uint8_t *args = malloc(args_len);
        for (size_t k = 0; k < sizeof(masks) / sizeof(masks[0]); ++k) {
            memset(args, 0, args_len);
            memcpy(args + 0x08, &masks[k], 4);
            memcpy(args + 0x10, (uint32_t[]){ N_IDS }, 4);
            for (int j = 0; j < N_IDS; ++j) {
                uint32_t v = ids[j];
                memcpy(args + 0x18 + j * 4u, &v, 4);
            }
            memset(buf, 0xCC, sizeof(buf));
            size_t out = 0;
            int rc = a53_exchange_raw(&ctx, 0x01050020u, 0x10u + args_len,
                                      args, args_len, buf, sizeof(buf), &out);
            uint32_t returned = 0;
            if (rc == 0 && out >= 16) memcpy(&returned, buf + 12, 4);
            printf("  mask=0x%08x rc=%d returned=%u\n", masks[k], rc, returned);
            if (returned > 1) {
                dump_flag(buf, out, 0x80);
                int fd = open("/data/a53-spec2-mask.bin",
                              O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { write(fd, buf, out); close(fd); }
            }
        }
        free(args);
    }

    /* ---- PART 3: GET_CONF selector args ---- */
    printf("=== PART 3: GET_CONF selector args ===\n");
    {
        for (uint32_t sel = 0; sel <= 4; ++sel) {
            uint8_t args[0x38];
            memset(args, 0, sizeof(args));
            memcpy(args, &sel, 4);
            memset(buf, 0xCC, sizeof(buf));
            size_t out = 0;
            int rc = a53_exchange_raw(&ctx, 0x01010010u, 0x38u, args,
                                      sizeof(args), buf, sizeof(buf), &out);
            printf("[*] GET_CONF sel=%u rc=%d out=%zu\n", sel, rc, out);
            if (rc == 0) {
                dump_flag(buf, out, 0x60);
                if (sel > 0) {
                    char path[48];
                    snprintf(path, sizeof(path), "/data/a53-spec2-conf-%u.bin", sel);
                    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                    if (fd >= 0) { write(fd, buf, out); close(fd); }
                }
            }
        }
    }

    /* ---- PART 4: the DIRECT calls (GET_MMU/GET_BACKTRACE/GET_PMU) ---- */
    printf("=== PART 4: the direct calls ===\n");
    {
        static const struct { uint32_t cmd; uint32_t argsz; const char *n; } calls[] = {
            { 0x01200021u, 0x30u, "GET_MMU" },
            { 0x01050030u, 0x28u, "GET_BACKTRACE" },
            { 0x01200031u, 0x20u, "GET_PMU" },
        };
        for (size_t k = 0; k < sizeof(calls) / sizeof(calls[0]); ++k) {
            uint8_t args[0x30];
            memset(args, 0, sizeof(args));
            memset(buf, 0xCC, sizeof(buf));
            size_t out = 0;
            errno = 0;
            int rc = a53_exchange_raw(&ctx, calls[k].cmd, calls[k].argsz,
                                      args, calls[k].argsz, buf,
                                      sizeof(buf), &out);
            printf("[*] %s rc=%d errno=%d out=%zu\n", calls[k].n, rc,
                   errno, out);
            if (rc == 0) {
                dump_flag(buf, out, 0x80);
                char path[48];
                snprintf(path, sizeof(path), "/data/a53-spec2-%s.bin",
                         calls[k].n);
                int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { write(fd, buf, out); close(fd);
                    printf("saved %s\n", path); }
            }
        }
    }

    /* ---- PART 5: the SRAM scan for the config block ---- */
    printf("=== PART 5: SRAM scan for 0x31000+0xb6000 (the policy block) ===\n");
    {
        static uint8_t chunk[0x1000];
        int found = 0;
        for (uint32_t off = 0; off < 0xC0000u && !found; off += 0x1000u) {
            memset(chunk, 0xCC, 0x1000u);
            ctx.last_status = -1;
            if (a53_read_raw(&ctx, off, chunk, 0x1000u) != 0) continue;
            for (size_t k = 0; k + 8 <= 0x1000u; k += 4) {
                uint32_t w1, w2;
                memcpy(&w1, chunk + k, 4);
                memcpy(&w2, chunk + k + 4, 4);
                if (w1 == 0x31000u && w2 == 0xb6000u) {
                    printf("  *** FOUND at SRAM 0x%05x (+%02zx) ***\n", off, k);
                    size_t dump_head_len = 0x80u;
                    if (k + dump_head_len > 0x1000u) dump_head_len = 0x1000u - k;
                    dump_flag(chunk + k, dump_head_len, dump_head_len);
                    found = 1;
                    break;
                }
            }
        }
        if (!found) printf("  pattern not found in the readable SRAM window\n");
    }

    a53_context_destroy(&ctx);
    a53_mmupatch_run_end("spec2");
    printf("[+] spec2 complete\n");
    return 0;
}
