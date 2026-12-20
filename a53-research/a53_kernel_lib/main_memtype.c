/* a53_memtype.elf — the mem_type SWEEP: find the debug window that reaches
 * A53 MMIO and the G6 DRAM (the lever for the dump-via-debug goal).
 *
 * Background: the known readable types are 0x020100 (SRAM [0,0xC0000)),
 * 0x020000 and 0x020200 (readable at low addresses, refused at Syshub MMIO
 * 0x03230000 and G6 DRAM). The three types differ only in BYTE[1]:
 * 0x02 XX 00. Hypothesis: byte[1] = a window/routing index 0x00..0xFF and the
 * wider enum was never probed. mmu0 proved the three known types REFUSED at
 * the Syshub registers — so the lever is a type we have not tried.
 *
 * Plan (all read-only, 64-byte probes, transport only — zero MCE risk):
 *   Part 1: full sweep mem_type = 0x0200..0x02FF (byte1 = 0x00..0xFF)
 *           against the SRAM witness (PA 0x0, 64 B). Classify each:
 *           refused / all-FF / all-00 / LIVE. The live list = the enum.
 *   Part 2: for every type that was LIVE on the witness, probe:
 *           (a) Syshub TLB registers @ 0x03230000 (64 B)
 *           (b) G6 DRAM (el3.loader LMA) @ 0x80000000 (64 B)
 *           Any LIVE hit = the lever identified. Save + print head words.
 *
 * This is the decisive experiment named in A53_MMU_UNLOCK_PLAN section 5,
 * lever 1. No writes anywhere.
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

#define PROBE_LEN     0x40u
#define SYSHUB_BASE   0x03230000u
#define G6_FW_BASE    0x80000000u
#define SRAM_WITNESS  0x00000000u

static uint8_t probe[PROBE_LEN];

static int probe_read(a53_context *ctx, uint32_t mem_type, uint32_t addr,
                      uint8_t *out, uint32_t *status_out) {
    memset(out, 0xCC, PROBE_LEN);
    ctx->mem_type_override = mem_type;
    ctx->last_status = -1;
    int rrc = a53_read_raw(ctx, addr, out, PROBE_LEN);
    ctx->mem_type_override = 0;
    if (status_out) *status_out = (uint32_t)ctx->last_status;
    return rrc;
}

static int is_ff(const uint8_t *b) {
    for (uint32_t k = 0; k < PROBE_LEN; ++k) if (b[k] != 0xFF) return 0;
    return 1;
}
static int is_zero(const uint8_t *b) {
    for (uint32_t k = 0; k < PROBE_LEN; ++k) if (b[k] != 0x00) return 0;
    return 1;
}

int main(void) {
    int prc = a53_mmupatch_run_start("memtype");
    if (prc != 0) return prc;

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        printf("[!] A53 ctx init failed: %s\n", strerror(errno));
        notify("KFPKG memtype: ctx FAIL");
        a53_mmupatch_run_end("memtype");
        return 30;
    }
    ctx.trace_walk = 0;
    ctx.debug = 0;

    printf("=== PART 1: mem_type sweep 0x02XX00 (byte1 = 0x00..0xFF) — SRAM witness @ 0x0 ===\n");
    int live_types[256];
    int live_count = 0;
    for (unsigned b1 = 0; b1 <= 0xFF; ++b1) {
        uint32_t mt = 0x020000u | (b1 << 8);
        uint32_t st = 0;
        int rrc = probe_read(&ctx, mt, SRAM_WITNESS, probe, &st);
        if (rrc != 0) { continue; }                    /* refused — silent skip */
        if (is_ff(probe)) { continue; }
        if (is_zero(probe)) { continue; }
        live_types[live_count++] = (int)mt;
        printf("  [LIVE] mem_type 0x%06x — witness OK: %02x %02x %02x %02x\n",
               mt, probe[0], probe[1], probe[2], probe[3]);
    }
    printf("[*] live types on witness: %d\n", live_count);
    /* add the three known types explicitly in case their encoding differs */
    {
        const uint32_t known[3] = { 0x020100u, 0x020000u, 0x020200u };
        for (int k = 0; k < 3; ++k) {
            int have = 0;
            for (int i = 0; i < live_count; ++i) if (live_types[i] == (int)known[k]) { have = 1; break; }
            if (!have) {
                uint32_t st = 0;
                if (probe_read(&ctx, known[k], SRAM_WITNESS, probe, &st) == 0 &&
                    !is_ff(probe) && !is_zero(probe)) {
                    if (live_count < 256) live_types[live_count++] = (int)known[k];
                    printf("  [LIVE+] known type 0x%06x — witness OK\n", known[k]);
                }
            }
        }
    }

    printf("=== PART 2: live types -> Syshub MMIO 0x%08x and G6 DRAM 0x%08x ===\n",
           SYSHUB_BASE, G6_FW_BASE);
    int lever_found = 0;
    for (int i = 0; i < live_count; ++i) {
        uint32_t mt = (uint32_t)live_types[i];
        uint32_t st = 0;
        /* (a) Syshub registers */
        int rrc = probe_read(&ctx, mt, SYSHUB_BASE, probe, &st);
        if (rrc == 0 && !is_ff(probe) && !is_zero(probe)) {
            printf("  *** LEVER CANDIDATE: mem_type 0x%06x reads Syshub MMIO! ***\n", mt);
            printf("    head: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                   probe[0], probe[1], probe[2], probe[3],
                   probe[4], probe[5], probe[6], probe[7]);
            char path[48];
            snprintf(path, sizeof(path), "/data/a53-memtype-syshub-%06x.bin", mt);
            {
                int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { write(fd, probe, PROBE_LEN); close(fd); printf("    saved %s\n", path); }
            }
            ++lever_found;
        } else if (rrc == 0) {
            printf("  mem_type 0x%06x Syshub: %s\n", mt, is_ff(probe) ? "all-FF" : "all-00");
        } else {
            printf("  mem_type 0x%06x Syshub: refused (status=0x%x)\n", mt, st);
        }
        /* (b) G6 DRAM */
        rrc = probe_read(&ctx, mt, G6_FW_BASE, probe, &st);
        if (rrc == 0 && !is_ff(probe) && !is_zero(probe)) {
            printf("  *** G6 VIA DEBUG: mem_type 0x%06x reads the firmware LMA! ***\n", mt);
            printf("    head: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                   probe[0], probe[1], probe[2], probe[3],
                   probe[4], probe[5], probe[6], probe[7]);
            char path[48];
            snprintf(path, sizeof(path), "/data/a53-memtype-g6-%06x.bin", mt);
            {
                int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { write(fd, probe, PROBE_LEN); close(fd); printf("    saved %s\n", path); }
            }
            ++lever_found;
        } else if (rrc == 0) {
            printf("  mem_type 0x%06x G6: %s\n", mt, is_ff(probe) ? "all-FF" : "all-00");
        } else {
            printf("  mem_type 0x%06x G6: refused (status=0x%x)\n", mt, st);
        }
    }

    if (live_count == 0)
        printf("[!] no live types on the witness — the encoding family may differ "
               "(0x01XX00/0x03XX00 candidates for the next sweep)\n");
    if (lever_found == 0)
        printf("[*] no MMIO/G6 hit in this family — report the live list; the "
               "next sweep = first-byte variants\n");
    else
        printf("[+] %d lever candidate(s) — mmu1 canary targets identified\n", lever_found);

    a53_context_destroy(&ctx);
    a53_mmupatch_run_end("memtype");
    return 0;
}
