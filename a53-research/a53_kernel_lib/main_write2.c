/* a53_write2.elf — the SDBGP write-probe RERUN (Run 6 was AMBER, never rerun).
 *
 * Why this is the critical path now: the memtype sweep (STRIKE 5) proved the
 * mem_type field is IGNORED by the 13.60 read handler (256/256 identical bytes
 * at the witness; 512/512 refusals at MMIO/G6) — the debug gate is the ADDRESS
 * check inside the A53's read handler, whose code lives in the encrypted G6
 * image. The only lever that can touch the A53's own code is the A53-side
 * WRITE primitive. A confirmed SRAM write opens the A53-side patching path.
 *
 * The lib is evidence-gated: ctx.write_command_no + ctx.write_access_and_type
 * must come from decode evidence. Candidates (never all tested live):
 *   1. cmd 0x01040031, access 0x02010002   (cragson-era encoding)
 *   2. cmd 0x01040031, access 0x02010001
 *   3. cmd 0x01040021, access 0x02010002
 *   4. cmd 0x01040021, access 0x02010001
 * Each candidate runs the lib's CLOSED-LOOP probe at the SRAM padding zone
 * 0x5f0000 (uninitialized per FW 13.60 measurements): write 16 B pattern ->
 * read back -> compare -> restore original. Fully reversible, 16 bytes max.
 *
 * ZERO console risk: at most one 16-byte write per candidate, always restored.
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

#define LEN    16

/* Write-target candidates: empty (all-00), stable-between-captures 4K zones
 * inside the SRAM window (from the mmu0 baseline diff map + empty-zone scan).
 * The payload reads each first and uses the first verifiably-readable one.
 * NOTE: the first write2 attempt targeted 0x5f0000 — a transcription bug
 * (main.c's probe address is 0x05F000, five hex digits); 0x5f0000 is OUTSIDE
 * the [0,0xC0000) window and was refused, aborting safely by design. */
static const uint32_t targets[] = { 0x62000u, 0x82000u, 0xa0000u };

static const struct { uint32_t cmd; uint32_t acc; const char *name; } cands[] = {
    { 0x01040031u, 0x02010002u, "cragson cmd=0x01040031 acc=0x02010002" },
    { 0x01040031u, 0x02010001u, "cmd=0x01040031 acc=0x02010001" },
    { 0x01040021u, 0x02010002u, "cmd=0x01040021 acc=0x02010002" },
    { 0x01040021u, 0x02010001u, "cmd=0x01040021 acc=0x02010001" },
};

static const char *rcname(int rc) {
    switch (rc) {
        case 0: return "WRITE CONFIRMED";
        case -ENOTSUP: return "ENOTSUP (fields not configured)";
        case -EIO: return "EIO (transport ok, memory unchanged)";
        case -EPROTO: return "EPROTO (no valid write-result record)";
        case -EFAULT: return "EFAULT (read-back/restore transport failed)";
        default: return "other";
    }
}

int main(void) {
    int prc = a53_mmupatch_run_start("write2");
    if (prc != 0) return prc;

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        printf("[!] A53 ctx init failed: %s\n", strerror(errno));
        notify("KFPKG write2: ctx FAIL");
        a53_mmupatch_run_end("write2");
        return 30;
    }
    ctx.trace_walk = 0;
    ctx.debug = 1;   /* print request echo + response dump on parse failures */

    /* pick the first verifiably-readable empty target */
    uint32_t target = 0;
    uint8_t orig[LEN];
    for (size_t t = 0; t < sizeof(targets) / sizeof(targets[0]); ++t) {
        memset(orig, 0xCC, LEN);
        ctx.last_status = -1;
        int rrc = a53_read_raw(&ctx, targets[t], orig, LEN);
        if (rrc == 0) {
            int z = 1;
            for (int k = 0; k < LEN; ++k) if (orig[k] != 0x00) { z = 0; break; }
            target = targets[t];
            printf("[*] target @ 0x%05x: read ok (", target);
            for (int k = 0; k < LEN; ++k) printf("%02x ", orig[k]);
            printf(")%s\n", z ? " — all-00 (empty, stable zone) ✓" : " — NOT empty (unexpected)");
            break;
        }
        printf("[*] target @ 0x%05x: READ refused (status=0x%x) — trying next\n",
               targets[t], (unsigned)ctx.last_status);
    }
    if (target == 0) {
        printf("[!] no readable target — aborting (no write attempted)\n");
        a53_context_destroy(&ctx);
        a53_mmupatch_run_end("write2");
        return 31;
    }

    int confirmed = 0;
    for (size_t c = 0; c < sizeof(cands) / sizeof(cands[0]) && !confirmed; ++c) {
        ctx.write_command_no = cands[c].cmd;
        ctx.write_access_and_type = cands[c].acc;
        printf("=== candidate %zu: %s ===\n", c + 1, cands[c].name);
        int verified = 0;
        errno = 0;
        int wrc = a53_write_probe(&ctx, target, &verified);
        printf("  rc=%d (%s) verified=%d errno=%d(%s)\n",
               wrc, rcname(wrc), verified, errno, strerror(errno));
        if (wrc == 0 && verified) {
            confirmed = 1;
            printf("  *** A53 WRITE PRIMITIVE CONFIRMED — the A53-side patch "
                   "path is OPEN ***\n");
            char nmsg[64];
            snprintf(nmsg, sizeof(nmsg), "%s", "KFPKG write2: WRITE CONFIRMED");
            notify(nmsg);
        }
        /* post-state check */
        uint8_t post[LEN];
        memset(post, 0xCC, LEN);
        if (a53_read_raw(&ctx, target, post, LEN) == 0) {
            if (memcmp(post, orig, LEN) == 0)
                printf("  post-state: original restored/unchanged\n");
            else {
                printf("  post-state: CHANGED — dumping: ");
                for (int k = 0; k < LEN; ++k) printf("%02x ", post[k]);
                printf("\n  restoring original via a53_write...\n");
                ctx.write_command_no = cands[c].cmd;
                ctx.write_access_and_type = cands[c].acc;
                int rst = a53_write(&ctx, target, orig, LEN);
                printf("  restore rc=%d\n", rst);
            }
        }
    }

    if (!confirmed)
        printf("[*] no candidate confirmed the write — next: the remaining "
               "0x0104xxxx spec-table commands (needs the spec table decode) "
               "or the scene's known write encoding\n");
    a53_context_destroy(&ctx);
    a53_mmupatch_run_end("write2");
    return 0;
}
