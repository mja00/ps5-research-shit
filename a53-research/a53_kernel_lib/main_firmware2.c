/* a53_firmware_2.elf — the SDBGP read with cragson's mem_type (0x020000).
 *
 * The reference (cragson/a53-code-exec, wiki-verified) reads the A53 firmware
 * with mem_type = PA_TO_EL3_VA = 0x020000 — a DIFFERENT Syshub window than
 * the 0x020100 we always used (the SRAM window [0, 0xC0000)).
 * Verified beacons in that window:
 *   PA 0x88440000 = the firmware ELF header (0x464c457f)
 *   PA 0x88001000 = the A53's L2 page table (L2[0] = table descriptor)
 *   L3 walk: VA 0x110850 -> L3[0x110] -> code PA (instr 0x91168C21)
 *            VA 0x1235ac -> L3[0x123] -> string PA
 * Flow: probe both mem_types at the beacons, then walk L2->L3 and resolve
 * the firmware VAs. Zero crash risk (transport-level reads only).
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

#define FIRMWARE_ELF_PA 0x88440000ull
#define L2_TABLE_PA     0x88001000ull
#define INSTR_VA        0x110850ull
#define INSTR_EXPECTED  0x91168C21u
#define STRING_VA       0x1235acull
#define MT_EL3_PA       0x020000u   /* cragson's PA_TO_EL3_VA */
#define MT_SRAM         0x020100u   /* our usual (SRAM window) */

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu bytes)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static int probe(a53_context *ctx, uint32_t mt, uint32_t pa, uint8_t *out,
                 size_t len, const char *tag) {
    uint8_t tmp[64];
    if (len > sizeof(tmp)) len = sizeof(tmp);
    memset(tmp, 0xCC, len);
    ctx->mem_type_override = mt;
    ctx->last_status = -1;
    int rc = a53_read_raw(ctx, pa, tmp, (size_t)len);
    ctx->mem_type_override = 0;
    printf("[mt %06x] %-28s PA 0x%08x: %s status=0x%x\n", mt, tag, pa,
           rc == 0 ? "READ OK" : "refused", (unsigned)ctx->last_status);
    if (rc == 0) {
        printf("           ");
        for (size_t i = 0; i < (len > 16 ? 16 : len); ++i)
            printf(" %02x", tmp[i]);
        printf("\n");
        if (out) memcpy(out, tmp, len);
    }
    return rc;
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG fw2: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG fw2: running");

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 init failed: %s\n", strerror(errno));
        notify("KFPKG fw2: A53 init FAIL");
        return 30;
    }
    ctx.trace_walk = 1;
    ctx.debug = 0;

    /* sanity: SRAM read with the usual type (transport alive?) */
    uint8_t sram[16];
    if (probe(&ctx, MT_SRAM, 0x0u, sram, 16, "sanity SRAM 0x0") != 0) {
        printf("[!] transport dead — aborting\n");
        notify("KFPKG fw2: transport dead");
        a53_context_destroy(&ctx);
        return 31;
    }

    /* THE test: both mem_types at the firmware beacon */
    uint8_t magic[16];
    int elf_new = probe(&ctx, MT_EL3_PA, FIRMWARE_ELF_PA, magic, 16,
                        "firmware ELF (cragson beacon)");
    int elf_old = probe(&ctx, MT_SRAM, FIRMWARE_ELF_PA, NULL, 16,
                        "firmware ELF (our old type)");

    if (elf_new == 0 && magic[0] == 0x7f && magic[1] == 'E') {
        printf("[+] *** FIRMWARE ELF HEADER READABLE VIA mem_type 0x020000 "
               "***\n");
        save_file("/data/a53-fw-head.bin", magic, 16);

        /* the A53's own page tables, readable in the same window */
        uint64_t l2_0 = 0;
        uint8_t l2b[8];
        if (probe(&ctx, MT_EL3_PA, L2_TABLE_PA, l2b, 8,
                  "L2[0] @ PA 0x88001000") == 0) {
            memcpy(&l2_0, l2b, 8);
            printf("[l2] L2[0] = 0x%016llx %s\n",
                   (unsigned long long)l2_0,
                   (l2_0 & 3) == 3 ? "(table descriptor OK)"
                                   : "(NOT a table descriptor)");
            if ((l2_0 & 3) == 3) {
                uint64_t l3_pa = l2_0 & 0x0000fffffffff000ull;
                printf("[l2] L3 table PA = 0x%011llx\n",
                       (unsigned long long)l3_pa);

                /* VA 0x110850 -> L3 index 0x110 */
                uint64_t l3e = 0;
                uint8_t l3b[8];
                uint32_t l3e_pa = (uint32_t)(l3_pa + 0x110ull * 8);
                if (probe(&ctx, MT_EL3_PA, l3e_pa, l3b, 8,
                          "L3[0x110] (code VA 0x110850)") == 0) {
                    memcpy(&l3e, l3b, 8);
                    uint64_t pa_instr =
                        (l3e & 0x0000fffffffff000ull) | (INSTR_VA & 0xfffull);
                    printf("[l3] code PA = 0x%09llx\n",
                           (unsigned long long)pa_instr);
                    uint32_t instr = 0;
                    uint8_t ib[8];
                    if (probe(&ctx, MT_EL3_PA, (uint32_t)pa_instr, ib, 8,
                              "the instruction itself") == 0) {
                        memcpy(&instr, ib, 4);
                        printf("[chk] instruction = 0x%08x %s\n", instr,
                               instr == INSTR_EXPECTED
                                   ? "(CONFIRMED — cragson's exact constant)"
                                   : "(different — firmware differs from "
                                     "02.00, still a valid read!)");
                    }
                    save_file("/data/a53-l3entry.bin", l3b, 8);
                }
                /* VA 0x1235ac -> L3 index 0x123 */
                uint8_t l3s[8];
                uint32_t l3s_pa = (uint32_t)(l3_pa + 0x123ull * 8);
                if (probe(&ctx, MT_EL3_PA, l3s_pa, l3s, 8,
                          "L3[0x123] (string VA 0x1235ac)") == 0) {
                    uint64_t l3s_v = 0;
                    memcpy(&l3s_v, l3s, 8);
                    uint64_t pa_str = (l3s_v & 0x0000fffffffff000ull) |
                                      (STRING_VA & 0xfffull);
                    printf("[l3] string PA = 0x%09llx\n",
                           (unsigned long long)pa_str);
                    uint8_t str[24];
                    memset(str, 0, sizeof(str));
                    if (probe(&ctx, MT_EL3_PA, (uint32_t)pa_str, str, 22,
                              "the version string") == 0) {
                        printf("[str] \"%.22s\"\n", (char *)str);
                    }
                    save_file("/data/a53-l3str.bin", l3s, 8);
                }
            }
        }
    } else {
        printf("[!] the 0x020000 window does not reach the firmware on this "
               "boot — full log needed\n");
    }

    a53_context_destroy(&ctx);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG fw2: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG fw2: done");
    printf("[+] firmware-2 run complete\n");
    return 0;
}
