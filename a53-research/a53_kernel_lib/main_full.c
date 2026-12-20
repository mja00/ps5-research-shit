/* Combined 13.60 payload: kernel patches + A53 dumps + DRAM probes in ONE ELF.
 *
 * One session, one context: this removes the sequencing risk between separate
 * payloads (the init-failure failure mode seen on hardware). Flow:
 *   1. resolve runtime kernel base, apply + verify the 4 patch sites
 *   2. init the A53 lib (locate mp40, mailbox) — requires the patches
 *   3. sanity 4 KiB read -> /data/a53-sram-00000000.bin
 *   4. spec-table scan -> save EL3 region + full SRAM window
 *   5. compact DRAM probes (boundary, mem-type matrix, readable types x DRAM)
 *   6. final patch-site re-verification before exit
 */

#include "a53_kernel_lib.h"
#include "a53_spec_enum.h"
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

#define PROBE_LEN 0x100u
static int readable_count;
static int refused_count;

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("save failed %s: %s\n", path, strerror(errno));
        return -1;
    }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) {
        printf("saved %s (%zu bytes)\n", path, len);
        return 0;
    }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static int probe(a53_context *ctx, const char *tag, uint32_t addr) {
    uint8_t buf[PROBE_LEN];
    memset(buf, 0xCC, sizeof(buf));
    ctx->last_status = -1;
    int rc = a53_read_raw(ctx, addr, buf, PROBE_LEN);
    if (rc == 0) {
        ++readable_count;
        printf("[%-8s] 0x%08x -> READABLE (status=0x%x)\n", tag, addr,
               (unsigned int)ctx->last_status);
        char path[64];
        snprintf(path, sizeof(path), "/data/a53-probe-%08x.bin", addr);
        save_file(path, buf, PROBE_LEN);
    } else {
        ++refused_count;
        printf("[%-8s] 0x%08x -> refused (rc=%d status=0x%x)\n", tag, addr, rc,
               (unsigned int)ctx->last_status);
    }
    return rc;
}

static const uint32_t mem_types[] = {
    0x020100u, 0x020000u, 0x020200u,
    0x400000u, 0x430000u, 0x030100u, 0x010100u, 0x040100u,
};

static const struct { uint32_t addr; const char *name; } dram_targets[] = {
    { 0x88100000u, "a53.elf image" },     /* EL3 log: 13.60 firmware, 0x171140 */
    { 0x88490000u, "ctrl dram text" },    /* EL3 log: controller_dram_text */
    { 0x88580000u, "SRAM G6 mirror" },    /* EL3 log: G6 view of SRAM segs */
    { 0x88700000u, "MM_MDSR" },           /* EL3 log: MM_MDSR (DeepSeek pred. ✓) */
    { 0x1c00000u,  "private DRAM" },      /* EL3 log: DramPriv PA, 4 MB */
    { 0x40000000u, "EL3 1GB map" },       /* EL3 log: EL3 RW mapping */
};

int main(void) {
    /* ---- 1. patches ---- */
    g_kernel_base = resolve_kernel_base();
    printf("[*] kdata/image base resolved: 0x%016llx\n",
           (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        char msg[64];
        printf("[!] patch FAILED, code=%d\n", rc);
        snprintf(msg, sizeof(msg), "KFPKG 13.60: FAIL code=%d", rc);
        notify(msg);
        return rc;
    }
    printf("[+] 4 patch sites verified\n");

    /* ---- 1b. DevKit mode: selector -> 3 (the install-path key) ---- */
    {
        int drc = apply_devkit_mode();
        if (drc != 0) {
            printf("[!] devkit mode failed, code=%d (continuing)\n", drc);
        }
    }

    /* ---- 2. lib init (device + mailbox) ---- */
    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 init failed: %s\n", strerror(errno));
        notify("KFPKG 13.60: A53 init FAIL");
        return 30;
    }
    ctx.trace_walk = 1;
    ctx.debug = 0;
    printf("[+] A53 mailbox initialized\n");

    /* ---- 2b. EL3 boot log FIRST (before any GET_CONF traffic evicts it) ---- */
    {
        uint8_t *logbuf = malloc(0xF0000u);  /* full msgbuf capacity */
        if (logbuf == NULL) {
            printf("[!] el3 log: malloc failed\n");
        } else {
            size_t got = 0;
            int mrc = a53_get_msgbuf(&ctx, logbuf, 0xF0000u, &got);
            if (mrc == 0) {
                save_file("/data/a53-el3-log.txt", logbuf, got);
                printf("[+] EL3 boot log captured (%zu bytes)\n", got);
            } else if (mrc == 1) {
                printf("[!] EL3 log: degraded 0x68-stub context (%zu bytes) — "
                       "distinct failure, not truncation\n", got);
                save_file("/data/a53-el3-log-degraded.bin", logbuf, got);
            } else {
                printf("[!] EL3 log pull failed: %s (status 0x%x)\n",
                       strerror(errno), (unsigned)ctx.last_status);
            }
            free(logbuf);
        }
    }

    /* ---- 3. sanity dump ---- */
    {
        static uint8_t buf[0x1000];
        if (a53_read(&ctx, 0x00000000u, buf, sizeof(buf)) != 0) {
            fprintf(stderr, "sanity read failed (status 0x%x): %s\n",
                    (unsigned)ctx.last_status, strerror(errno));
            notify("KFPKG 13.60: read FAIL");
            return 31;
        }
        save_file("/data/a53-sram-00000000.bin", buf, sizeof(buf));
    }

    /* ---- 4. spec scan + region saves ---- */
    {
        a53_spec_report report;
        if (a53_spec_scan(&ctx, &report) != 0) {
            printf("spec scan failed: %s\n", strerror(errno));
        } else if (!report.found) {
            printf("SDBGP spec table not located in [0, 0x28000)\n");
            /* The spec table is NOT in the low SRAM window on 13.60 (verified:
             * zero opcode patterns in the whole 768 KB capture; the table
             * lives in loader_el3_data at G6 PA 0x8801f000, outside reach).
             * So the write question is answered EMPIRICALLY: closed-loop
             * probe with the community-measured candidate opcode at a
             * scratch address past all declared SRAM segments (layout log:
             * segments end at 0x62000). */
            ctx.write_command_no = 0x01040031u;      /* community candidate */
            ctx.write_access_and_type = 0x02010006u; /* proven encoding */
            printf("=== empirical write probe (closed loop, scratch 0x63000) ===\n");
            int verified = 0;
            int wrc = a53_write_probe(&ctx, 0x63000u, &verified);
            if (wrc == 0 && verified) {
                printf("*** WRITE PRIMITIVE CONFIRMED at SRAM 0x63000 ***\n");
                notify("KFPKG 13.60: WRITE CONFIRMED");
            } else {
                printf("write probe result: rc=%d verified=%d (errno=%s, "
                       "last_status=0x%x)\n", wrc, verified,
                       strerror(errno), (unsigned)ctx.last_status);
            }
            ctx.write_command_no = 0;
            ctx.write_access_and_type = 0;
        } else {
            printf("spec table at SRAM 0x%05x, stride %u, %u entries\n",
                   report.table_offset, report.entry_stride, report.entry_count);
            for (uint32_t i = 0; i < report.entry_count; ++i) {
                printf("  [%2u] SRAM 0x%05x cmd=0x%08x handler=0x%08x\n", i,
                       report.entries[i].sram_offset,
                       report.entries[i].command_no, report.entries[i].handler);
            }
            printf("%s\n", report.has_write_family
                               ? "WRITE-family command PRESENT"
                               : "no write-family command in table");
        }
    }
    {
        static const struct { uint32_t start, len; const char *path; } regions[] = {
            { 0x000000u, 0x028000u, "/data/a53-el3-region.bin" },
            { 0x000000u, 0x0c0000u, "/data/a53-sram-full.bin" },
        };
        for (size_t i = 0; i < sizeof(regions) / sizeof(regions[0]); ++i) {
            uint8_t *region = malloc(regions[i].len);
            if (region == NULL) continue;
            if (a53_read(&ctx, regions[i].start, region, regions[i].len) == 0) {
                save_file(regions[i].path, region, regions[i].len);
            } else {
                printf("read failed for %s: %s\n", regions[i].path,
                       strerror(errno));
            }
            free(region);
        }
    }

    /* ---- 5. compact DRAM probes ---- */
    printf("=== boundary ===\n");
    probe(&ctx, "in-win", 0x0bff00u);
    probe(&ctx, "edge-A", 0x0c0000u);
    probe(&ctx, "edge-B", 0x0c1000u);
    probe(&ctx, "beyond", 0x0d0000u);

    printf("=== mem-type matrix (addr 0) ===\n");
    for (size_t i = 0; i < sizeof(mem_types) / sizeof(mem_types[0]); ++i) {
        ctx.mem_type_override = mem_types[i];
        char tag[16];
        snprintf(tag, sizeof(tag), "mt%06x", mem_types[i]);
        probe(&ctx, tag, 0x00000000u);
    }
    ctx.mem_type_override = 0;

    printf("=== DRAM targets (default type) ===\n");
    for (size_t i = 0; i < sizeof(dram_targets) / sizeof(dram_targets[0]); ++i) {
        probe(&ctx, dram_targets[i].name, dram_targets[i].addr);
    }

    printf("=== DRAM x readable types ===\n");
    static const uint32_t readable_types[] = { 0x020200u, 0x020000u };
    static const struct { uint32_t addr; const char *name; } alt_targets[] = {
        { 0x0c0000u,   "win-edge+0" },
        { 0x88200000u, "ctrl dev text" },
        { 0x40200000u, "el3 phase3 map A" },
        { 0x40400000u, "el3 phase3 map B" },
    };
    for (size_t t = 0; t < sizeof(readable_types) / sizeof(readable_types[0]); ++t) {
        ctx.mem_type_override = readable_types[t];
        char tag[16];
        snprintf(tag, sizeof(tag), "mt%06x", readable_types[t]);
        for (size_t i = 0; i < sizeof(alt_targets) / sizeof(alt_targets[0]); ++i) {
            probe(&ctx, tag, alt_targets[i].addr);
        }
    }
    ctx.mem_type_override = 0;

    printf("=== summary: %d READABLE, %d refused ===\n", readable_count,
           refused_count);

    /* ---- 5c. ULTIMATE: the A53 reveals its own physical mapping ----
     * The G6 addresses in the layout log are A53-side aliases; the host page
     * tables do not map the A53 address space. Two commands make the A53
     * hand us its own translations: the Syshub TLB entries (the G6<->PA
     * remap) and per-VA address translations (PAR values). */
    printf("=== ULTIMATE: A53 mapping reveal ===\n");
    {
        static uint8_t tlb[0x2000];
        size_t got = 0;
        int trc = a53_get_syshub_tlb(&ctx, tlb, sizeof(tlb), &got);
        if (trc == 0 && got > 0) {
            save_file("/data/a53-syshub-tlb.bin", tlb, got);
            size_t n = got / 0x20;
            printf("[tlb] %zu Syshub TLB entries:\n", n);
            for (size_t i = 0; i < n && i < 0x3f; ++i) {
                uint32_t id, t0, t1, t2, t3, sub, a1;
                memcpy(&id,  tlb + i * 0x20 + 4,  4);
                memcpy(&t0,  tlb + i * 0x20 + 8,  4);
                memcpy(&t1,  tlb + i * 0x20 + 12, 4);
                memcpy(&t2,  tlb + i * 0x20 + 16, 4);
                memcpy(&t3,  tlb + i * 0x20 + 20, 4);
                memcpy(&sub, tlb + i * 0x20 + 24, 4);
                memcpy(&a1,  tlb + i * 0x20 + 28, 4);
                printf("  [%2zu] id=%u tlb0=%08x tlb1=%08x tlb2=%08x tlb3=%08x sub=%08x attr1=%08x\n",
                       i, id, t0, t1, t2, t3, sub, a1);
            }
        } else {
            printf("[tlb] syshub tlb pull failed: %s\n", strerror(errno));
        }
    }
    {
        static const struct { uint64_t va; const char *name; } vas[] = {
            { 0x00107000ull, "EL3 text" },
            { 0x0011f000ull, "EL3 data (spec table)" },
            { 0x04c00000ull, "mm controller code" },
            { 0x06000000ull, "controller dev text" },
            { 0x06400000ull, "mm_controller_dram" },
        };
        for (size_t i = 0; i < sizeof(vas) / sizeof(vas[0]); ++i) {
            uint64_t par[4] = { 0, 0, 0, 0 };
            int arc = a53_address_translation(&ctx, vas[i].va, par);
            if (arc == 0) {
                printf("[at] va=%011llx -> PAR: E0R=%016llx E1W=%016llx E3R=%016llx E3W=%016llx\n",
                       (unsigned long long)vas[i].va,
                       (unsigned long long)par[0], (unsigned long long)par[1],
                       (unsigned long long)par[2], (unsigned long long)par[3]);
            } else {
                printf("[at] va=%011llx -> failed: %s\n",
                       (unsigned long long)vas[i].va, strerror(errno));
            }
        }
    }

    /* ---- 5d. direct-map hunt: can the x86 side address the A53 DRAM? ----
     * The A53 and x86 share physical memory (log evidence: x86-style MSI
     * 0xfee00000, IOMMU cmd buffer PA 0x1c8f0000 managed by the kernel).
     * If the kernel's direct map covers the A53 carve-out (G6 window
     * 0x88000000+), the whole 13.60 a53.elf image is readable without any
     * A53-side patching. Beacon: ELF magic at PA 0x88100000. */
    printf("=== direct-map hunt (PA 0x88100000, ELF magic beacon) ===\n");
    {
        static const uint64_t dm_bases[] = {
            0xffff800000000000ull,  /* generic Linux-style */
            0xffff888000000000ull,
            0xfffffe0000000000ull,
            0xffffffc000000000ull,
            0xffffffff00000000ull,
            0xffffffff80000000ull,
        };
        int found_dm = 0;
        for (size_t i = 0; i < sizeof(dm_bases) / sizeof(dm_bases[0]); ++i) {
            uint64_t va = dm_bases[i] + 0x88100000ull;
            uint8_t hdr[4];
            if (kernel_copyout != NULL &&
                kernel_copyout(va, hdr, sizeof(hdr)) == 0) {
                printf("[dm] base 0x%016llx: %02x %02x %02x %02x%s\n",
                       (unsigned long long)dm_bases[i],
                       hdr[0], hdr[1], hdr[2], hdr[3],
                       (hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' &&
                        hdr[3] == 'F') ? "  <<< ELF MAGIC — A53 FIRMWARE REACHABLE" : "");
                if (hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' &&
                    hdr[3] == 'F') {
                    found_dm = 1;
                    /* dump the first 0x1000 bytes as proof + start of image */
                    static uint8_t img[0x1000];
                    if (kernel_copyout(va, img, sizeof(img)) == 0) {
                        char path[64];
                        snprintf(path, sizeof(path), "/data/a53elf-dm-%08llx.bin",
                                 (unsigned long long)(dm_bases[i] & 0xffffffff));
                        save_file(path, img, sizeof(img));
                    }
                }
            } else {
                printf("[dm] base 0x%016llx: read failed\n",
                       (unsigned long long)dm_bases[i]);
            }
        }
        printf(found_dm
                   ? "[dm] RESULT: A53 DRAM reachable from x86 — full dump possible\n"
                   : "[dm] RESULT: no direct-map hit in candidate set\n");
    }

    /* ---- 6. final patch re-verification ---- */
    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        printf("[!] final check: patch sites CHANGED during run -> re-applying\n");
        notify("KFPKG 13.60: REVERT DETECTED");
        if (apply_nolock_patches() == 0) {
            printf("[+] re-applied successfully\n");
        }
    }

    notify("KFPKG 13.60: full run complete");
    printf("[+] full run complete\n");
    a53_context_destroy(&ctx);
    return 0;
}
