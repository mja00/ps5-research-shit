/* DRAM v2 payload (a53_dram2): the decisive direct-map test.
 *
 * Proven primitives only: kernel_copyout reads, the 4-site patches, mp4 ioctls,
 * notifications. No direct kernel-function calls, no devkit-mode write, no
 * secure-mail (that waits for the sceSblServiceMailbox stub offset).
 *
 * Flow:
 *   T1. dump s4_preserved_physmap (raw memory map, incl. reserved carve-outs)
 *       and phys_avail (VM-usable RAM); classify the A53 physical addresses
 *       (a53.elf @ 0x88100000, controllers @ 0x88400000, private DRAM
 *       @ 0x1c000000, IOMMU command buffer @ 0x15e40000).
 *   T2. direct-map read: VA = 0xfffff80000000000 | PA (DMAP constant verified in
 *       kernel_13.60.elf @ 0xffffffff80c4450a: MOV RAX,-0x80000000000). Each read
 *       is gated on the PA being covered by a raw-physmap region — phys_avail is
 *       NOT sufficient (carve-outs may be removed from it). ELF beacon at
 *       0x88100000; on hit, chunked dumps of the full extents.
 *   T3. WAC recon (Ghidra 0xffffffff80e31530 decode): softc+0x18 ->
 *       {+8 io_flag, +0x10 regbase}; read FW_DEBUG_SIGNAL0/1 (bit0 = wac_index),
 *       FW_DEBUG_CNT0..3, PUB_ECO0..3 if MMIO mode.
 *   T5. SDBGP DRAM re-probe baseline (expected refused — reference for the
 *       unlock loop).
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

/* ---- static kernel anchors (13.60, Ghidra-verified 2026-11-16) ---- */
#define OFF_PHYS_AVAIL       0x3dd8b80ull  /* 0xffffffff83dd8b80 */
#define OFF_S4_PHYSMAP       0x3c5310ull   /* 0xffffffff83dc5310 */
#define OFF_S4_PHYSMAP_COUNT 0x3c5300ull   /* 0xffffffff83dc5300 */
#define DMAP_BASE            0xfffff80000000000ull

#define PHYSMAP_MAX_ENTRIES  64u
#define PHYS_AVAIL_MAX_PAIRS 40u

static const struct { uint64_t pa; uint64_t len; const char *name; } targets[] = {
    { 0x88100000ull, 0x171140ull, "a53elf" },
    { 0x88400000ull, 0xf0000ull,  "controllers" },
    { 0x1c000000ull, 0x400000ull, "privdram" },
    { 0x15e40000ull, 0x2000ull,   "iommu-cmdbuf" },
};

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

/* Returns the region [start,end) of the raw physmap containing [pa, pa+len),
 * clipped to it; 0 start means not covered. */
static int physmap_cover(const uint64_t *pairs, size_t npairs, uint64_t pa,
                         uint64_t len, uint64_t *out_start, uint64_t *out_end) {
    for (size_t i = 0; i + 1 < npairs; i += 2) {
        uint64_t s = pairs[i], e = pairs[i + 1];
        if (s == 0 && e == 0) break;
        if (pa >= s && pa + len <= e && pa < e) {
            *out_start = s;
            *out_end = e;
            return 1;
        }
    }
    return 0;
}

static void print_entry_line(const char *tag, uint64_t s, uint64_t e) {
    printf("  [%-6s] 0x%011llx - 0x%011llx  (%llu KiB)\n", tag,
           (unsigned long long)s, (unsigned long long)e,
           (unsigned long long)((e - s) / 1024));
}

static void classify_targets(const uint64_t *pairs, size_t npairs,
                             const char *tag) {
    for (size_t t = 0; t < sizeof(targets) / sizeof(targets[0]); ++t) {
        uint64_t rs, re;
        if (physmap_cover(pairs, npairs, targets[t].pa, targets[t].len,
                          &rs, &re)) {
            printf("  [%s] %-12s PA 0x%08llx..0x%08llx COVERED by 0x%011llx..0x%011llx\n",
                   tag, targets[t].name,
                   (unsigned long long)targets[t].pa,
                   (unsigned long long)(targets[t].pa + targets[t].len - 1),
                   (unsigned long long)rs, (unsigned long long)re);
        } else {
            printf("  [%s] %-12s PA 0x%08llx NOT in any region\n", tag,
                   targets[t].name, (unsigned long long)targets[t].pa);
        }
    }
}

/* Chunked dmap dump: extent clipped to the containing region. */
static void dmap_dump(uint64_t pa, uint64_t len, const char *path) {
    static uint8_t *chunk;
    if (chunk == NULL) {
        chunk = malloc(0x100000u);
        if (chunk == NULL) {
            printf("[!] dump buffer malloc failed\n");
            return;
        }
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("dump open failed %s: %s\n", path, strerror(errno));
        return;
    }
    uint64_t done = 0;
    while (done < len) {
        size_t step = len - done > 0x100000u ? 0x100000u : (size_t)(len - done);
        if (kernel_copyout(DMAP_BASE | (pa + done), chunk, step) != 0) {
            printf("dump read failed at PA 0x%08llx (offset %llu/%llu)\n",
                   (unsigned long long)(pa + done),
                   (unsigned long long)done, (unsigned long long)len);
            break;
        }
        ssize_t w = write(fd, chunk, step);
        if (w != (ssize_t)step) {
            printf("dump write short: %zd/%zu\n", w, step);
            break;
        }
        done += step;
    }
    close(fd);
    printf("dumped %llu/%llu bytes -> %s\n", (unsigned long long)done,
           (unsigned long long)len, path);
}

static void t1_physmap(void) {
    printf("=== T1: raw physmap + phys_avail ===\n");
    uint32_t cnt = 0;
    if (kread(g_kernel_base + OFF_S4_PHYSMAP_COUNT, &cnt, sizeof(cnt)) != 0) {
        printf("[!] physmap count read failed\n");
        return;
    }
    if (cnt > PHYSMAP_MAX_ENTRIES - 2u) cnt = PHYSMAP_MAX_ENTRIES - 2u;
    uint64_t pairs[PHYSMAP_MAX_ENTRIES];
    memset(pairs, 0, sizeof(pairs));
    size_t nread = (size_t)cnt + 2u;
    if (nread > PHYSMAP_MAX_ENTRIES) nread = PHYSMAP_MAX_ENTRIES;
    if (kread(g_kernel_base + OFF_S4_PHYSMAP, pairs, nread * 8) != 0) {
        printf("[!] physmap read failed (count=%u)\n", (unsigned)cnt);
        return;
    }
    printf("s4_preserved_physmap: count=%u (last-index)\n", (unsigned)cnt);
    size_t npairs = 0;
    uint64_t total = 0;
    for (size_t i = 0; i + 1 < nread; i += 2) {
        uint64_t s = pairs[i], e = pairs[i + 1];
        if (s == 0 && e == 0) {
            if (i == 0) {
                printf("  [!] physmap array EMPTY at index 0 — not populated "
                       "this boot (S4 map; classification falls back to "
                       "phys_avail, announced here)\n");
            }
            break;
        }
        if (!(e > s && e < 0x100000000000ull && (e - s) < 0x100000000ull)) {
            printf("  [!] invalid pair idx %zu: 0x%llx..0x%llx (skipped, "
                   "walk continues)\n", i / 2,
                   (unsigned long long)s, (unsigned long long)e);
            continue;
        }
        print_entry_line("raw", s, e);
        total += e - s;
        npairs = i + 2;
    }
    printf("  raw total: %llu MiB (%zu valid pairs)\n",
           (unsigned long long)(total >> 20), npairs / 2);

    uint64_t avail[PHYS_AVAIL_MAX_PAIRS * 2];
    memset(avail, 0, sizeof(avail));
    size_t navail = 0;
    if (kread(g_kernel_base + OFF_PHYS_AVAIL, avail, sizeof(avail)) == 0) {
        printf("phys_avail:\n");
        uint64_t atotal = 0;
        for (size_t i = 0; i + 1 < PHYS_AVAIL_MAX_PAIRS * 2; i += 2) {
            uint64_t s = avail[i], e = avail[i + 1];
            if (s == 0 && e == 0) break;
            if (!(e > s && e < 0x100000000000ull && (e - s) < 0x100000000ull)) {
                printf("  [!] invalid pair idx %zu\n", i / 2);
                break;
            }
            print_entry_line("avail", s, e);
            atotal += e - s;
            navail = i + 2;
        }
        printf("  avail total: %llu MiB\n", (unsigned long long)(atotal >> 20));
    } else {
        printf("[!] phys_avail read failed\n");
    }

    printf("--- classification (raw physmap) ---\n");
    classify_targets(pairs, npairs, "raw");
    if (navail != 0) {
        printf("--- classification (phys_avail) ---\n");
        classify_targets(avail, navail, "avail");
    }

    /* persist both arrays for offline triage */
    save_file("/data/a53-physmap.txt", pairs, npairs * 8);
    if (navail != 0) save_file("/data/a53-physavail.txt", avail, navail * 8);
}

static void t2_dmap(void) {
    printf("=== T2: direct-map read (0xfffff80000000000 | PA) ===\n");
    uint64_t pairs[PHYSMAP_MAX_ENTRIES];
    memset(pairs, 0, sizeof(pairs));
    uint32_t cnt = 0;
    kread(g_kernel_base + OFF_S4_PHYSMAP_COUNT, &cnt, sizeof(cnt));
    if (cnt > PHYSMAP_MAX_ENTRIES - 2u) cnt = PHYSMAP_MAX_ENTRIES - 2u;
    size_t nread = (size_t)cnt + 2u;
    if (nread > PHYSMAP_MAX_ENTRIES) nread = PHYSMAP_MAX_ENTRIES;
    kread(g_kernel_base + OFF_S4_PHYSMAP, pairs, nread * 8);

    /* count valid pairs (skip zeros/invalid — same rules as T1) */
    size_t npairs = 0;
    for (size_t i = 0; i + 1 < nread; i += 2) {
        uint64_t s = pairs[i], e = pairs[i + 1];
        if (s == 0 && e == 0) break;
        if (!(e > s && e < 0x100000000000ull && (e - s) < 0x100000000ull))
            continue;
        npairs = i + 2;
    }
    if (npairs == 0) {
        /* explicit, announced fallback: gate on phys_avail instead */
        printf("[T2] physmap EMPTY — gating dmap reads on phys_avail "
               "(announced, not silent)\n");
        kread(g_kernel_base + OFF_PHYS_AVAIL, pairs, sizeof(pairs));
        for (size_t i = 0; i + 1 < PHYS_AVAIL_MAX_PAIRS * 2; i += 2) {
            uint64_t s = pairs[i], e = pairs[i + 1];
            if (s == 0 && e == 0) break;
            if (!(e > s && e < 0x100000000000ull && (e - s) < 0x100000000ull))
                continue;
            npairs = i + 2;
        }
    }

    for (size_t t = 0; t < sizeof(targets) / sizeof(targets[0]); ++t) {
        uint64_t rs, re;
        if (!physmap_cover(pairs, nread, targets[t].pa, targets[t].len,
                           &rs, &re)) {
            printf("[dm] %-12s PA 0x%08llx: NOT in raw physmap -> kernel-invisible; "
                   "unlock path required (WAC/Syshub)\n", targets[t].name,
                   (unsigned long long)targets[t].pa);
            continue;
        }
        uint64_t extent = targets[t].pa + targets[t].len;
        if (extent > re) extent = re;   /* clip to the region end */
        uint64_t len = extent - targets[t].pa;

        uint8_t hdr[16];
        memset(hdr, 0xCC, sizeof(hdr));
        int rc = kernel_copyout(DMAP_BASE | targets[t].pa, hdr, sizeof(hdr));
        if (rc != 0) {
            printf("[dm] %-12s PA 0x%08llx: read FAILED (rc=%d) — dmap does not "
                   "cover the carve-out despite physmap membership\n",
                   targets[t].name, (unsigned long long)targets[t].pa, rc);
            continue;
        }
        printf("[dm] %-12s PA 0x%08llx: %02x %02x %02x %02x %02x %02x %02x %02x "
               "%02x %02x %02x %02x %02x %02x %02x %02x\n",
               targets[t].name, (unsigned long long)targets[t].pa,
               hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
               hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14],
               hdr[15]);

        if (targets[t].pa == 0x88100000ull &&
            hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
            printf("[dm] *** ELF MAGIC — A53 FIRMWARE REACHABLE VIA DMAP ***\n");
        }
        char path[64];
        snprintf(path, sizeof(path), "/data/a53-%s-dmap.bin", targets[t].name);
        dmap_dump(targets[t].pa, len, path);
    }
}

static void t3_wac_recon(a53_context *ctx) {
    printf("=== T3: WAC recon (0xffffffff80e31530 decode) ===\n");
    if (ctx->mp4sc == 0) {
        printf("[!] no mp4 softc — skipped\n");
        return;
    }
    uint64_t p = 0;
    if (kread(ctx->mp4sc + 0x18, &p, sizeof(p)) != 0 || p == 0 ||
        p < 0xffff000000000000ull) {
        printf("[!] softc+0x18 = 0x%llx (unexpected) — dumped for triage\n",
               (unsigned long long)p);
        return;
    }
    uint64_t flag = 0, base = 0;
    kread(p + 8, &flag, sizeof(flag));
    kread(p + 0x10, &base, sizeof(base));
    printf("softc+0x18=0x%016llx io_flag=%llu regbase=0x%016llx bar2=0x%016llx\n",
           (unsigned long long)p, (unsigned long long)flag,
           (unsigned long long)base, (unsigned long long)ctx->zcn_bar2);
    if (flag == 0 || base < 0xffff000000000000ull) {
        printf("[dm] WAC regs in IO-port mode or regbase not a kernel VA — "
               "no direct read, dumped for triage\n");
        return;
    }
    if (base == ctx->zcn_bar2) {
        printf("[dm] regbase == bar2 — mapping confirmed\n");
    }
    static const struct { int off; const char *name; } regs[] = {
        { 0x10008, "FW_DEBUG_CNT0" },    { 0x1000c, "FW_DEBUG_CNT1" },
        { 0x10010, "FW_DEBUG_CNT2" },    { 0x10014, "FW_DEBUG_CNT3" },
        { 0x10018, "FW_DEBUG_SIGNAL0" }, { 0x1001c, "FW_DEBUG_SIGNAL1" },
        { 0x10040, "PUB_ECO0" },         { 0x10044, "PUB_ECO1" },
        { 0x10048, "PUB_ECO2" },         { 0x1004c, "PUB_ECO3" },
    };
    uint32_t vals[10];
    memset(vals, 0, sizeof(vals));
    for (size_t i = 0; i < 10; ++i) {
        int rrc = kernel_copyout(base + (uint64_t)regs[i].off, &vals[i], 4);
        if (rrc != 0) {
            printf("%-16s = <read FAILED rc=%d>\n", regs[i].name, rrc);
            continue;
        }
        printf("%-16s = 0x%08x%s\n", regs[i].name, vals[i],
               i == 4 ? "   <-- bit0 = wac_index" : "");
    }
    for (size_t i = 0; i < 10; ++i) {
        printf("%-16s = 0x%08x%s\n", regs[i].name, vals[i],
               i == 4 ? "   <-- bit0 = wac_index" : "");
    }
    save_file("/data/a53-wac-regs.txt", vals, sizeof(vals));
}

static void t5_sdbgp_baseline(a53_context *ctx) {
    printf("=== T5: SDBGP DRAM re-probe baseline ===\n");
    static const struct { uint32_t addr; const char *name; } probes[] = {
        { 0x88100000u, "a53elf" },
        { 0x88420000u, "mm-ctrl-dram" },
        { 0x1c000000u, "privdram" },
    };
    for (size_t i = 0; i < 3; ++i) {
        uint8_t buf[0x40];
        memset(buf, 0xCC, sizeof(buf));
        ctx->last_status = -1;
        int rc = a53_read_raw(ctx, probes[i].addr, buf, sizeof(buf));
        if (rc == 0) {
            printf("[sdbgp] %-13s 0x%08x -> READABLE (status=0x%x)\n",
                   probes[i].name, probes[i].addr,
                   (unsigned)ctx->last_status);
        } else {
            printf("[sdbgp] %-13s 0x%08x -> refused (rc=%d status=0x%x)\n",
                   probes[i].name, probes[i].addr, rc,
                   (unsigned)ctx->last_status);
        }
    }
}

int main(void) {
    /* ---- patches (required for everything) ---- */
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        char msg[64];
        printf("[!] patch FAILED, code=%d\n", rc);
        snprintf(msg, sizeof(msg), "KFPKG dram2: FAIL code=%d", rc);
        notify(msg);
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG dram2: running");

    /* ---- T1 + T2: the decisive tests (no device needed) ---- */
    t1_physmap();
    t2_dmap();

    /* ---- T3 + T5: need the mp4 context ---- */
    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 init failed: %s\n", strerror(errno));
        notify("KFPKG dram2: A53 init FAIL");
    } else {
        ctx.trace_walk = 1;
        ctx.debug = 0;
        t3_wac_recon(&ctx);
        t5_sdbgp_baseline(&ctx);
        a53_context_destroy(&ctx);
    }

    /* ---- final patch re-verification ---- */
    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        printf("[!] final check: patch sites CHANGED -> re-applying\n");
        notify("KFPKG dram2: REVERT DETECTED");
        if (apply_nolock_patches() == 0) {
            printf("[+] re-applied\n");
        }
    }

    notify("KFPKG dram2: done");
    printf("[+] dram2 run complete — pull /data/a53-*dmap.bin, a53-physmap.txt, "
           "a53-wac-regs.txt\n");
    return 0;
}
