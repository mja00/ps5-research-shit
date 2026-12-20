/* a53_mmu0.elf — READ-ONLY reconnaissance for the G6 firmware unlock (Phase 1).
 *
 * NO WRITES. Establishes the BASELINE of what the debug API can read TODAY
 * (SRAM + DRAM + routing state), so that after a53_mmu1 modifies the MMU/routing
 * data, the delta is measurable. The dump-via-debug after modification is the goal.
 *
 * From the 1.00 symbolized reference (re-confirmed on 13.60 here):
 *   reset @0x2194: mov x1,#0x88000000 ; msr ttbr0_el3,x1  -> exec-MMU root PA 0x88000000
 *   .text.el3.loader     LMA 0x80000000 (size 0x14c60)
 *   .text.controller.dev LMA 0x80200000 (size 0x699c0)
 * G6 addr x16 = host PA convention (fw6): dmap probes use BOTH interpretations.
 * Debug-API reads use the A53-side PA directly (mem_type selects the window).
 *
 * Parts (all read-only, walk-gated / chunked, MCE-safe):
 *   1. dmap probe of root + firmware candidate PAs (direct + x16), 64 KiB each.
 *   2. Syshub TLB routing registers @ 0x03230000 via debug mem_types.
 *   3. SRAM reset region 0x2180..0x21e0 — confirm the 13.60 TTBR0 encoding.
 *   4. FULL SRAM dump via the debug API [0, 0xC0000), 4 KiB chunks (baseline).
 *   5. DRAM via the debug API: root/el3.loader/controller.dev across mem_types
 *      (baseline of the block: refused / all-FF / LIVE).
 */

#include "a53_kernel_lib.h"
#include "../src/patch_engine.h"
#include "../src/kernel_offsets_1360.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int mode);

#define PROC_PID     0x0BC
#define PROC_VMSPACE 0x200
#define VM_PML4      0x308
#define VM_CR3       0x310
#define PROBE_LEN    0x10000ull
#define SYSHUB_TLB_BASE  0x03230000u
#define SYSHUB_TLB_BYTES 0x5e0u
#define SRAM_WINDOW      0xC0000u
#define SRAM_CHUNK       0x1000u
#define DBG_LEN          0x4000u

static const struct { uint64_t pa; const char *name; } targets[] = {
    { 0x88000000ull,    "root_direct" },
    { 0x880000000ull,   "root_x16" },
    { 0x80000000ull,    "el3loader_direct" },
    { 0x800000000ull,   "el3loader_x16" },
    { 0x80200000ull,    "ctrldev_direct" },
    { 0x802000000ull,   "ctrldev_x16" },
};

static const struct { uint32_t pa; const char *name; } dbg_targets[] = {
    { 0x88000000u, "root" },
    { 0x80000000u, "el3loader" },
    { 0x80200000u, "ctrldev" },
};

static const uint32_t mem_types[] = { 0x020000u, 0x020200u, 0x020100u };

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu B)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static void classify(const uint8_t *b, size_t len, const char *what) {
    int ff = 1, z = 1;
    for (size_t k = 0; k < len; ++k) {
        if (b[k] != 0xFF) ff = 0;
        if (b[k] != 0x00) z = 0;
    }
    if (ff)      printf("%s: all-FF (blocked/dead)\n", what);
    else if (z)  printf("%s: all-00 (empty)\n", what);
    else         printf("%s: *** LIVE CONTENT ***\n", what);
}

static uint64_t measure_dmap_base(uint32_t mypid, uint64_t *pml4_pa_out) {
    uint64_t head = 0;
    if (kread(g_kernel_base + KOFF_ALLPROC, &head, sizeof(head)) != 0) return 0;
    uint64_t q = head;
    for (int i = 0; q != 0 && i < 500; ++i) {
        uint32_t pid = 0;
        kread(q + PROC_PID, &pid, sizeof(pid));
        if (pid == mypid) {
            uint64_t vm = 0, pml4 = 0, cr3 = 0;
            kread(q + PROC_VMSPACE, &vm, sizeof(vm));
            kread(vm + VM_PML4, &pml4, sizeof(pml4));
            kread(vm + VM_CR3, &cr3, sizeof(cr3));
            *pml4_pa_out = cr3 & ~0xfffull;
            uint64_t base = pml4 - (cr3 & ~0xfffull);
            uint8_t w[16];
            if (kernel_copyout(base | 0x0, w, 16) == 0) return base;
            return 0;
        }
        uint64_t next = 0;
        kread(q, &next, sizeof(next));
        q = next;
    }
    return 0;
}

static int walk_present(uint64_t base, uint64_t pml4_pa, uint64_t va) {
    uint64_t table = pml4_pa;
    const int shifts[4] = { 39, 30, 21, 12 };
    for (int i = 0; i < 4; ++i) {
        uint64_t idx = (va >> shifts[i]) & 0x1ff;
        uint64_t entry = 0;
        if (kernel_copyout(base | (table + idx * 8), &entry, 8) != 0) return 0;
        if (!(entry & 1)) return 0;
        if ((entry & (1ull << 7)) && i < 3) return 1;
        table = entry & 0x000ffffffffff000ull;
    }
    return 1;
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG mmu0: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG mmu0: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t pml4_pa = 0, base = measure_dmap_base(mypid, &pml4_pa);
    if (base == 0 || pml4_pa == 0) {
        printf("[!] dmap base not measurable\n");
        notify("KFPKG mmu0: no base");
        return 20;
    }
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);

    static uint8_t buf[PROBE_LEN];

    printf("=== PART 1: dmap probe of root + firmware candidate PAs (read-only) ===\n");
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
        uint64_t pa = targets[i].pa;
        printf("[%s] PA 0x%011llx: ", targets[i].name, (unsigned long long)pa);
        if (!walk_present(base, pml4_pa, base | pa) ||
            !walk_present(base, pml4_pa, base | (pa + PROBE_LEN - 0x1000ull))) {
            printf("NOT in kernel dmap (skipped, no read)\n");
            continue;
        }
        memset(buf, 0xCC, PROBE_LEN);
        if (kernel_copyout(base | pa, buf, PROBE_LEN) != 0) {
            printf("dmap read FAILED (graceful)\n");
            continue;
        }
        int ff = 1, z = 1;
        for (uint64_t k = 0; k < PROBE_LEN; ++k) {
            if (buf[k] != 0xFF) ff = 0;
            if (buf[k] != 0x00) z = 0;
        }
        if (ff) { printf("mapped but ALL-FF = THE G6 BLOCK\n"); continue; }
        if (z)  { printf("mapped but ALL-00 (empty)\n"); continue; }
        printf("*** LIVE CONTENT ***\n");
        char path[64];
        snprintf(path, sizeof(path), "/data/a53-mmu0-%s.bin", targets[i].name);
        save_file(path, buf, PROBE_LEN);
    }

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        printf("[!] A53 ctx init failed: %s — debug parts skipped\n", strerror(errno));
        notify("KFPKG mmu0: ctx FAIL");
        a53_context_destroy(&ctx);
        return 30;
    }
    ctx.trace_walk = 0;
    ctx.debug = 0;

    printf("=== PART 2: Syshub TLB routing registers @ 0x%08x (debug transport) ===\n",
           SYSHUB_TLB_BASE);
    static uint8_t rbuf[DBG_LEN];
    for (size_t t = 0; t < sizeof(mem_types) / sizeof(mem_types[0]); ++t) {
        printf("[mem_type 0x%06x] ", mem_types[t]);
        memset(rbuf, 0xCC, sizeof(rbuf));
        ctx.mem_type_override = mem_types[t];
        ctx.last_status = -1;
        int rrc = a53_read_raw(&ctx, SYSHUB_TLB_BASE, rbuf, SYSHUB_TLB_BYTES);
        ctx.mem_type_override = 0;
        if (rrc != 0) { printf("refused (status=0x%x)\n", (unsigned)ctx.last_status); continue; }
        int ff = 1, z = 1;
        for (uint32_t k = 0; k < SYSHUB_TLB_BYTES; ++k) {
            if (rbuf[k] != 0xFF) ff = 0;
            if (rbuf[k] != 0x00) z = 0;
        }
        if (ff || z) { printf("read OK but %s (dead window)\n", ff ? "all-FF" : "all-00"); continue; }
        printf("*** LIVE ROUTING STATE ***\n");
        for (uint32_t id = 1; id <= 62; ++id) {
            const uint8_t *e = rbuf + (id - 1) * 0x10u;
            uint32_t w0, w1, w2, w3;
            memcpy(&w0, e, 4); memcpy(&w1, e + 4, 4);
            memcpy(&w2, e + 8, 4); memcpy(&w3, e + 12, 4);
            if (w0 || w1 || w2 || w3)
                printf("  TLB[%02u] = %08x %08x %08x %08x\n", id, w0, w1, w2, w3);
        }
        char path[48];
        snprintf(path, sizeof(path), "/data/a53-mmu0-syshub-%06x.bin", mem_types[t]);
        save_file(path, rbuf, SYSHUB_TLB_BYTES);
    }

    printf("=== PART 3: SRAM reset MMU encoding check (13.60 vs 1.00) ===\n");
    {
        static uint8_t sbuf[0x60u];
        memset(sbuf, 0xCC, sizeof(sbuf));
        if (a53_read_raw(&ctx, 0x2180u, sbuf, sizeof(sbuf)) == 0) {
            for (uint32_t k = 0; k < sizeof(sbuf); k += 4) {
                uint32_t w; memcpy(&w, sbuf + k, 4);
                const char *tag = "";
                if ((w & 0xfffffc00u) == 0xd51e2000u) tag = "  <== MSR TTBR0_EL3 !";
                else if (w == 0xd2b10001u) tag = "  <== mov x1,#0x88000000 !";
                else if ((w & 0xffe00000u) == 0xd51e0000u) tag = "  (EL3 sysreg MSR)";
                printf("  SRAM 0x%05x: %08x%s\n", 0x2180u + k, w, tag);
            }
            save_file("/data/a53-mmu0-reset.bin", sbuf, sizeof(sbuf));
        } else {
            printf("  SRAM reset read refused (status=0x%x)\n", (unsigned)ctx.last_status);
        }
    }

    printf("=== PART 4: FULL SRAM dump via debug API [0,0xC0000) — BASELINE ===\n");
    {
        uint8_t *sram = malloc(SRAM_WINDOW);
        if (sram == NULL) {
            printf("[!] malloc failed for SRAM dump\n");
        } else {
            static uint8_t chunk[SRAM_CHUNK];
            memset(sram, 0xCC, SRAM_WINDOW);
            int ok = 0, fail = 0;
            for (uint32_t off = 0; off < SRAM_WINDOW; off += SRAM_CHUNK) {
                memset(chunk, 0xCC, SRAM_CHUNK);
                if (a53_read_raw(&ctx, off, chunk, SRAM_CHUNK) == 0) {
                    memcpy(sram + off, chunk, SRAM_CHUNK);
                    ++ok;
                } else {
                    ++fail;
                    if (fail <= 5)
                        printf("  chunk 0x%05x refused (status=0x%x)\n",
                               off, (unsigned)ctx.last_status);
                }
            }
            printf("  SRAM chunks OK=%d FAIL=%d / %u\n", ok, fail, SRAM_WINDOW / SRAM_CHUNK);
            save_file("/data/a53-mmu0-sram-full.bin", sram, SRAM_WINDOW);
            free(sram);
        }
    }

    printf("=== PART 5: DRAM via debug API (root/el3.loader/ctrl.dev x mem_types) — BASELINE ===\n");
    for (size_t d = 0; d < sizeof(dbg_targets) / sizeof(dbg_targets[0]); ++d) {
        for (size_t t = 0; t < sizeof(mem_types) / sizeof(mem_types[0]); ++t) {
            printf("[%s @ 0x%08x | mem_type 0x%06x] ", dbg_targets[d].name,
                   dbg_targets[d].pa, mem_types[t]);
            memset(rbuf, 0xCC, DBG_LEN);
            ctx.mem_type_override = mem_types[t];
            ctx.last_status = -1;
            int rrc = a53_read_raw(&ctx, dbg_targets[d].pa, rbuf, DBG_LEN);
            ctx.mem_type_override = 0;
            if (rrc != 0) {
                printf("refused (status=0x%x)\n", (unsigned)ctx.last_status);
                continue;
            }
            int ff = 1, z = 1;
            for (uint32_t k = 0; k < DBG_LEN; ++k) {
                if (rbuf[k] != 0xFF) ff = 0;
                if (rbuf[k] != 0x00) z = 0;
            }
            if (ff)      { printf("read OK but all-FF (the block, via debug)\n"); continue; }
            if (z)       { printf("read OK but all-00 (empty)\n"); continue; }
            printf("*** LIVE VIA DEBUG — firmware readable! ***\n  head:");
            for (uint32_t k = 0; k < 32; k += 4) {
                uint32_t w; memcpy(&w, rbuf + k, 4);
                printf(" %08x", w);
            }
            printf("\n");
            char path[64];
            snprintf(path, sizeof(path), "/data/a53-mmu0-dbgdram-%s-%06x.bin",
                     dbg_targets[d].name, mem_types[t]);
            save_file(path, rbuf, DBG_LEN);
        }
    }

    a53_context_destroy(&ctx);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG mmu0: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG mmu0: done");
    printf("[+] mmu0 recon complete — pull /data/a53-mmu0-*.bin\n");
    return 0;
}
