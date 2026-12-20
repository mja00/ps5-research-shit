/* a53_firmware_3.elf — the G6 x 16 hypothesis test.
 *
 * The TMR table (a53_tmr_3) showed only 3 regions, NONE covering the A53
 * ranges — the TMR does not hide the firmware. New hypothesis from pure
 * arithmetic: the physmap's HIGH region (0x880000000..0x894380000, 32-36 GB)
 * = the A53's G6 address space shifted LEFT by 4:
 *     G6 0x88440000 (cragson's ELF beacon)   x16 = 0x884400000  <- inside!
 *     G6 0x88100000 (EL3 a53.elf load addr)  x16 = 0x881000000  <- inside!
 *     L2 PT  0x88001000                      x16 = 0x880001000  <- inside!
 * The earlier 0xFF reads at PA 0x88100000 (2.1 GB) hit the WRONG address —
 * the real location is 16x higher.
 *
 * Flow: dmap base -> WALK the x16 beacon (graceful if absent) -> 16B probe
 * (ELF magic check) -> if magic: dump the firmware span (G6 0x88100000..0x884E0000
 * x16 = host 0x881000000..0x884E00000, ~3 MB) -> /data/a53-fw-x16.bin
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

/* the TMR region table (from a53_tmr_3's decode) */
#define TMR_TABLE_OFF 0x36E10E0ull   /* 0xffffffff838e10e0 */
#define TMR_TABLE_SZ  0x500u
#define TMR_STRIDE    0x28u
#define TMR_SLOTS     32u

/* the x16-shifted anchors */
static const struct { uint64_t pa; const char *name; } anchors[] = {
    { 0x884400000ull, "firmware ELF beacon (cragson x16)" },
    { 0x881000000ull, "a53.elf load base (EL3 x16)" },
    { 0x880001000ull, "L2 page table (x16)" },
    { 0x884200000ull, "mm_controller_dram_text (EL3 mli x16)" },
    { 0x884400000ull, "io_controller_dram_text (EL3 mli x16)" },
    { 0x884900000ull, "controller_dram_text (EL3 mli x16)" },
};

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu bytes)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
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

static int is_alive(const uint8_t *h) {
    int allff = 1, all00 = 1;
    for (int i = 0; i < 16; ++i) {
        if (h[i] != 0xFF) allff = 0;
        if (h[i] != 0x00) all00 = 0;
    }
    return !(allff || all00);
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG fw3: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG fw3: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t pml4_pa = 0, base = measure_dmap_base(mypid, &pml4_pa);
    if (base == 0 || pml4_pa == 0) {
        printf("[!] dmap base not measurable\n");
        notify("KFPKG fw3: no base");
        return 20;
    }
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);

    /* ---- SAFE FIRST: the TMR regions (dramdump probes already read their
     * edges). If anything crashes later, this data is already in /data. ---- */
    static uint8_t *chunk;
    chunk = malloc(0x100000u);
    if (chunk == NULL) { printf("[!] malloc failed\n"); return 23; }

    printf("=== TMR regions via dmap (from the live table) ===\n");
    static uint8_t tmr_table[TMR_TABLE_SZ];
    memset(tmr_table, 0, sizeof(tmr_table));
    if (kread(g_kernel_base + TMR_TABLE_OFF, tmr_table, TMR_TABLE_SZ) == 0) {
        for (uint32_t i = 0; i < TMR_SLOTS; ++i) {
            const uint8_t *s = tmr_table + i * TMR_STRIDE;
            uint32_t id = 0, state = 0;
            uint64_t paddr = 0, size = 0;
            memcpy(&id, s + 0x00, 4);
            memcpy(&paddr, s + 0x08, 8);
            memcpy(&size, s + 0x10, 8);
            memcpy(&state, s + 0x18, 4);
            if (id == 0 && paddr == 0 && size == 0) continue;
            printf("[tmr] slot[%02u] id=%u paddr=0x%09llx size=0x%llx "
                   "state=%u — dumping head 1 MiB\n", i, id,
                   (unsigned long long)paddr, (unsigned long long)size,
                   state);
            if (!walk_present(base, pml4_pa, base | paddr)) {
                printf("       NOT-PRESENT in dmap — skipped\n");
                continue;
            }
            uint64_t take = size < 0x100000ull ? size : 0x100000ull;
            memset(chunk, 0, 0x100000u);
            if (kernel_copyout(base | paddr, chunk, (size_t)take) != 0) {
                printf("       read FAILED (graceful)\n");
                continue;
            }
            int elf = 0, a64ish = 0;
            for (size_t k = 0; k + 4 <= take; ++k) {
                if (chunk[k] == 0x7f && chunk[k + 1] == 'E' &&
                    chunk[k + 2] == 'L' && chunk[k + 3] == 'F') {
                    ++elf;
                    if (elf <= 4)
                        printf("       [ELF] @ region+0x%llx (PA 0x%09llx)\n",
                               (unsigned long long)k,
                               (unsigned long long)(paddr + k));
                }
            }
            for (size_t k = 0; k + 4 <= take; k += 4)
                if (chunk[k] == 0xa9 || chunk[k] == 0xa8 || chunk[k] == 0xd1)
                    ++a64ish;
            printf("       head: %02x %02x %02x %02x %02x %02x %02x %02x | "
                   "ELF magics=%d A64-ish=%d/%zu\n",
                   chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5],
                   chunk[6], chunk[7], elf, a64ish, (size_t)(take / 4));
            char path[48];
            snprintf(path, sizeof(path), "/data/a53-tmr-region-%u.bin", id);
            save_file(path, chunk, (size_t)take);
        }
    } else {
        printf("[!] TMR table re-read FAILED\n");
    }

    /* ---- RISKY LAST: the x16 anchors (the hi-34G region — MCE unproven) ---- */
    printf("=== walks + 16B probes (the x16 anchors) ===\n");
    int magic_found = 0;
    for (size_t i = 0; i < sizeof(anchors) / sizeof(anchors[0]); ++i) {
        uint64_t va = base | anchors[i].pa;
        int present = walk_present(base, pml4_pa, va);
        printf("[walk] %-40s PA 0x%09llx: %s\n", anchors[i].name,
               (unsigned long long)anchors[i].pa,
               present ? "MAPPED" : "NOT-PRESENT");
        if (!present) continue;
        uint8_t h[16];
        memset(h, 0, sizeof(h));
        if (kernel_copyout(va, h, sizeof(h)) != 0) {
            printf("       read FAILED (graceful)\n");
            continue;
        }
        int alive = is_alive(h);
        printf("       READ OK: %02x %02x %02x %02x %02x %02x %02x %02x%s%s\n",
               h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7],
               alive ? "  <== ALIVE" : "  (dead FF/00)",
               (h[0] == 0x7f && h[1] == 'E' && h[2] == 'L')
                   ? "  <<< ELF MAGIC — THE FIRMWARE, x16 CONFIRMED" : "");
        if (h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F')
            magic_found = 1;
    }

    if (magic_found) {
        printf("=== ELF CONFIRMED at x16 — dumping the firmware span ===\n");
        uint64_t lo = 0x881000000ull, hi = 0x884E00000ull;
        printf("=== dumping PA 0x%09llx..0x%09llx (%llu MiB) ===\n",
               (unsigned long long)lo, (unsigned long long)hi,
               (unsigned long long)((hi - lo) >> 20));
        int fd = open("/data/a53-fw-x16.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) { printf("[!] dump open failed: %s\n", strerror(errno)); return 24; }
        uint64_t done = 0;
        while (done < hi - lo) {
            uint64_t rem = (hi - lo) - done;
            size_t step = rem > 0x100000ull ? 0x100000u : (size_t)rem;
            if (kernel_copyout(base | (lo + done), chunk, step) != 0) {
                printf("[!] read failed at PA 0x%09llx — stopping\n",
                       (unsigned long long)(lo + done));
                break;
            }
            ssize_t w = write(fd, chunk, step);
            if (w != (ssize_t)step) { printf("[!] write short\n"); break; }
            done += step;
        }
        close(fd);
        printf("[dump] %llu/%llu bytes — pull /data/a53-fw-x16.bin\n",
               (unsigned long long)done, (unsigned long long)(hi - lo));
    } else {
        printf("=== no ELF magic at x16 — hypotheses exhausted, dumps saved ===\n");
    }

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG fw3: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG fw3: done");
    printf("[+] fw3 run complete\n");
    return 0;
}
