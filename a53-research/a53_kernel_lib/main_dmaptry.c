/* a53_dmaptry.elf — the decisive dmap measurement.
 *
 * Step A: measure the REAL dmap base at runtime:
 *     dmap_base = pm_pml4_VA - pm_cr3      (from OUR OWN vmspace)
 *   using runtime-verified offsets: allproc +0x28C9E80, p_pid +0xBC,
 *   p_vmspace +0x200, vm_pml4 +0x308, vm_cr3 +0x310. Compare with the static
 *   constant 0xfffff80000000000.
 * Step B: witness reads (PA 0x0 / 0x1000) at BOTH bases — which one works.
 * Step C: PML4 dump through the working base (the kernel's own page table) —
 *   the complete map of what the x86 page tables cover, no inference.
 * Step D: full 4-level walk of the candidate VAs (privdram, a53elf,
 *   controllers) — mapped or not, at which level, with the raw entries.
 * Step E: the ungated 16-byte reads for all candidates at the working base.
 * kernel_copyout fails gracefully (rc=-1, no panic — proven on hardware).
 */

#include "a53_kernel_lib.h"
#include "../src/patch_engine.h"
#include "../src/kernel_offsets_1360.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int mode);

#define DMAP_STATIC 0xfffff80000000000ull
#define ALLPROC_OFF KOFF_ALLPROC   /* image-relative, VERIFIED (fix: the old
                                    * 0x28C9E80 was DATA-relative -> the walk
                                    * failed with "pid not found") */
#define PROC_PID    0x0BC
#define PROC_VMSPACE 0x200
#define VM_PML4     0x308
#define VM_CR3      0x310

static const struct { uint64_t pa; const char *name; } targets[] = {
    { 0x000000000ull, "witness low-RAM" },
    { 0x000001000ull, "witness low-RAM 4K" },
    { 0x004000000ull, "witness 64M" },
    { 0x01c000000ull, "privdram (EL3 log)" },
    { 0x015e40000ull, "iommu cmd buffer" },
    { 0x060000000ull, "controller dev region" },
    { 0x064000000ull, "controller VA space" },
    { 0x088100000ull, "a53.elf (G6 load addr)" },
    { 0x088400000ull, "controllers (G6)" },
    { 0x088420000ull, "mm ctrl dram text (G6)" },
};

static int read16(uint64_t dmap_base, uint64_t pa, uint8_t *out16) {
    memset(out16, 0xCC, 16);
    return kernel_copyout(dmap_base | pa, out16, 16);
}

static void hex16(const uint8_t *b) {
    printf("%02x %02x %02x %02x %02x %02x %02x %02x "
           "%02x %02x %02x %02x %02x %02x %02x %02x",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
           b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* find OUR proc via allproc; fill vmspace pointers; return proc or 0 */
static uint64_t find_own_vmspace(uint32_t mypid, uint64_t *pml4_va,
                                 uint64_t *cr3) {
    uint64_t head = 0;
    if (kread(g_kernel_base + ALLPROC_OFF, &head, sizeof(head)) != 0) {
        printf("[proc] allproc read failed\n");
        return 0;
    }
    uint64_t q = head;
    for (int i = 0; q != 0 && i < 500; ++i) {
        uint32_t pid = 0;
        kread(q + PROC_PID, &pid, sizeof(pid));
        if (pid == mypid) {
            uint64_t vm = 0;
            kread(q + PROC_VMSPACE, &vm, sizeof(vm));
            kread(vm + VM_PML4, pml4_va, sizeof(*pml4_va));
            kread(vm + VM_CR3, cr3, sizeof(*cr3));
            printf("[proc] pid=%u proc=0x%016llx vmspace=0x%016llx\n", pid,
                   (unsigned long long)q, (unsigned long long)vm);
            printf("[proc] pm_pml4=0x%016llx pm_cr3=0x%016llx\n",
                   (unsigned long long)*pml4_va, (unsigned long long)*cr3);
            return q;
        }
        uint64_t next = 0;
        kread(q, &next, sizeof(next));
        q = next;
    }
    printf("[proc] pid %u not found in allproc\n", mypid);
    return 0;
}

/* 4-level walk of va using page tables read through dmap_base.
 * cr3_pa = the PML4 physical base (pm_cr3 masked). Prints every level. */
static void walk_va(uint64_t dmap_base, uint64_t cr3_pa, uint64_t va,
                    const char *name) {
    printf("[walk] %-24s va=0x%016llx\n", name, (unsigned long long)va);
    uint64_t table = cr3_pa;
    const int shifts[4] = { 39, 30, 21, 12 };
    const char *lvl[4] = { "PML4E", "PDPE", "PDE", "PTE" };
    for (int i = 0; i < 4; ++i) {
        uint64_t idx = (va >> shifts[i]) & 0x1ff;
        uint64_t entry = 0;
        if (kernel_copyout(dmap_base | (table + idx * 8), &entry, 8) != 0) {
            printf("  %s[%llu] read FAILED (table pa=0x%011llx)\n", lvl[i],
                   (unsigned long long)idx, (unsigned long long)table);
            return;
        }
        printf("  %s[%03llu] @pa 0x%011llx = 0x%016llx%s\n", lvl[i],
               (unsigned long long)idx, (unsigned long long)(table + idx * 8),
               (unsigned long long)entry, (entry & 1) ? " P" : " NOT-PRESENT");
        if (!(entry & 1)) return;
        if ((entry & (1ull << 7)) && i < 3) {   /* PS bit: large page */
            printf("  -> %s large page, phys=0x%016llx\n", lvl[i],
                   (unsigned long long)(entry & 0x000fffffc0000000ull));
            return;
        }
        table = entry & 0x000ffffffffff000ull;
    }
    printf("  -> 4K mapped; leaf reached\n");
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG dmaptry: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG dmaptry: running");

    uint32_t mypid = (uint32_t)getpid();
    printf("[*] payload pid = %u\n", mypid);

    /* ---- Step A: measure the real dmap base ---- */
    printf("=== Step A: dmap base measurement ===\n");
    uint64_t pml4_va = 0, cr3 = 0;
    /* NOTE: find_own_vmspace returns the proc POINTER on success (nonzero!)
     * and 0 on failure — check == 0, not != 0 (the inverted check made the
     * previous run exit right after the proc discovery). */
    if (find_own_vmspace(mypid, &pml4_va, &cr3) == 0) {
        notify("KFPKG dmaptry: no vmspace");
        return 20;
    }
    uint64_t derived = pml4_va - (cr3 & ~0xfffull);
    printf("[dmap] derived base = pml4_va - cr3 = 0x%016llx\n",
           (unsigned long long)derived);
    printf("[dmap] static constant            = 0x%016llx\n",
           (unsigned long long)DMAP_STATIC);
    printf("[dmap] MATCH: %s\n",
           derived == DMAP_STATIC ? "YES (static constant is correct)"
                                  : "NO — the real base differs");

    /* ---- Step B: witness reads at both bases ---- */
    printf("=== Step B: witness reads (PA 0x0 / 0x1000) ===\n");
    uint8_t hdr[16];
    int st_ok = (read16(DMAP_STATIC, 0x0, hdr) == 0);
    int dv_ok = (read16(derived, 0x0, hdr) == 0);
    printf("[witness] static base: %s\n", st_ok ? "READ OK" : "read FAILED");
    printf("[witness] derived base: %s\n", dv_ok ? "READ OK" : "read FAILED");
    if (!st_ok && !dv_ok) {
        printf("[!] neither base reads — dmap hypothesis broken; report this "
               "console in full\n");
        notify("KFPKG dmaptry: no working base");
        return 21;
    }
    uint64_t base = st_ok ? DMAP_STATIC : derived;
    printf("[dmap] using base 0x%016llx for the rest of the run\n",
           (unsigned long long)base);

    /* ---- Step C: PML4 dump through the working base ---- */
    printf("=== Step C: kernel PML4 dump (via dmap) ===\n");
    uint64_t pml4_pa = cr3 & ~0xfffull;
    static uint64_t pml4[512];
    if (kernel_copyout(base | pml4_pa, pml4, sizeof(pml4)) == 0) {
        int nonzero = 0;
        for (int i = 0; i < 512; ++i) {
            if (pml4[i] & 1) {
                ++nonzero;
                if (i >= 480 || nonzero <= 8) {
                    printf("  PML4[%3d] = 0x%016llx  (covers VA 0x%016llx..)\n",
                           i, (unsigned long long)pml4[i],
                           (unsigned long long)((uint64_t)i << 39));
                }
            }
        }
        printf("  present PML4 entries: %d / 512\n", nonzero);
        {
            int fd = open("/data/a53-pml4.txt", O_WRONLY | O_CREAT | O_TRUNC,
                          0644);
            if (fd >= 0) {
                ssize_t n = write(fd, pml4, sizeof(pml4));
                close(fd);
                if (n == (ssize_t)sizeof(pml4))
                    printf("  saved /data/a53-pml4.txt (4096 B)\n");
            }
        }
    } else {
        printf("  [!] PML4 read failed at base 0x%016llx\n",
               (unsigned long long)(base | pml4_pa));
    }

    /* ---- Step D: 4-level walk of the candidate VAs ---- */
    printf("=== Step D: page-table walk of the candidates ===\n");
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
        if (targets[i].pa == 0x000000000ull || targets[i].pa == 0x000001000ull)
            continue;   /* witnesses — no need to walk */
        walk_va(base, pml4_pa, base | targets[i].pa, targets[i].name);
    }

    /* ---- Step E: the ungated reads ---- */
    printf("=== Step E: ungated 16-byte reads at the working base ===\n");
    int hits = 0;
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
        if (read16(base, targets[i].pa, hdr) == 0) {
            ++hits;
            printf("[dm] %-24s READ OK  ", targets[i].name);
            hex16(hdr);
            printf("%s\n",
                   (targets[i].pa == 0x88100000ull && hdr[0] == 0x7f &&
                    hdr[1] == 'E')
                       ? "  <<< ELF MAGIC — A53 FIRMWARE VIA DMAP!!!" : "");
        } else {
            printf("[dm] %-24s read FAILED\n", targets[i].name);
        }
    }
    printf("=== result: %d/%zu readable ===\n", hits,
           sizeof(targets) / sizeof(targets[0]));

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG dmaptry: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG dmaptry: done");
    printf("[+] dmaptry complete\n");
    return 0;
}
