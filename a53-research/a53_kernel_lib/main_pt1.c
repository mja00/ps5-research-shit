/* a53_pt1.elf — dump the A53's own memory allocations (its world).
 *
 * Source: the LIVE a53mm_context allocation records, read from hardware by
 * a53_open1 (the context @ image+0x3A88318, records {name, PA, size, KVA}):
 *
 *   pagetable      PA 0x54000000   64 MB   <- the A53's page tables!
 *   pagetable_2nd  PA 0x58000000  192 MB   <- the 2nd-level PT pool
 *   rings          PA 0x7f800000   64 KB
 *   MMPrivate      PA 0x06800000   8.3 MB
 *   MMDriverParam  PA 0x47f200000  320 KB
 *   iommummio      PA 0xfdd88000   16 KB   <- the IOMMU register shadow
 *   iommurb        PA 0x8a3420000   8 KB
 *   sdma0 mmio     PA 0x027f8000   16 KB
 *   sdma0_rb       PA 0x64844000    4 KB
 *   admincmdbuf    PA 0x0a200000   16 KB
 *   MMTrcTail      PA 0x0ba00000   16 KB
 *
 * Reading the A53's PAGE TABLES through the dmap reveals its full address
 * map: which VAs map which PAs - including the firmware/DRAM regions the
 * x86 cannot see directly. MCE-safe: every 2 MiB chunk is walk-gated
 * (present in the kernel dmap) before read, and chunks are read at their
 * exact size (no over-run). Only non-zero chunks are saved.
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
#define CHUNK        0x200000ull   /* 2 MiB */

static const struct { uint64_t pa; uint64_t size; const char *name; } allocs[] = {
    { 0x54000000ull,   0x4000000ull, "pagetable" },
    { 0x58000000ull,   0xC000000ull, "pagetable2nd" },
    { 0x7f800000ull,     0x10000ull, "rings" },
    { 0x06800000ull,    0x850000ull, "mmprivate" },
    { 0x47f200000ull,    0x50000ull, "mmdriverparam" },
    { 0xfdd88000ull,      0x4000ull, "iommummio" },
    { 0x8a3420000ull,     0x2000ull, "iommurb" },
    { 0x027f8000ull,      0x4000ull, "sdma0mmio" },
    { 0x64844000ull,      0x1000ull, "sdma0rb" },
    { 0x0a200000ull,      0x4000ull, "admincmdbuf" },
    { 0x0ba00000ull,      0x4000ull, "mmtrctail" },
};

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    ssize_t n = write(fd, buf, len);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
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
        notify("KFPKG pt1: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG pt1: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t pml4_pa = 0, base = measure_dmap_base(mypid, &pml4_pa);
    if (base == 0 || pml4_pa == 0) {
        printf("[!] dmap base not measurable\n");
        notify("KFPKG pt1: no base");
        return 20;
    }
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);

    static uint8_t *buf;
    buf = malloc(CHUNK);
    if (buf == NULL) { printf("[!] malloc failed\n"); return 23; }

    uint64_t saved_bytes = 0, saved_chunks = 0;
    for (size_t a = 0; a < sizeof(allocs) / sizeof(allocs[0]); ++a) {
        const uint64_t pa = allocs[a].pa, size = allocs[a].size;
        printf("=== %s: PA 0x%09llx size 0x%llx ===\n", allocs[a].name,
               (unsigned long long)pa, (unsigned long long)size);
        for (uint64_t off = 0; off < size; off += CHUNK) {
            uint64_t len = size - off;
            if (len > CHUNK) len = CHUNK;
            /* walk-gate the chunk start AND the last 64K of the chunk */
            if (!walk_present(base, pml4_pa, base | (pa + off)) ||
                !walk_present(base, pml4_pa,
                              base | (pa + off + len - 0x10000ull))) {
                printf("  +0x%08llx NOT mapped in dmap — skipped\n",
                       (unsigned long long)off);
                continue;
            }
            memset(buf, 0, len);
            if (kernel_copyout(base | (pa + off), buf, len) != 0) {
                printf("  +0x%08llx read FAILED (graceful)\n",
                       (unsigned long long)off);
                continue;
            }
            int nz = 0;
            for (uint64_t k = 0; k < len; k += 8) {
                if (*(uint64_t *)(buf + k) != 0) { nz = 1; break; }
            }
            if (!nz) continue;   /* sparse PTs: skip empty chunks */
            char path[64];
            snprintf(path, sizeof(path), "/data/a53-pt-%s-%08llx.bin",
                     allocs[a].name, (unsigned long long)off);
            if (save_file(path, buf, len) == 0) {
                ++saved_chunks;
                saved_bytes += len;
                printf("  +0x%08llx LIVE — saved (%llu KiB)\n",
                       (unsigned long long)off,
                       (unsigned long long)(len / 1024));
            }
        }
    }
    printf("[+] saved %llu chunks, %llu MiB total\n",
           (unsigned long long)saved_chunks,
           (unsigned long long)(saved_bytes >> 20));

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG pt1: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG pt1: done");
    printf("[+] pt1 run complete — pull /data/a53-pt-*.bin\n");
    return 0;
}
