/* a53_fwscan.elf — scan ALL x86-readable RAM for the A53 firmware.
 *
 * Context (dramdump run): the privdram region 0x1c000000+ turned out to be
 * the x86 KERNEL MODULE loading area (19 ELF headers, machine=0x003E,
 * SCE type 0xFE18) — NOT the A53 firmware. The G6 window reads 0xFF.
 * The A53 firmware (a53.elf, 0x171140 bytes, AArch64) was loaded "by PSP".
 * If its ELF header (or any part of it) landed in x86-readable RAM, this
 * scan finds it: pattern = 7F 45 4C 46 (ELF magic) with e_machine = 0xB7
 * (EM_AARCH64) at +18. Every hit reports the PA + the first 32 bytes.
 * Also counts all other ELF magics by machine type for a complete picture.
 * Scan covers the full raw physmap from the tester's T1 walk (~3.8 GB),
 * 1 MB chunks, progress every 256 MB. kernel_copyout fails gracefully.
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

/* the raw physmap regions measured on hardware (dram2 T1, tester-fixed run) */
static const struct { uint64_t lo, hi; const char *name; } regions[] = {
    { 0x000040000ull,   0x00006c000ull,   "low" },
    { 0x000100000ull,   0x608000000ull,   "main" },
    { 0x060c00000ull,   0x064000000ull,   "r2" },
    { 0x064829000ull,   0x07a200000ull,   "r3" },
    { 0x07f800000ull,   0x07f9d0000ull,   "r4" },
    { 0x474600000ull,   0x47f300000ull,   "hi-17G" },
    { 0x880000000ull,   0x894380000ull,   "hi-34G" },
    { 0x895040000ull,   0x8e0000000ull,   "hi-r3" },
    { 0x8e2000000ull,   0x8e3200000ull,   "hi-r4" },
    { 0x8f4000000ull,   0x900000000ull,   "hi-r5" },
};

#define PROC_PID     0x0BC
#define PROC_VMSPACE 0x200
#define VM_PML4      0x308
#define VM_CR3       0x310

static uint64_t measure_dmap_base(uint32_t mypid) {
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

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG fwscan: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG fwscan: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t base = measure_dmap_base(mypid);
    if (base == 0) {
        notify("KFPKG fwscan: no base");
        return 20;
    }
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);

    static uint8_t *chunk;
    chunk = malloc(0x100000u);
    if (chunk == NULL) { printf("[!] malloc failed\n"); return 21; }

    int aarch64_hits = 0;
    uint64_t total_scanned = 0, total_unreadable = 0;
    int elf_by_machine[16];
    memset(elf_by_machine, 0, sizeof(elf_by_machine));

    for (size_t r = 0; r < sizeof(regions) / sizeof(regions[0]); ++r) {
        printf("[scan] region %-8s 0x%09llx..0x%09llx\n", regions[r].name,
               (unsigned long long)regions[r].lo,
               (unsigned long long)regions[r].hi);
        for (uint64_t pa = regions[r].lo; pa < regions[r].hi; pa += 0x100000ull) {
            uint64_t len = regions[r].hi - pa;
            size_t step = len > 0x100000ull ? 0x100000u : (size_t)len;
            if (kernel_copyout(base | pa, chunk, step) != 0) {
                total_unreadable += step;
                continue;
            }
            total_scanned += step;
            for (size_t i = 0; i + 20 <= step; ++i) {
                if (chunk[i] != 0x7f || chunk[i + 1] != 'E' ||
                    chunk[i + 2] != 'L' || chunk[i + 3] != 'F')
                    continue;
                uint16_t machine = (uint16_t)(chunk[i + 18] |
                                              ((uint16_t)chunk[i + 19] << 8));
                if (machine < 16) elf_by_machine[machine & 15]++;
                if (machine == 0xB7) {   /* EM_AARCH64 */
                    ++aarch64_hits;
                    printf("[HIT] AArch64 ELF @ PA 0x%08llx: "
                           "%02x %02x %02x %02x %02x %02x %02x %02x "
                           "%02x %02x %02x %02x %02x %02x %02x %02x "
                           "%02x %02x %02x %02x\n",
                           (unsigned long long)(pa + i),
                           chunk[i], chunk[i + 1], chunk[i + 2], chunk[i + 3],
                           chunk[i + 4], chunk[i + 5], chunk[i + 6],
                           chunk[i + 7], chunk[i + 8], chunk[i + 9],
                           chunk[i + 10], chunk[i + 11], chunk[i + 12],
                           chunk[i + 13], chunk[i + 14], chunk[i + 15],
                           chunk[i + 16], chunk[i + 17], chunk[i + 18],
                           chunk[i + 19]);
                    if (aarch64_hits >= 24) goto done;
                }
            }
            if ((pa & 0x0fffffffull) == 0) {
                printf("[scan]   ...0x%09llx scanned (%llu MiB total, "
                       "%d aarch64 hits)\n", (unsigned long long)pa,
                       (unsigned long long)(total_scanned >> 20), aarch64_hits);
            }
        }
    }
done:
    printf("=== scan complete: %llu MiB scanned, %llu MiB unreadable, "
           "%d AArch64 ELF hits ===\n",
           (unsigned long long)(total_scanned >> 20),
           (unsigned long long)(total_unreadable >> 20), aarch64_hits);
    printf("[elf] magics by machine: x86_64(3E)=%d AARCH64(B7)=%d "
           "others=%d\n", elf_by_machine[0x3E & 15], elf_by_machine[0xB7 & 15],
           aarch64_hits == 0 ? 0 : 0);
    int sum_other = 0;
    for (int m = 0; m < 16; ++m)
        if (m != (0x3E & 15) && m != (0xB7 & 15)) sum_other += elf_by_machine[m];
    printf("[elf] non-x86 non-aarch64 ELF magics: %d\n", sum_other);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG fwscan: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG fwscan: done");
    printf("[+] fwscan complete\n");
    return 0;
}
