/* a53_firmware_5.elf — dump the ALIVE span around 0x884900000.
 *
 * Strike 1 found the first live bytes ever read from the A53's address
 * space: PA 0x884900000 = 63 11 51 00 62 51 88 00 (controller_dram_text
 * per the EL3 mli x16 mapping). This run dumps the full 16 MB span
 * 0x884000000..0x885000000 — every sub-range that the a53_firmware_3 run
 * already probed OK at its anchors (the dead-FF ranges read gracefully).
 * Signature scans throughout: ELF magic + AArch64 density.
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

#define SPAN_LO 0x884000000ull
#define SPAN_HI 0x885000000ull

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

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG fw5: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG fw5: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t pml4_pa = 0, base = measure_dmap_base(mypid, &pml4_pa);
    if (base == 0 || pml4_pa == 0) {
        printf("[!] dmap base not measurable\n");
        notify("KFPKG fw5: no base");
        return 20;
    }
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);

    /* walk the span first (1 MB granularity) — read only the mapped parts */
    printf("=== span walk 0x%09llx..0x%09llx (1 MB steps) ===\n",
           (unsigned long long)SPAN_LO, (unsigned long long)SPAN_HI);
    static uint8_t mapped[16];
    memset(mapped, 0, sizeof(mapped));
    int mapped_count = 0;
    for (uint64_t pa = SPAN_LO; pa < SPAN_HI; pa += 0x100000ull) {
        int p = walk_present(base, pml4_pa, base | pa);
        mapped[(pa - SPAN_LO) / 0x100000ull] = (uint8_t)p;
        if (p) ++mapped_count;
        printf("[walk] PA 0x%09llx: %s%s\n", (unsigned long long)pa,
               p ? "MAPPED" : "NOT-PRESENT",
               (pa == 0x884900000ull) ? "  <== THE ALIVE ANCHOR" : "");
    }
    printf("[walk] %d/16 MB-mapped\n", mapped_count);
    if (mapped_count == 0) {
        printf("[!] nothing mapped — aborting\n");
        notify("KFPKG fw5: nothing mapped");
        return 21;
    }

    /* dump the mapped sub-ranges */
    static uint8_t *chunk;
    chunk = malloc(0x100000u);
    if (chunk == NULL) { printf("[!] malloc failed\n"); return 23; }
    int fd = open("/data/a53-span-884.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("[!] open failed: %s\n", strerror(errno)); return 24; }

    int elf_total = 0, a64_total = 0;
    uint64_t dumped = 0;
    for (uint64_t pa = SPAN_LO; pa < SPAN_HI; pa += 0x100000ull) {
        if (!mapped[(pa - SPAN_LO) / 0x100000ull]) continue;
        memset(chunk, 0, 0x100000u);
        if (kernel_copyout(base | pa, chunk, 0x100000u) != 0) {
            printf("[read] PA 0x%09llx FAILED (graceful) — skipped\n",
                   (unsigned long long)pa);
            continue;
        }
        int elf = 0, a64 = 0;
        for (size_t k = 0; k + 4 <= 0x100000u; ++k) {
            if (chunk[k] == 0x7f && chunk[k + 1] == 'E' &&
                chunk[k + 2] == 'L' && chunk[k + 3] == 'F') {
                ++elf;
                if (elf_total + elf <= 8)
                    printf("[ELF] @ PA 0x%09llx (span+0x%09llx)\n",
                           (unsigned long long)(pa + k),
                           (unsigned long long)(pa - SPAN_LO + k));
            }
        }
        for (size_t k = 0; k + 4 <= 0x100000u; k += 4)
            if (chunk[k] == 0xa9 || chunk[k] == 0xa8 || chunk[k] == 0xd1 ||
                chunk[k] == 0x91)
                ++a64;
        elf_total += elf;
        a64_total += a64;
        printf("[scan] PA 0x%09llx: ELF=%d A64-ish=%d | head: "
               "%02x %02x %02x %02x %02x %02x %02x %02x\n",
               (unsigned long long)pa, elf, a64,
               chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5],
               chunk[6], chunk[7]);
        ssize_t w = write(fd, chunk, 0x100000u);
        if (w != 0x100000) { printf("[!] write short\n"); break; }
        dumped += 0x100000ull;
    }
    close(fd);
    printf("[dump] %llu MiB dumped -> /data/a53-span-884.bin | "
           "ELF total=%d A64-ish total=%d\n",
           (unsigned long long)(dumped >> 20), elf_total, a64_total);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG fw5: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG fw5: done");
    printf("[+] fw5 run complete — pull a53-span-884.bin\n");
    return 0;
}
