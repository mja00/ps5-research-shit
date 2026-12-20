/* a53_dramdump.elf — dump the A53 private DRAM + probe the G6 physical window.
 *
 * Facts from the a53_dmaptry run (hardware, 2026-11-16):
 *   - real dmap base = pm_pml4 - pm_cr3 (per-boot randomized window)
 *   - the kernel page tables DO map the A53 PA ranges (PDE large pages,
 *     identity: 0x1c000000 -> 0x1C000000, 0x88000000 -> 0x88000000)
 *   - PA 0x1c000000 (privdram, 4 MB per the EL3 log) reads REAL DATA
 *   - PA 0x88000000 (the G6 window where a53.elf is loaded) reads 0xFF
 *     -> the G6->PA translation lives in the A53 Syshub, the x86 sees an
 *        unpopulated window. The firmware bytes are most likely inside the
 *        private DRAM carve-out.
 * This payload:
 *   T1  dump PA 0x1c000000..0x1c800000 (8 MB) -> /data/a53-privdram-dump.bin
 *       with a live ELF-magic scan (report the offsets)
 *   T2  probe grid PA 0x88000000..0x88c00000, 64K steps, 16 B each — is any
 *       of the G6 window non-0xFF?
 *   T3  probe beyond the carve-out: PA 0x1c800000..0x20000000, 1 MB steps —
 *       how far does the live data extend?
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

#define ALLPROC_OFF KOFF_ALLPROC
#define PROC_PID    0x0BC
#define PROC_VMSPACE 0x200
#define VM_PML4     0x308
#define VM_CR3      0x310

#define PRIV_PA     0x1c000000ull
#define PRIV_LEN    0x800000ull      /* 8 MB (4 MB carve-out + margin) */
#define G6_LO       0x88000000ull
#define G6_HI       0x88c00000ull
#define BEYOND_LO   0x1c800000ull
#define BEYOND_HI   0x20000000ull

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu bytes)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static uint64_t measure_dmap_base(uint32_t mypid) {
    uint64_t head = 0;
    if (kread(g_kernel_base + ALLPROC_OFF, &head, sizeof(head)) != 0) return 0;
    uint64_t q = head;
    for (int i = 0; q != 0 && i < 500; ++i) {
        uint32_t pid = 0;
        kread(q + PROC_PID, &pid, sizeof(pid));
        if (pid == mypid) {
            uint64_t vm = 0, pml4 = 0, cr3 = 0;
            kread(q + PROC_VMSPACE, &vm, sizeof(vm));
            kread(vm + VM_PML4, &pml4, sizeof(pml4));
            kread(vm + VM_CR3, &cr3, sizeof(cr3));
            printf("[proc] pid=%u pml4=0x%016llx cr3=0x%016llx\n", pid,
                   (unsigned long long)pml4, (unsigned long long)cr3);
            uint64_t base = pml4 - (cr3 & ~0xfffull);
            printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);
            uint8_t w[16];
            if (kernel_copyout(base | 0x0, w, 16) == 0) {
                printf("[dmap] witness PA 0x0: READ OK\n");
                return base;
            }
            printf("[dmap] witness FAILED\n");
            return 0;
        }
        uint64_t next = 0;
        kread(q, &next, sizeof(next));
        q = next;
    }
    printf("[proc] pid %u not found\n", mypid);
    return 0;
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG dramdump: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG dramdump: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t base = measure_dmap_base(mypid);
    if (base == 0) {
        notify("KFPKG dramdump: no base");
        return 20;
    }

    /* ---- T1: the private-DRAM dump + live ELF scan ---- */
    printf("=== T1: privdram dump PA 0x%08llx..0x%08llx ===\n",
           (unsigned long long)PRIV_PA,
           (unsigned long long)(PRIV_PA + PRIV_LEN - 1));
    static uint8_t *chunk;
    chunk = malloc(0x100000u);
    if (chunk == NULL) { printf("[!] malloc failed\n"); return 21; }
    int fd = open("/data/a53-privdram-dump.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("[!] dump open failed: %s\n", strerror(errno));
    } else {
        uint64_t elf_hits[16];
        int n_elf = 0;
        uint64_t done = 0;
        int read_fail = 0;
        while (done < PRIV_LEN) {
            size_t step = PRIV_LEN - done > 0x100000u ? 0x100000u : (size_t)(PRIV_LEN - done);
            if (kernel_copyout(base | (PRIV_PA + done), chunk, step) != 0) {
                printf("[!] read failed at PA 0x%08llx (offset 0x%llx)\n",
                       (unsigned long long)(PRIV_PA + done),
                       (unsigned long long)done);
                read_fail = 1;
                break;
            }
            for (size_t i = 0; i + 4 <= step; ++i) {
                if (chunk[i] == 0x7f && chunk[i + 1] == 'E' &&
                    chunk[i + 2] == 'L' && chunk[i + 3] == 'F') {
                    uint64_t off = done + i;
                    printf("[ELF] MAGIC at PA 0x%08llx (dump offset 0x%llx)\n",
                           (unsigned long long)(PRIV_PA + off),
                           (unsigned long long)off);
                    if (n_elf < 16) elf_hits[n_elf++] = off;
                }
            }
            ssize_t w = write(fd, chunk, step);
            if (w != (ssize_t)step) {
                printf("[!] write short: %zd/%zu\n", w, step);
                break;
            }
            done += step;
        }
        close(fd);
        printf("[dump] %llu/%llu bytes dumped, %d ELF magic hits\n",
               (unsigned long long)done, (unsigned long long)PRIV_LEN, n_elf);
        if (read_fail && done > 0)
            save_file("/data/a53-privdram-partial.bin", chunk, 0);
    }

    /* ---- T2: the G6 physical window probe (64K steps) ---- */
    printf("=== T2: G6 window probe 0x%08llx..0x%08llx (64K steps) ===\n",
           (unsigned long long)G6_LO, (unsigned long long)(G6_HI - 0x10000));
    {
        int nonff = 0, total = 0;
        uint64_t first_nonff = 0;
        for (uint64_t pa = G6_LO; pa < G6_HI; pa += 0x10000ull) {
            uint8_t h[16];
            memset(h, 0, sizeof(h));
            if (kernel_copyout(base | pa, h, sizeof(h)) != 0) continue;
            ++total;
            int is_ff = 1;
            for (int i = 0; i < 16; ++i) if (h[i] != 0xFF) { is_ff = 0; break; }
            if (!is_ff) {
                ++nonff;
                if (first_nonff == 0) first_nonff = pa;
                if (nonff <= 5) {
                    printf("[g6] PA 0x%08llx NON-FF: "
                           "%02x %02x %02x %02x %02x %02x %02x %02x\n", pa,
                           h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
                }
            }
        }
        printf("[g6] %d/%d 64K slots non-0xFF (first @ 0x%08llx)\n", nonff,
               total, (unsigned long long)first_nonff);
    }

    /* ---- T3: beyond the carve-out (1 MB steps) ---- */
    printf("=== T3: beyond-carveout probe 0x%08llx..0x%08llx ===\n",
           (unsigned long long)BEYOND_LO, (unsigned long long)BEYOND_HI);
    {
        for (uint64_t pa = BEYOND_LO; pa < BEYOND_HI; pa += 0x100000ull) {
            uint8_t h[16];
            memset(h, 0, sizeof(h));
            if (kernel_copyout(base | pa, h, sizeof(h)) == 0) {
                printf("[beyond] PA 0x%08llx READ OK: "
                       "%02x %02x %02x %02x %02x %02x %02x %02x\n", pa,
                       h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
            }
        }
    }

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG dramdump: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG dramdump: done");
    printf("[+] dramdump complete — pull /data/a53-privdram-dump.bin\n");
    return 0;
}
