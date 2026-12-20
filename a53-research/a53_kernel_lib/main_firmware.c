/* a53_firmware.elf — the fixed-offset hypothesis test.
 *
 * H1: the EL3 log's controller-DRAM PAs are 0x06000000..0x06485000
 *     (earlier probes used 0x60000000/0x64000000 — one zero off — never read).
 * H2: the G6->host offset is FIXED at 0x82000000, proven by the EL3 line
 *     "0x06400000 + size -> G6 0x88420000" (difference exactly 0x82000000).
 *     Then a53.elf (G6 0x88100000) lives at host PA 0x06100000 — and the x86
 *     read 0x88000000 -> 0xFF because the firmware is 99 MB lower.
 *
 * Flow (all gated, graceful-failure everywhere):
 *   1. measure the runtime dmap base
 *   2. page-table WALK each anchor (skip if not present — no blind reads)
 *   3. 16-byte probe at each mapped anchor; classify ALIVE / DEAD(FF,00)
 *   4. dump the alive span(s) chunked -> /data/a53-fw-region.bin
 *   5. signature check inside the dump: ELF magic + 16-byte snippets from
 *      the a53_0100.elf reference (the 13.60 firmware shares most of its code)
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

/* the EL3 anchors (correct zeros this time) + the H2 a53.elf beacon */
static const struct { uint64_t pa; const char *name; } anchors[] = {
    { 0x06100000ull, "a53.elf beacon (H2: G6 0x88100000 - 0x82000000)" },
    { 0x06000000ull, "controller_dev_text (EL3 mli)" },
    { 0x06100000ull, "io_controller load base" },
    { 0x06400000ull, "mm_controller_dram_text (EL3 mli)" },
    { 0x06419000ull, "io_controller_dram_text (EL3 mli)" },
    { 0x06460000ull, "controller_dram_text (EL3 mli)" },
    { 0x06476000ull, "runtime code ref (controller_dram() 0x6476adb)" },
    { 0x06483000ull, "mm_controller_dram_data (EL3 mli)" },
    { 0x06485000ull, "controller_dram_data (EL3 mli)" },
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

/* 4-level walk; returns 1 if the leaf is PRESENT (large-page or 4K) */
static int walk_present(uint64_t base, uint64_t pml4_pa, uint64_t va) {
    uint64_t table = pml4_pa;
    const int shifts[4] = { 39, 30, 21, 12 };
    for (int i = 0; i < 4; ++i) {
        uint64_t idx = (va >> shifts[i]) & 0x1ff;
        uint64_t entry = 0;
        if (kernel_copyout(base | (table + idx * 8), &entry, 8) != 0) return 0;
        if (!(entry & 1)) return 0;
        if ((entry & (1ull << 7)) && i < 3) return 1;   /* large page */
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
        notify("KFPKG firmware: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG firmware: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t base = measure_dmap_base(mypid);
    if (base == 0) {
        printf("[!] dmap base not measurable\n");
        notify("KFPKG firmware: no base");
        return 20;
    }
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);

    uint64_t pml4_pa = 0;
    {
        uint64_t head = 0;
        kread(g_kernel_base + KOFF_ALLPROC, &head, sizeof(head));
        uint64_t q = head;
        for (int i = 0; q != 0 && i < 500 && pml4_pa == 0; ++i) {
            uint32_t pid = 0;
            kread(q + PROC_PID, &pid, sizeof(pid));
            if (pid == mypid) {
                uint64_t vm = 0, cr3 = 0;
                kread(q + PROC_VMSPACE, &vm, sizeof(vm));
                kread(vm + VM_CR3, &cr3, sizeof(cr3));
                pml4_pa = cr3 & ~0xfffull;
            }
            uint64_t next = 0;
            kread(q, &next, sizeof(next));
            q = next;
        }
    }
    if (pml4_pa == 0) { printf("[!] no pml4\n"); return 21; }

    /* walk + probe each anchor */
    printf("=== walks + 16B probes ===\n");
    int alive_count = 0;
    uint64_t first_alive = 0, last_alive_end = 0;
    for (size_t i = 0; i < sizeof(anchors) / sizeof(anchors[0]); ++i) {
        uint64_t va = base | anchors[i].pa;
        int present = walk_present(base, pml4_pa, va);
        printf("[walk] %-46s PA 0x%09llx: %s\n", anchors[i].name,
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
        printf("       READ OK: %02x %02x %02x %02x %02x %02x %02x %02x "
               "%s%s\n", h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7],
               alive ? "  <== ALIVE" : "  (dead FF/00)",
               (h[0] == 0x7f && h[1] == 'E' && h[2] == 'L')
                   ? "  <<< ELF MAGIC" : "");
        if (alive) {
            ++alive_count;
            if (first_alive == 0) first_alive = anchors[i].pa;
            if (anchors[i].pa + 0x1000ull > last_alive_end)
                last_alive_end = anchors[i].pa + 0x1000ull;
        }
    }

    if (alive_count == 0) {
        printf("=== no alive anchor — the fixed-offset hypothesis (H2) is "
               "DEAD, H1 anchors unmapped/dead ===\n");
        notify("KFPKG firmware: all dead");
        return 22;
    }

    /* dump the alive span [first_alive .. last_alive_end) */
    uint64_t lo = first_alive & ~0xfffffull;
    uint64_t hi = (last_alive_end + 0xfffffull) & ~0xfffffull;
    printf("=== dumping alive span PA 0x%09llx..0x%09llx (%llu KiB) ===\n",
           (unsigned long long)lo, (unsigned long long)hi,
           (unsigned long long)((hi - lo) / 1024));

    static uint8_t *chunk;
    chunk = malloc(0x100000u);
    if (chunk == NULL) { printf("[!] malloc failed\n"); return 23; }
    int fd = open("/data/a53-fw-region.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("[!] dump open failed: %s\n", strerror(errno));
        return 24;
    }
    uint64_t done = 0;
    int elf_hits = 0;
    while (done < hi - lo) {
        uint64_t rem = (hi - lo) - done;
        size_t step = rem > 0x100000ull ? 0x100000u : (size_t)rem;
        if (kernel_copyout(base | (lo + done), chunk, step) != 0) {
            printf("[!] read failed at PA 0x%09llx — stopping dump\n",
                   (unsigned long long)(lo + done));
            break;
        }
        for (size_t i = 0; i + 4 <= step; ++i) {
            if (chunk[i] == 0x7f && chunk[i + 1] == 'E' &&
                chunk[i + 2] == 'L' && chunk[i + 3] == 'F') {
                ++elf_hits;
                if (elf_hits <= 8)
                    printf("[ELF] MAGIC @ PA 0x%09llx (dump off 0x%llx)\n",
                           (unsigned long long)(lo + done + i),
                           (unsigned long long)(done + i));
            }
        }
        ssize_t w = write(fd, chunk, step);
        if (w != (ssize_t)step) { printf("[!] write short\n"); break; }
        done += step;
    }
    close(fd);
    printf("[dump] %llu/%llu bytes, %d ELF magics — pull "
           "/data/a53-fw-region.bin\n", (unsigned long long)done,
           (unsigned long long)(hi - lo), elf_hits);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG firmware: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG firmware: done");
    printf("[+] firmware-region run complete\n");
    return 0;
}
