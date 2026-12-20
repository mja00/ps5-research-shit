/* a53_firmware_6.elf — the EXACT-extent dumps (no over-run, no MCE).
 *
 * Lesson from the KPs: 1 MB block reads over-run the mapped content into
 * physical holes -> machine check. Fix: read each segment at its EXACT
 * size from the EL3 boot log (the mli ranges, x16-shifted to host PAs):
 *   mm_controller_dram_text: G6 0x88420000 + 0x19000 -> host 0x884200000
 *   io_controller_dram_text: G6 0x88440000 + 0x47000 -> host 0x884400000
 *   controller_dram_text:    G6 0x88490000 + 0x23000 -> host 0x884900000
 *   mm_controller_dram_data: G6 0x884c0000 + 0x1000  -> host 0x884c000000
 *   io_controller_dram_data: G6 0x884d0000 + 0x1000  -> host 0x884d000000
 *   controller_dram_data:    G6 0x884e0000 + 0x1000  -> host 0x884e000000
 * Walk-gated at 64K granularity inside each extent, size-precise reads.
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

static const struct { uint64_t pa; uint32_t size; const char *name; } extents[] = {
    { 0x884200000ull, 0x19000u, "mm_ctrl_dram_text" },
    { 0x884400000ull, 0x47000u, "io_ctrl_dram_text" },
    { 0x884900000ull, 0x23000u, "ctrl_dram_text" },
    { 0x884c000000ull, 0x1000u, "mm_ctrl_dram_data" },
    { 0x884d000000ull, 0x1000u, "io_ctrl_dram_data" },
    { 0x884e000000ull, 0x1000u, "ctrl_dram_data" },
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

static int walk_extent(uint64_t base, uint64_t pml4_pa, uint64_t pa,
                       uint64_t size) {
    int mapped = 0, total = 0;
    for (uint64_t off = 0; off < size; off += 0x10000ull) {
        ++total;
        if (walk_present(base, pml4_pa, base | (pa + off))) ++mapped;
    }
    return mapped == total ? 1 : 0;
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG fw6: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG fw6: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t pml4_pa = 0, base = measure_dmap_base(mypid, &pml4_pa);
    if (base == 0 || pml4_pa == 0) {
        printf("[!] dmap base not measurable\n");
        notify("KFPKG fw6: no base");
        return 20;
    }
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);

    static uint8_t *buf;
    buf = malloc(0x100000u);
    if (buf == NULL) { printf("[!] malloc failed\n"); return 23; }

    for (size_t i = 0; i < sizeof(extents) / sizeof(extents[0]); ++i) {
        printf("=== %s: PA 0x%09llx size 0x%x (%u KiB) ===\n", extents[i].name,
               (unsigned long long)extents[i].pa, extents[i].size,
               extents[i].size / 1024);
        if (!walk_extent(base, pml4_pa, extents[i].pa, extents[i].size)) {
            printf("    NOT fully mapped — skipped (no partial reads)\n");
            continue;
        }
        memset(buf, 0, extents[i].size);
        if (kernel_copyout(base | extents[i].pa, buf, extents[i].size) != 0) {
            printf("    read FAILED (graceful)\n");
            continue;
        }
        /* signature scan */
        int elf = 0, a64 = 0, nonzero = 0;
        for (uint32_t k = 0; k < extents[i].size; ++k) {
            if (buf[k] != 0) ++nonzero;
            if (k + 4 <= extents[i].size) {
                if (buf[k] == 0x7f && buf[k + 1] == 'E' && buf[k + 2] == 'L' &&
                    buf[k + 3] == 'F') {
                    ++elf;
                    if (elf <= 2)
                        printf("    [ELF] @ +0x%x\n", k);
                }
            }
            if (k + 4 <= extents[i].size && (k & 3) == 0 &&
                (buf[k] == 0xa9 || buf[k] == 0xa8 || buf[k] == 0xd1 ||
                 buf[k] == 0x91))
                ++a64;
        }
        printf("    READ OK: nonzero=%u/%u A64-ish=%d ELF=%d | head: "
               "%02x %02x %02x %02x %02x %02x %02x %02x\n",
               nonzero, extents[i].size, a64, elf, buf[0], buf[1], buf[2],
               buf[3], buf[4], buf[5], buf[6], buf[7]);
        char path[64];
        snprintf(path, sizeof(path), "/data/a53-ctrl-%s.bin", extents[i].name);
        save_file(path, buf, extents[i].size);
    }

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG fw6: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG fw6: done");
    printf("[+] fw6 run complete — pull a53-ctrl-*.bin\n");
    return 0;
}
