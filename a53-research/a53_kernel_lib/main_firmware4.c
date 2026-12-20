/* a53_firmware_4.elf — the FULL TMR region dumps (the translation-table hunt).
 *
 * The 1 MiB heads showed structured tables inside the TMR regions:
 *   region 1 @ PA 0x1e120000: ARM64-style descriptors (0x...01e3, address
 *             fields incrementing by 0x40000000) + self-referencing u64s
 *   region 6 @ PA 0x20400000: repeating {0, 0x400000} records (descriptors)
 *   region 10 @ PA 0x1d830000: 64 KB, fully dense
 * Hypothesis: the TMR regions hold the IOMMU/Syshub/mapper TRANSLATION
 * TABLES — the G6->host map we have been hunting. This run dumps them IN
 * FULL (52.7 MB total) for offline PTE decoding calibrated against the
 * known EL3 pairs (controllers @ G6 0x88420000+, SRAM 0x0-0x5f0000,
 * a53.elf @ G6 0x88100000).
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

#define TMR_TABLE_OFF 0x36E10E0ull
#define TMR_TABLE_SZ  0x500u
#define TMR_STRIDE    0x28u
#define TMR_SLOTS     32u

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
        notify("KFPKG fw4: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG fw4: running");

    uint32_t mypid = (uint32_t)getpid();
    uint64_t pml4_pa = 0, base = measure_dmap_base(mypid, &pml4_pa);
    if (base == 0 || pml4_pa == 0) {
        printf("[!] dmap base not measurable\n");
        notify("KFPKG fw4: no base");
        return 20;
    }
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)base);

    /* read the live TMR table */
    static uint8_t tmr_table[TMR_TABLE_SZ];
    memset(tmr_table, 0, sizeof(tmr_table));
    if (kread(g_kernel_base + TMR_TABLE_OFF, tmr_table, TMR_TABLE_SZ) != 0) {
        printf("[!] TMR table read FAILED\n");
        notify("KFPKG fw4: table FAIL");
        return 21;
    }

    static uint8_t *chunk;
    chunk = malloc(0x100000u);
    if (chunk == NULL) { printf("[!] malloc failed\n"); return 23; }

    for (uint32_t i = 0; i < TMR_SLOTS; ++i) {
        const uint8_t *s = tmr_table + i * TMR_STRIDE;
        uint32_t id = 0, state = 0;
        uint64_t paddr = 0, size = 0;
        memcpy(&id, s + 0x00, 4);
        memcpy(&paddr, s + 0x08, 8);
        memcpy(&size, s + 0x10, 8);
        memcpy(&state, s + 0x18, 4);
        if (id == 0 && paddr == 0 && size == 0) continue;
        if (size == 0 || size > 0x4000000ull) {
            printf("[tmr] slot[%02u] id=%u size 0x%llx out of range — skipped\n",
                   i, id, (unsigned long long)size);
            continue;
        }
        printf("=== TMR region %u: PA 0x%09llx size 0x%llx (%llu MiB) ===\n",
               id, (unsigned long long)paddr, (unsigned long long)size,
               (unsigned long long)(size >> 20));
        if (!walk_present(base, pml4_pa, base | paddr)) {
            printf("    NOT-PRESENT in dmap — skipped\n");
            continue;
        }
        char path[48];
        snprintf(path, sizeof(path), "/data/a53-tmr-full-%u.bin", id);
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            printf("    open failed: %s\n", strerror(errno));
            continue;
        }
        uint64_t done = 0;
        while (done < size) {
            uint64_t rem = size - done;
            size_t step = rem > 0x100000ull ? 0x100000u : (size_t)rem;
            if (kernel_copyout(base | (paddr + done), chunk, step) != 0) {
                printf("    read FAILED at PA 0x%09llx (off 0x%llx) — stopping\n",
                       (unsigned long long)(paddr + done),
                       (unsigned long long)done);
                break;
            }
            ssize_t w = write(fd, chunk, step);
            if (w != (ssize_t)step) { printf("    write short\n"); break; }
            done += step;
        }
        close(fd);
        printf("    dumped %llu/%llu bytes -> %s\n",
               (unsigned long long)done, (unsigned long long)size, path);
    }

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG fw4: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG fw4: done");
    printf("[+] fw4 run complete — pull a53-tmr-full-*.bin\n");
    return 0;
}
