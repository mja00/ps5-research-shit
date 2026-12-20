/* a53_dram8_main.c — Mapper indirect reconnaissance (READ-ONLY)
 *
 * No ioctls submitted. Only kernel_copyout.
 * Dumps:
 *   - a53mm_call_indirect_v2_buffer disasm (512 bytes)  -> tells us struct format
 *   - FUN_ffffffff80d95a20 append_v2 disasm (512 bytes) -> tells us cmd encoding
 *   - a53mm_give_direct_mem disasm (512 bytes)       -> tells us PTE build
 *   - current PTE ring state (1 KB)
 *   - current indirect irs state (1 KB)
 * Merged into the repo 2026-11-16; offsets now reference the consolidated
 * index in ../src/kernel_offsets_1360.h (values unchanged, duplicates removed).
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

#define OFF_GIVE_DMEM_V2   KOFF_A53MM_GIVE_DMEM
#define OFF_CALL_IND_V2    KOFF_A53MM_CALL_IND
#define OFF_APPEND_V2      KOFF_A53MM_APPEND

#define OFF_MAPADMIN_FN1   KOFF_A53MM_MAPADMIN_FN1
#define OFF_MAPADMIN_FN2   KOFF_A53MM_MAPADMIN_FN2

#define OFF_RUNTIME_PTR    0x00273928ull  /* INT3 padding zone — dead, kept for the record */

#define OFF_PTE_RING       KOFF_A53MM_PTE_RING
#define OFF_INDIRECT_IRS   KOFF_A53MM_INDIRECT_IRS

#define OFF_IR_STRIDE      0x68ull      /* indirect irs stride */

static void mk(const char *msg) {
    if (msg) write(1, msg, strlen(msg));
}

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu bytes)\n", path, len); return 0; }
    printf("short write %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static void dump_code(const char *name, uint64_t offset, size_t len) {
    printf("=== disasm dump: %s @ 0x%016lx (offset 0x%lx) ===\n",
           name, (unsigned long)g_kernel_base + offset, (unsigned long)offset);
    static uint8_t buf[1024];
    if (len > sizeof(buf)) len = sizeof(buf);
    memset(buf, 0, len);
    int rc = kernel_copyout(g_kernel_base + offset, buf, len);
    if (rc != 0) {
        printf("[!] read failed rc=%d\n", rc);
        return;
    }
    /* hexdump 16 bytes per line, with the VA */
    for (size_t i = 0; i < len; i += 16) {
        printf("  %016lx:", (unsigned long)(g_kernel_base + offset + i));
        for (size_t j = 0; j < 16 && i + j < len; j++) {
            printf(" %02x", buf[i + j]);
        }
        printf("\n");
    }
    char path[64];
    snprintf(path, sizeof(path), "/data/a53-dram8-%s.bin", name);
    save_file(path, buf, len);
}

static void dump_state(const char *name, uint64_t offset, size_t len) {
    printf("=== state dump: %s @ 0x%016lx (offset 0x%lx, size 0x%zx) ===\n",
           name, (unsigned long)g_kernel_base + offset, (unsigned long)offset, len);
    static uint8_t buf[4096];
    if (len > sizeof(buf)) len = sizeof(buf);
    memset(buf, 0, len);
    int rc = kernel_copyout(g_kernel_base + offset, buf, len);
    if (rc != 0) {
        printf("[!] read failed rc=%d\n", rc);
        return;
    }
    for (size_t i = 0; i < len; i += 16) {
        printf("  %016lx:", (unsigned long)(g_kernel_base + offset + i));
        for (size_t j = 0; j < 16 && i + j < len; j++) {
            printf(" %02x", buf[i + j]);
        }
        printf("\n");
    }
    char path[64];
    snprintf(path, sizeof(path), "/data/a53-dram8-%s.bin", name);
    save_file(path, buf, len);
}

static int search_kernel_for_u32(
    uint32_t pattern,
    uint64_t range_start,
    uint64_t range_end,
    uint64_t *out_va
) {
    static uint8_t buf[0x10000];

    if (!out_va || range_start >= range_end)
        return 0;

    for (uint64_t va = range_start;
         va <= range_end && range_end - va >= 4;
         va += 0x8000) {

        size_t n = 0x8000;

        if (n > range_end - va)
            n = (size_t)(range_end - va);

        if (kernel_copyout(va, buf, n) != 0)
            continue;

        for (size_t i = 0; i + 4 <= n; i += 4) {
            uint32_t got;

            memcpy(&got, buf + i, sizeof(got));

            if (got == pattern) {
                *out_va = va + i;
                return 1;
            }
        }
    }

    return 0;
}

static void dram9_recon(void) {

    printf("\n[DRAM9] ========== START ==========\n");

    /* 1. Function dumps */

    dump_code(
        "give_dmem_V2_v2",
        OFF_GIVE_DMEM_V2,
        1024
    );

    dump_code(
        "call_ind_v2",
        OFF_CALL_IND_V2,
        1024
    );

    /* 2. MapAdmin functions */

    dump_code(
        "mapadmin_fn1",
        OFF_MAPADMIN_FN1,
        512
    );

    dump_code(
        "mapadmin_fn2",
        OFF_MAPADMIN_FN2,
        512
    );

    /* 3. Runtime pointer */

    dump_state(
        "runtime_ptr",
        OFF_RUNTIME_PTR,
        128
    );

    printf("[DRAM9] reconnaissance dumps complete\n");
    printf("[DRAM9] ========== END ==========\n");
}

int main(void) {
    setbuf(stdout, NULL);
    mk("\n[MK] ========== dram8 (mapper recon) START ==========\n");

    g_kernel_base = resolve_kernel_base();
    printf("[*] kbase = 0x%016lx\n", (unsigned long)g_kernel_base);

    int rc = apply_nolock_patches();
    printf("[MK] patches rc=%d\n", rc);
    if (rc != 0) { notify("KFPKG dram8: patch FAIL"); return rc; }
    notify("KFPKG dram8: running");

    /* --- 1) disassembly of the three key functions --- */
    mk("[MK] --- 1: disasm call_indirect_v2_buffer ---\n");
    dump_code("call_indirect_v2", OFF_CALL_IND_V2, 512);

    mk("[MK] --- 2: disasm append_v2 (0x80d95a20) ---\n");
    dump_code("append_v2", OFF_APPEND_V2, 512);

    mk("[MK] --- 3: disasm give_dmem_V2 ---\n");
    dump_code("give_dmem_V2", OFF_GIVE_DMEM_V2, 512);

    /* --- 2) current ring state --- */
    mk("[MK] --- 4: PTE ring state ---\n");
    dump_state("pte-ring", OFF_PTE_RING, 1024);

    mk("[MK] --- 5: indirect irs state ---\n");
    dump_state("indirect-irs", OFF_INDIRECT_IRS, 1024);
    dram9_recon();

    mk("[MK] all recon dumps complete\n");
    notify("KFPKG dram8: done");
    mk("[MK] ========== dram8 END ==========\n");
    return 0;
}
