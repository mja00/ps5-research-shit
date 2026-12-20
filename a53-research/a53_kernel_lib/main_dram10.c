/* a53_dram10_main.c — Caller discovery for a53mm_call_indirect_buffer
 *
 * SAFE: only kernel_copyout. No ioctls, no writes, no MMIO.
 * Goal: find call sites of 0x819AA0 so we learn the exact signature,
 *       plus dump a53mm_ioctl_dispatch to see the 0xC030AC03 path.
 */

#include "a53_kernel_lib.h"
#include "../src/patch_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define OFF_CALL_IND_V2  0x00819AA0ull   /* a53mm_call_indirect_buffer */
#define OFF_IOCTL_DISP   0x00834340ull   /* a53mm_ioctl_dispatch       */

static void mk(const char *msg) { if (msg) write(1, msg, strlen(msg)); }

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static void hexdump(const char *tag, uint64_t va, const uint8_t *b, size_t n) {
    printf("=== %s @ 0x%016lx (size %zu) ===\n", tag,
           (unsigned long)va, n);
    for (size_t i = 0; i < n; i += 16) {
        printf("  %016lx:", (unsigned long)(va + i));
        for (size_t j = 0; j < 16 && i + j < n; j++)
            printf(" %02x", b[i + j]);
        printf("\n");
    }
}

static void dump_code(const char *name, uint64_t offset, size_t len) {
    uint8_t *buf = malloc(len);
    if (!buf) return;
    if (kernel_copyout(g_kernel_base + offset, buf, len) != 0) {
        printf("[!] read failed: %s @ offset 0x%lx\n", name, (unsigned long)offset);
        free(buf); return;
    }
    hexdump(name, g_kernel_base + offset, buf, len);
    char path[128];
    snprintf(path, sizeof(path), "/data/a53-dram10-%s.bin", name);
    save_file(path, buf, len);
    free(buf);
}

/* Scan kernel text for CALL rel32 whose target == a53mm_call_indirect_buffer */
static int search_callers(void) {
    mk("=== search: callers of a53mm_call_indirect_buffer ===\n");
    uint64_t target = g_kernel_base + OFF_CALL_IND_V2;
    uint64_t text_start = g_kernel_base + 0x1000;       /* skip ELF header */
    uint64_t text_end   = g_kernel_base + 0x3000000ull; /* first 48MB */

    static uint8_t buf[0x10000];
    int found = 0;
    for (uint64_t va = text_start; va + 0x10000 <= text_end; va += 0x10000) {
        if (kernel_copyout(va, buf, 0x10000) != 0) continue;
        for (size_t i = 0; i + 5 <= 0x10000; i++) {
            if (buf[i] != 0xE8) continue;
            int32_t rel;
            memcpy(&rel, buf + i + 1, 4);
            uint64_t call_site = va + i;
            uint64_t call_target = call_site + 5 + (int64_t)rel;
            if (call_target == target) {
                printf("[+] caller #%d @ 0x%016lx (offset 0x%lx)\n",
                       found + 1,
                       (unsigned long)call_site,
                       (unsigned long)(call_site - g_kernel_base));
                /* dump 96 bytes around the call site */
                uint64_t ctx_off = call_site - g_kernel_base - 48;
                if ((int64_t)ctx_off < 0) ctx_off = 0;
                char tag[32];
                snprintf(tag, sizeof(tag), "caller%d", found + 1);
                dump_code(tag, ctx_off, 128);
                if (++found >= 6) return found;
            }
        }
    }
    printf("[search] found %d callers total\n", found);
    return found;
}

int main(void) {
    setbuf(stdout, NULL);
    mk("\n[MK] ========== dram10 START ==========\n");

    g_kernel_base = resolve_kernel_base();
    printf("[*] kbase = 0x%016lx\n", (unsigned long)g_kernel_base);

    int rc = apply_nolock_patches();
    printf("[MK] patches rc=%d\n", rc);
    if (rc != 0) { notify("KFPKG dram10: patch FAIL"); return rc; }
    notify("KFPKG dram10: running");

    /* 1) find callers of call_indirect_buffer */
    mk("[MK] --- 1: search callers ---\n");
    search_callers();

    /* 2) dump full a53mm_ioctl_dispatch (2KB) */
    mk("[MK] --- 2: dump ioctl_dispatch ---\n");
    dump_code("ioctl_dispatch", OFF_IOCTL_DISP, 2048);

    /* 3) re-dump the target function with 1KB context (for reference) */
    mk("[MK] --- 3: re-dump call_indirect_buffer ---\n");
    dump_code("call_indirect_v3", OFF_CALL_IND_V2, 1024);

    mk("[MK] all dumps complete\n");
    notify("KFPKG dram10: done");
    mk("[MK] ========== dram10 END ==========\n");
    return 0;
}