/* a53_tmr_1.elf — dump the HV-enforced TMR structures from kernel memory.
 *
 * Decoded (2026-11-16 evening): the kernel's hv_restore_pt_tmr machinery
 * passes the TMR structures to the HYPERVISOR via the EAX=0x14 VMMCALL
 * (selectors 0x1e restore / 0x1f unmap). The structures are kernel-resident:
 *   slot[0x1e] @ image+0x2C193C0   { u64 ptr @ +0x10, u64 len @ +0x18 }
 *   slot[0x1f] @ image+0x2C193D8   { u64 ptr @ +0x10, u64 len @ +0x18 }
 * This payload reads both slots, validates (ptr, len), and dumps the pointed
 * data (bounded at 64 KiB each) — the HV-enforced memory policy, readable
 * without any VMMCALL. Offline decode then looks for the mappings covering
 * the A53 PA ranges (0x88440000 etc.).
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

#define TMR_MAX_DUMP 0x10000u   /* 64 KiB per structure, bounded */

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu bytes)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

static void hexdump_rows(const uint8_t *b, size_t len, uint64_t base) {
    for (size_t i = 0; i + 16 <= len && i < 64; i += 16) {
        printf("  %016llx:", (unsigned long long)(base + i));
        for (int j = 0; j < 16; ++j) printf(" %02x", b[i + j]);
        printf("\n");
    }
}

static void dump_slot(const char *name, uint64_t slot_off, const char *path);

/* poll the slot until it becomes non-empty (the tester suspends/resumes
 * during the loop — the TMR state is populated on the suspend side and
 * consumed on resume) */
static void dump_slot_live(const char *name, uint64_t slot_off,
                           const char *path) {
    printf("=== %s (slot @ image+0x%llx) — polling 90 s ===\n", name,
           (unsigned long long)slot_off);
    printf("[!] SUSPEND AND RESUME THE CONSOLE NOW\n");
    uint8_t raw[0x18];
    for (int i = 0; i < 900; ++i) {   /* 90 s at 100 ms */
        memset(raw, 0, sizeof(raw));
        if (kread(g_kernel_base + slot_off, raw, sizeof(raw)) != 0) {
            printf("[!] slot read FAILED\n");
            return;
        }
        uint64_t ptr = 0;
        memcpy(&ptr, raw + 8, 8);
        if (ptr >= 0xffff000000000000ull) {
            printf("[slot] CAUGHT at t=%d.%ds raw: ", i / 10, i % 10);
            for (int j = 0; j < 0x18; ++j) printf(" %02x", raw[j]);
            printf("\n");
            dump_slot(name, slot_off, path);
            return;
        }
        usleep(100000);
    }
    printf("[!] slot stayed EMPTY for 90 s — no suspend detected\n");
}

static void dump_slot(const char *name, uint64_t slot_off, const char *path) {
    printf("=== %s (slot @ image+0x%llx) ===\n", name,
           (unsigned long long)slot_off);
    uint8_t raw[0x20];
    memset(raw, 0, sizeof(raw));
    if (kread(g_kernel_base + slot_off, raw, sizeof(raw)) != 0) {
        printf("[!] slot read FAILED\n");
        return;
    }
    printf("[slot] raw: ");
    for (int i = 0; i < 0x20; ++i) printf(" %02x", raw[i]);
    printf("\n");
    uint64_t ptr = 0, len = 0;
    memcpy(&ptr, raw + 8, 8);   /* FIX: undefined4* +2 = +8 bytes */
    memcpy(&len, raw + 0x10, 8);
    printf("[slot] ptr = 0x%016llx  len = %llu\n",
           (unsigned long long)ptr, (unsigned long long)len);
    if (ptr < 0xffff000000000000ull) {
        printf("[!] ptr not a kernel VA — nothing to dump\n");
        return;
    }
    if (len == 0 || len > 0x1000000ull) {
        printf("[!] len %llu out of sane range — dumping 64 KiB head anyway\n",
               (unsigned long long)len);
        len = TMR_MAX_DUMP;
    }
    static uint8_t *buf;
    if (buf == NULL) buf = malloc(TMR_MAX_DUMP);
    if (buf == NULL) { printf("[!] malloc failed\n"); return; }
    memset(buf, 0, TMR_MAX_DUMP);
    uint64_t take = len < TMR_MAX_DUMP ? len : TMR_MAX_DUMP;
    if (kernel_copyout(ptr, buf, (size_t)take) != 0) {
        printf("[!] structure read FAILED (graceful)\n");
        return;
    }
    printf("[tmr] structure read OK — head:\n");
    hexdump_rows(buf, take, ptr);
    save_file(path, buf, (size_t)take);
}

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG tmr: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG tmr: running");

    dump_slot_live("TMR slot 0x1e (restore)", KOFF_TMR_SLOT_1E,
                   "/data/a53-tmr-1e.bin");
    dump_slot_live("TMR slot 0x1f (unmap)", KOFF_TMR_SLOT_1F,
                   "/data/a53-tmr-1f.bin");

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG tmr: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG tmr: done");
    printf("[+] tmr dump complete — pull a53-tmr-1e.bin, a53-tmr-1f.bin\n");
    return 0;
}

