/* a53_tmr_3.elf — dump the TMR region table (the HV+PSP-enforced memory policy).
 *
 * Decoded: sceSblTmrMap(id, paddr, size) registers every TMR-protected region
 * in a 32-slot table at image+0x36E10E0 (stride 0x28: {id, paddr, size, state,
 * err}), then notifies the HV (VMMCALL EAX=0x14) AND the PSP (secure-mail
 * service 2, "SecReg(map TMR)"). The table is static kernel data — readable
 * at ANY time, no timing needed. This dump lists every protected region with
 * its id/paddr/size — if the A53's DRAM ranges are in there, this is the
 * answer to "what blocks the read".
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

#define TMR_TABLE_OFF 0x36E10E0ull   /* 0xffffffff838e10e0 */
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

int main(void) {
    setbuf(stdout, NULL);
    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG tmr3: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG tmr3: running");

    static uint8_t table[TMR_TABLE_SZ];
    memset(table, 0, sizeof(table));
    if (kread(g_kernel_base + TMR_TABLE_OFF, table, TMR_TABLE_SZ) != 0) {
        printf("[!] TMR table read FAILED\n");
        notify("KFPKG tmr3: read FAIL");
        return 21;
    }
    save_file("/data/a53-tmr-table.bin", table, TMR_TABLE_SZ);

    printf("=== TMR region table (32 slots, stride 0x28) ===\n");
    int used = 0;
    for (uint32_t i = 0; i < TMR_SLOTS; ++i) {
        const uint8_t *s = table + i * TMR_STRIDE;
        uint32_t id = 0, state = 0, err = 0;
        uint64_t paddr = 0, size = 0;
        memcpy(&id, s + 0x00, 4);
        memcpy(&paddr, s + 0x08, 8);
        memcpy(&size, s + 0x10, 8);
        memcpy(&state, s + 0x18, 4);
        memcpy(&err, s + 0x1c, 4);
        if (id == 0 && paddr == 0 && size == 0) continue;
        ++used;
        printf("  slot[%02u] id=%-4u paddr=0x%011llx size=0x%llx (%llu MiB) "
               "state=%u err=%u%s\n", i, id, (unsigned long long)paddr,
               (unsigned long long)size, (unsigned long long)(size >> 20),
               state, err,
               (paddr >= 0x88000000ull && paddr < 0x90000000ull)
                   ? "  <<< A53 G6 RANGE" : "");
    }
    printf("=== %d/%u slots used ===\n", used, TMR_SLOTS);

    /* bonus: the two pass-through slots (the (ptr,len) cache) */
    uint8_t raw[0x18];
    for (int s = 0; s < 2; ++s) {
        uint64_t off = (s == 0) ? KOFF_TMR_SLOT_1E : KOFF_TMR_SLOT_1F;
        memset(raw, 0, sizeof(raw));
        if (kread(g_kernel_base + off, raw, sizeof(raw)) == 0) {
            uint64_t ptr = 0, len = 0;
            memcpy(&ptr, raw + 8, 8);
            memcpy(&len, raw + 0x10, 8);
            printf("[slot %s] sel=0x%02x ptr=0x%016llx len=%llu\n",
                   s == 0 ? "1e" : "1f", raw[0], (unsigned long long)ptr,
                   (unsigned long long)len);
        }
    }

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG tmr3: REVERT DETECTED");
        apply_nolock_patches();
    }
    notify("KFPKG tmr3: done");
    printf("[+] tmr3 run complete — pull a53-tmr-table.bin\n");
    return 0;
}
