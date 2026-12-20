/* Minimal authid/TMR probe: ONE question, ~10 lines of output.
 *
 * Question: does the DVM/SDP (TMR) policy follow the authid of the process
 * that opens /dev/mp4/dump? (softc+0x4b8 = ucred+0xbc captured at open;
 * control = (field*8+4) replicated 3x20-bit, sent via SysMail 0x19.)
 *
 * The authid is read from /data/a53-authid.txt (hex string, e.g.
 * "0x4800000000000007"). Change the file, rerun, no rebuild.
 * Default = SYSCORE (0x4800000000000007).
 *
 * Flow: patches (idempotent) -> swap authid -> init -> 6 DRAM probes ->
 * restore authid -> verdict line. Everything else is skipped.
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

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int mode);

extern uint64_t kernel_get_ucred_authid(pid_t pid);
extern int kernel_set_ucred_authid(pid_t pid, uint64_t authid);

#define PROBE_LEN 0x100u

static const struct { uint32_t addr; const char *name; } targets[] = {
    { 0x88100000u, "a53.elf image" },
    { 0x88490000u, "ctrl dram text" },
    { 0x88700000u, "MM_MDSR" },
    { 0x1c00000u,  "private DRAM" },
    { 0x40000000u, "EL3 1GB map" },
    { 0x50c00000u, "IO rings" },
};

static int probe(a53_context *ctx, uint32_t addr) {
    uint8_t buf[PROBE_LEN];
    memset(buf, 0xCC, sizeof(buf));
    ctx->last_status = -1;
    int rc = a53_read_raw(ctx, addr, buf, PROBE_LEN);
    printf("0x%08x -> %s (status=0x%x)\n", addr,
           rc == 0 ? "READABLE" : "refused", (unsigned)ctx->last_status);
    return rc == 0;
}

static uint64_t read_authid_from_file(void) {
    int fd = open("/data/a53-authid.txt", O_RDONLY);
    if (fd < 0) return 0x4800000000000007ull;  /* SYSCORE default */
    char line[32];
    ssize_t n = read(fd, line, sizeof(line) - 1);
    close(fd);
    if (n <= 0) return 0x4800000000000007ull;
    line[n] = 0;
    return strtoull(line, NULL, 16);
}

int main(void) {
    g_kernel_base = resolve_kernel_base();

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("patch FAILED code=%d\n", rc);
        return rc;
    }

    uint64_t authid = read_authid_from_file();
    printf("authid = 0x%016llx\n", (unsigned long long)authid);

    pid_t pid = getpid();
    uint64_t orig = kernel_get_ucred_authid(pid);
    kernel_set_ucred_authid(pid, authid);

    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        printf("init FAILED under this authid: %s\n", strerror(errno));
        kernel_set_ucred_authid(pid, orig);
        return 1;
    }
    printf("device opened under this authid\n");

    int readable = 0;
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
        readable += probe(&ctx, targets[i].addr);
    }

    printf("=== verdict: %d/%zu READABLE under authid 0x%016llx ===\n",
           readable, sizeof(targets) / sizeof(targets[0]),
           (unsigned long long)authid);

    a53_context_destroy(&ctx);
    kernel_set_ucred_authid(pid, orig);

    if (readable > 0) {
        notify("KFPKG: DRAM READABLE");
    }
    return readable > 0 ? 0 : 2;
}
