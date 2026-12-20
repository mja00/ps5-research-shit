/* DRAM probe runner for the A53 13.60 research payload.
 *
 * Read-only experiments, in order:
 *   1. sanity read at SRAM 0x0 (transport validation)
 *   2. SRAM window boundary mapping (0xBFF00..0x100000) — confirms where the
 *      community-reported refusal (status 0x20) starts
 *   3. memory-type matrix at a known-readable address — which mem_type values
 *      the transport accepts (kernel-accepted echoes so far: 0x020000,
 *      0x400000, 0x430000; we request 0x020100)
 *   4. DRAM probes into the A53's own mapped ranges (from the a53_0100.elf
 *      reference mappings — reference values, treated as leads):
 *        0x88200000 (controller dev text), 0x88400000 (controller dev data),
 *        0x40200000/0x40400000 (EL3-phase3 mapped), 0x030c0000 (DVM table),
 *        0x03230000 (Syshub TLB regs)
 * No writes are issued anywhere in this payload.
 */

#include "a53_kernel_lib.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define PROBE_LEN 0x100u

static int readable_count;
static int refused_count;

static void save_probe_data(uint32_t addr, const uint8_t *buf) {
    char path[64];
    snprintf(path, sizeof(path), "/data/a53-probe-%08x.bin", addr);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("        (data read, but saving to %s failed: %s)\n", path,
               strerror(errno));
        return;
    }
    ssize_t n = write(fd, buf, PROBE_LEN);
    close(fd);
    if (n == (ssize_t)PROBE_LEN) {
        printf("        saved %s (%u bytes)\n", path, (unsigned)PROBE_LEN);
    }
}

static int probe(a53_context *ctx, const char *tag, uint32_t addr) {
    uint8_t buf[PROBE_LEN];
    memset(buf, 0xCC, sizeof(buf));
    ctx->last_status = -1;
    int rc = a53_read_raw(ctx, addr, buf, PROBE_LEN);
    if (rc == 0) {
        ++readable_count;
        printf("[%-8s] 0x%08x -> READABLE (status=0x%x)\n", tag, addr,
               (unsigned int)ctx->last_status);
        save_probe_data(addr, buf);
    } else {
        ++refused_count;
        /* one compact line per refusal; full hexdumps only with ctx.debug=1 */
        printf("[%-8s] 0x%08x -> refused (rc=%d status=0x%x)\n", tag, addr, rc,
               (unsigned int)ctx->last_status);
    }
    return rc;
}

static const uint32_t mem_types[] = {
    0x020100u, /* PA_TO_EL3 (default) */
    0x020000u,
    0x400000u,
    0x430000u,
    0x020200u,
    0x030100u,
    0x010100u,
    0x040100u,
};

static const struct { uint32_t addr; const char *name; } dram_targets[] = {
    { 0x88200000u, "ctrl dev text" },
    { 0x88400000u, "ctrl dev data" },
    { 0x40200000u, "el3 phase3 map A" },
    { 0x40400000u, "el3 phase3 map B" },
    { 0x030c0000u, "DVM table" },
    { 0x03230000u, "Syshub TLB" },
};

int main(void) {
    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 initialization failed: %s\n", strerror(errno));
        return 1;
    }
    ctx.debug = 0;      /* no hexdumps: data goes to .bin files */
    ctx.trace_walk = 1; /* one compact line per reply command + resp header on failure */

    printf("=== 1. sanity ===\n");
    probe(&ctx, "sanity", 0x00000000u);

    printf("=== 2. SRAM window boundary ===\n");
    probe(&ctx, "in-win", 0x0bff00u);
    probe(&ctx, "edge-A", 0x0c0000u);
    probe(&ctx, "edge-B", 0x0c1000u);
    probe(&ctx, "beyond", 0x0d0000u);
    probe(&ctx, "beyond", 0x100000u);

    printf("=== 3. memory-type matrix (addr 0x0) ===\n");
    for (size_t i = 0; i < sizeof(mem_types) / sizeof(mem_types[0]); ++i) {
        ctx.mem_type_override = mem_types[i];
        char tag[16];
        snprintf(tag, sizeof(tag), "mt%06x", mem_types[i]);
        probe(&ctx, tag, 0x00000000u);
    }
    ctx.mem_type_override = 0;

    printf("=== 4. DRAM probes (default mem_type) ===\n");
    for (size_t i = 0; i < sizeof(dram_targets) / sizeof(dram_targets[0]); ++i) {
        probe(&ctx, dram_targets[i].name, dram_targets[i].addr);
    }

    printf("=== 5. beyond-window + DRAM with readable mem types ===\n");
    static const uint32_t readable_types[] = { 0x020200u, 0x020000u, 0x020100u };
    static const struct { uint32_t addr; const char *name; } alt_targets[] = {
        { 0x0c0000u,   "win-edge+0" },
        { 0x100000u,   "sram+beyond" },
        { 0x88200000u, "ctrl dev text" },
        { 0x40200000u, "el3 phase3 map A" },
        { 0x40400000u, "el3 phase3 map B" },
    };
    for (size_t t = 0; t < sizeof(readable_types) / sizeof(readable_types[0]); ++t) {
        ctx.mem_type_override = readable_types[t];
        char tag[16];
        snprintf(tag, sizeof(tag), "mt%06x", readable_types[t]);
        for (size_t i = 0; i < sizeof(alt_targets) / sizeof(alt_targets[0]); ++i) {
            probe(&ctx, tag, alt_targets[i].addr);
        }
    }
    ctx.mem_type_override = 0;

    printf("=== summary: %d READABLE, %d refused ===\n", readable_count,
           refused_count);
    printf("=== done (read-only probes) ===\n");
    a53_context_destroy(&ctx);
    return 0;
}
