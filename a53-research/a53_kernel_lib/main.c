#include "a53_kernel_lib.h"
#include "a53_spec_enum.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEMO_START 0x00000000u
#define DEMO_LENGTH 0x00001000u
#define PROBE_ADDRESS 0x05f000u /* uninitialized SRAM padding zone per FW 13.60 measurements */

static void print_spec_report(const a53_spec_report *report)
{
    if (!report->found) {
        printf("SDBGP spec table not located in scanned region\n");
        return;
    }
    printf("SDBGP spec table at SRAM 0x%05x, stride %u, %u entries:\n",
           report->table_offset, report->entry_stride, report->entry_count);
    for (uint32_t i = 0; i < report->entry_count; ++i) {
        printf("  [%2u] SRAM 0x%05x  cmd=0x%08x  handler=0x%08x\n",
               i, report->entries[i].sram_offset,
               report->entries[i].command_no, report->entries[i].handler);
    }
    if (report->has_read_memory) {
        printf("READ_MEMORY (0x01040021) present in production table\n");
    }
    if (report->has_write_family) {
        printf("WRITE-family command present: 0x%08x\n", report->write_command);
    } else {
        printf("No 0x0104xxxx write-family command in production table\n");
    }
}

int main(void)
{
    a53_context ctx;
    a53_spec_report report;
    uint8_t buffer[DEMO_LENGTH];
    int output_fd = -1;
    int exit_code = 1;

    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 initialization failed: %s\n", strerror(errno));
        return 1;
    }
    ctx.debug = 1;

    if (a53_read(&ctx, DEMO_START, buffer, sizeof(buffer)) != 0) {
        fprintf(stderr, "A53 SRAM read failed (SDBGP status 0x%x): %s\n",
                (unsigned int)ctx.last_status, strerror(errno));
        goto cleanup;
    }

    output_fd = open("/data/a53-sram-00000000.bin",
                     O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (output_fd < 0) {
        fprintf(stderr, "Cannot create output file: %s\n", strerror(errno));
        goto cleanup;
    }
    size_t written = 0;
    while (written < sizeof(buffer)) {
        ssize_t n = write(output_fd, buffer + written, sizeof(buffer) - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            fprintf(stderr, "Output write failed: %s\n", strerror(errno));
            goto cleanup;
        }
        written += (size_t)n;
    }
    if (fsync(output_fd) != 0) {
        fprintf(stderr, "Output fsync failed: %s\n", strerror(errno));
        goto cleanup;
    }
    printf("Read %u bytes from A53 SRAM offset 0x%08x\n",
           (unsigned int)sizeof(buffer), DEMO_START);

    if (a53_spec_scan(&ctx, &report) != 0) {
        fprintf(stderr, "Spec table scan failed: %s\n", strerror(errno));
        goto cleanup;
    }
    print_spec_report(&report);

    /* Save the scanned regions so pattern analysis happens offline against
     * real bytes instead of live guesses. Full window = 192 chunks. */
    {
        static const struct { uint32_t start, len; const char *path; } regions[] = {
            { 0x000000u, 0x028000u, "/data/a53-el3-region.bin" },
            { 0x000000u, 0x0c0000u, "/data/a53-sram-full.bin" },
        };
        for (size_t i = 0; i < sizeof(regions) / sizeof(regions[0]); ++i) {
            uint8_t *region = malloc(regions[i].len);
            if (region == NULL) continue;
            if (a53_read(&ctx, regions[i].start, region, regions[i].len) == 0) {
                int wfd = open(regions[i].path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (wfd >= 0) {
                    ssize_t n = write(wfd, region, regions[i].len);
                    close(wfd);
                    printf("saved %s (%zd/%u bytes)\n", regions[i].path,
                           (long)n, regions[i].len);
                } else {
                    printf("save failed %s: %s\n", regions[i].path,
                           strerror(errno));
                }
            } else {
                printf("read failed for %s at 0x%x: %s\n", regions[i].path,
                       regions[i].start, strerror(errno));
            }
            free(region);
        }
    }

    if (report.has_write_family) {
        /* evidence-gated write configuration from the production table */
        ctx.write_command_no = report.write_command;
        /* PA_TO_EL3 type byte with access left to the tester: try the read
         * encoding with access byte 0x02 first. Replace with an accepted
         * encoding from a probe response before trusting any run. */
        ctx.write_access_and_type = 0x02010002u;
        int verified = 0;
        if (a53_write_probe(&ctx, PROBE_ADDRESS, &verified) != 0) {
            fprintf(stderr, "Write probe on 0x%05x failed: %s (status 0x%x)\n",
                    PROBE_ADDRESS, strerror(errno),
                    (unsigned int)ctx.last_status);
            exit_code = 0; /* enumeration succeeded; write verdict is a finding */
        } else {
            printf("WRITE PRIMITIVE CONFIRMED at 0x%05x\n", PROBE_ADDRESS);
            exit_code = 0;
        }
    } else {
        exit_code = 0;
    }

cleanup:
    if (output_fd >= 0) close(output_fd);
    a53_context_destroy(&ctx);
    return exit_code;
}
