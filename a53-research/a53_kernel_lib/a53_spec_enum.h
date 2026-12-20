#ifndef A53_SPEC_ENUM_H
#define A53_SPEC_ENUM_H

#include <stdint.h>

#include "a53_kernel_lib.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Production SDBGP command-spec enumeration for the A53 dispatcher.
 *
 * The A53 firmware matches incoming DECI5S/SDBGP commands against a spec table
 * of {command_no, handler} entries (terminator 0x01ffffff in the reference
 * image). The reference image's table lacks READ_MEMORY even though reads work
 * on hardware, so the production table is the only authority. This module
 * locates and enumerates it through a53_read() only: it is a read-only
 * enumeration, no requests other than validated reads are issued.
 *
 * Scan region priority: [0x0, 0x28000) first (the kernel's own coredump reads
 * exactly these ranges for the EL3 loader), then the rest of the window when
 * requested.
 */

#define A53_SPEC_MAX_ENTRIES 32u

typedef struct a53_spec_entry {
    uint32_t sram_offset;  /* byte offset inside the scanned region */
    uint32_t command_no;   /* raw command value */
    uint32_t handler;      /* raw handler pointer as stored (low 32 bits) */
} a53_spec_entry;

typedef struct a53_spec_report {
    int found;                      /* 1 when a table was located */
    uint32_t table_offset;          /* SRAM offset of the first entry */
    uint32_t entry_stride;          /* discovered entry stride in bytes */
    uint32_t entry_count;           /* entries collected (<= A53_SPEC_MAX_ENTRIES) */
    a53_spec_entry entries[A53_SPEC_MAX_ENTRIES];
    int has_read_memory;            /* 0x01040021 present */
    int has_write_family;           /* any other 0x0104xxxx present */
    uint32_t write_command;         /* the write-family command value, else 0 */
} a53_spec_report;

/*
 * Scans SRAM [0x0, 0x28000) for the production spec table. Returns 0 on
 * success (found or proven-absent in this region) and -1 with errno set on
 * transport failure. out->found == 0 means the region was read and no table
 * pattern was located; it is not evidence about other regions.
 */
int a53_spec_scan(a53_context *ctx, a53_spec_report *out);

/* Same, but scans the full SRAM window [0x0, 0xC0000). Slower: up to 192
 * mailbox round trips. */
int a53_spec_scan_full(a53_context *ctx, a53_spec_report *out);

#ifdef __cplusplus
}
#endif

#endif
