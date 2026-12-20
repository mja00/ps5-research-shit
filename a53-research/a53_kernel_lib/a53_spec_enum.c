#include "a53_spec_enum.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SPEC_SCAN_CHUNK 0x1000u

/* Commands observed in the reference image's g_sdbgp_spec table
 * (a53_dwarf, .data.el3.loader 0x1151b0). Any of them found in SRAM marks a
 * candidate table location. */
static const uint32_t known_commands[] = {
    0x01010010u, /* GET_CONF */
    0x01050020u, /* GET_REG */
    0x01050030u, /* GET_BACKTRACE */
    0x01200011u, /* ADDRESS_TRNSLATION */
    0x01200021u, /* GET_MMU */
    0x01200031u, /* GET_PMU */
    0x01200111u, /* GET_SYSHUB_TLB */
    0x01ff0001u, /* TEST */
    0x01ffffffu, /* UNDEF terminator */
};

#define SDBGP_READ_MEMORY 0x01040021u
#define SPEC_FAMILY_MASK  0xffff0000u
#define SPEC_WRITE_FAMILY 0x01040000u

static int is_known_command(uint32_t value)
{
    for (size_t i = 0; i < sizeof(known_commands) / sizeof(known_commands[0]); ++i) {
        if (known_commands[i] == value) {
            return 1;
        }
    }
    return 0;
}

static int is_plausible_command(uint32_t value)
{
    /* command_no space observed so far: 0x0100xxxx-0x01ffxxxx */
    return (value & 0xff000000u) == 0x01000000u;
}

/*
 * Walk a candidate table starting at base (buffer offset) with the discovered
 * stride. Entries are {command_no, handler} within the stride; the handler
 * position inside the stride is detected per entry as the adjacent 4-byte
 * word. Stops at the UNDEF terminator, at a non-plausible command, or when the
 * entry budget is exhausted.
 */
static void walk_table(const uint8_t *buf, size_t buf_size, size_t base,
                       uint32_t stride, a53_spec_report *out)
{
    out->found = 1;
    out->table_offset = (uint32_t)base;
    out->entry_stride = stride;
    out->entry_count = 0;
    out->has_read_memory = 0;
    out->has_write_family = 0;
    out->write_command = 0;

    for (size_t index = 0; index < A53_SPEC_MAX_ENTRIES; ++index) {
        size_t entry_offset = base + (size_t)index * stride;
        if (entry_offset + 8 > buf_size) {
            break;
        }
        uint32_t command_no = 0;
        uint32_t handler = 0;
        memcpy(&command_no, buf + entry_offset, sizeof(command_no));
        if (command_no == 0x01ffffffu) {
            break;
        }
        /* handler lives in one of the remaining stride words */
        uint32_t words = stride / 4u;
        for (uint32_t w = 1; w < words && w < 4u; ++w) {
            uint32_t candidate = 0;
            memcpy(&candidate, buf + entry_offset + (size_t)w * 4u,
                   sizeof(candidate));
            if (candidate != 0) {
                handler = candidate;
                break;
            }
        }
        a53_spec_entry *entry = &out->entries[out->entry_count];
        entry->sram_offset = (uint32_t)entry_offset;
        entry->command_no = command_no;
        entry->handler = handler;
        ++out->entry_count;

        if (command_no == SDBGP_READ_MEMORY) {
            out->has_read_memory = 1;
        } else if ((command_no & SPEC_FAMILY_MASK) == SPEC_WRITE_FAMILY) {
            out->has_write_family = 1;
            out->write_command = command_no;
        }

        if (!is_plausible_command(command_no)) {
            break;
        }
    }
}

static int scan_region(a53_context *ctx, uint32_t begin, uint32_t end,
                       a53_spec_report *out)
{
    memset(out, 0, sizeof(*out));
    size_t region_size = (size_t)(end - begin);
    uint8_t *region = malloc(region_size);
    if (region == NULL) {
        return -1;
    }

    int result = a53_read(ctx, begin, region, region_size);
    if (result != 0) {
        int saved_errno = errno;
        free(region);
        errno = saved_errno;
        return -1;
    }

    /* locate candidate strides from known-command hits */
    static const uint32_t candidate_strides[] = { 8u, 12u, 16u, 20u, 24u, 32u };

    for (size_t i = 0; i + 8 <= region_size; ++i) {
        uint32_t value = 0;
        memcpy(&value, region + i, sizeof(value));
        if (!is_known_command(value) || value == 0x01ffffffu) {
            continue;
        }
        /* candidate entry base: assume the known command sits at entry+0 and
         * find the stride that aligns other known commands */
        for (size_t s = 0; s < sizeof(candidate_strides) / sizeof(candidate_strides[0]);
             ++s) {
            uint32_t stride = candidate_strides[s];
            /* require the next entry in stride to also be a plausible command
             * OR the terminator, to reject isolated constants */
            size_t next = i + stride;
            if (next + 4 > region_size) {
                continue;
            }
            uint32_t next_value = 0;
            memcpy(&next_value, region + next, sizeof(next_value));
            if (!is_known_command(next_value) &&
                !is_plausible_command(next_value) &&
                next_value != 0x01ffffffu) {
                continue;
            }
            /* walk backwards to the table head */
            size_t base = i;
            while (base >= stride) {
                uint32_t prev = 0;
                memcpy(&prev, region + base - stride, sizeof(prev));
                if (!is_plausible_command(prev)) {
                    break;
                }
                base -= stride;
            }
            walk_table(region, region_size, base, stride, out);
            free(region);
            return 0;
        }
    }

    free(region);
    return 0;
}

int a53_spec_scan(a53_context *ctx, a53_spec_report *out)
{
    if (ctx == NULL || out == NULL || !ctx->initialized) {
        errno = EINVAL;
        return -1;
    }
    return scan_region(ctx, 0x0u, 0x28000u, out);
}

int a53_spec_scan_full(a53_context *ctx, a53_spec_report *out)
{
    if (ctx == NULL || out == NULL || !ctx->initialized) {
        errno = EINVAL;
        return -1;
    }
    return scan_region(ctx, 0x0u, A53_SRAM_WINDOW_SIZE, out);
}
