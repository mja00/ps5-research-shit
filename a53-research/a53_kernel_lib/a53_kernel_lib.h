#ifndef A53_KERNEL_LIB_H
#define A53_KERNEL_LIB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define A53_SRAM_WINDOW_SIZE 0x000c0000u

/*
 * Firmware-specific context for the PS5 13.60 payload path implemented in
 * this library. It is intentionally not an opaque or portable kernel API.
 */
typedef struct a53_context {
    uint64_t kernel_base;
    uint64_t mp4sc;
    uint64_t zcn_bar2;
    uint64_t state_addr;
    uint64_t flags_addr;
    uint64_t buffer_slot;
    uint64_t iommu_slot;
    uint64_t size_slot;
    int last_status;
    int initialized;
    /*
     * Write capability, evidence-gated. Both fields must be set from verified
     * evidence before a53_write() leaves ENOTSUP:
     *   - write_command_no: a 0x0104xxxx command found in the production spec
     *     table (a53_spec_scan), e.g. 0x01040031;
     *   - write_access_and_type: the access/type encoding for the memory
     *     argument. The read path measures 0x02010001 (0x020100 = PA_TO_EL3,
     *     0x01 = read access). No write encoding is proven; set this only from
     *     an accepted probe response.
     */
    uint32_t write_command_no;
    uint32_t write_access_and_type;
    /*
     * When nonzero, read_chunk prints a hex dump of the request echo and of
     * the first response bytes to the loader console whenever parsing fails,
     * so a rejected reply can be inspected without a second transport run.
     */
    int debug;
    /*
     * When nonzero, overrides the 24-bit memory type in read requests
     * (default 0x020100, PA_TO_EL3). Probe-only knob for the DRAM tests:
     * the SDBGP read window [0, 0xC0000) applies to PA_TO_EL3; other types
     * may address different spaces (observed in kernel-accepted responses:
     * 0x020000, 0x400000, 0x430000).
     */
    uint32_t mem_type_override;
    /* Memory type actually used by the last read_chunk (default or override). */
    uint32_t last_mem_type;
    /*
     * When nonzero, prints one compact line per command walked in the reply
     * and one response-header line on parse failure — no hexdumps. Full
     * hexdumps remain governed by debug.
     */
    int trace_walk;
} a53_context;

/* Returns 0 on success and -1 with errno set on failure. */
int a53_context_init(a53_context *ctx);
void a53_context_destroy(a53_context *ctx);

/*
 * Issues the existing payload's SDBGP read request for the A53 SRAM window
 * [0, 0xC0000). The parser is all-or-error: on failure, dst is left unchanged.
 * A zero-length read succeeds. Returns 0 on a validated response and -1 with
 * errno set otherwise. The request uses the measured 13.60 tuple
 * 0x02010001 (PA_TO_EL3, read). Public FW 13.60 Pro measurements report
 * successful reads inside the 768 KiB SRAM window and failures above it;
 * this library has not been run on the user's console. Locally, a53_dwarf
 * lacks the READ_MEMORY entry and the production A53 ELF artifact is zeroed,
 * so those artifacts cannot independently confirm the dispatcher.
 * `last_status` records the last SDBGP result status, or -1 if no result was
 * received during the most recent call.
 */
int a53_read(a53_context *ctx, uint32_t address, void *dst, size_t length);

/*
 * Same as a53_read but WITHOUT the SRAM window restriction. Probe-only:
 * reads beyond [0, 0xC0000) are expected to be refused by the transport
 * (status 0x20) — this exists to map the boundary and to test other memory
 * types / address spaces. Failure is normal here; check last_status.
 */
int a53_read_raw(a53_context *ctx, uint32_t address, void *dst, size_t length);

/*
 * MP4_GET_MSGBUF (0x01190201): pure read of the EL3 loader's serial boot log
 * (ring at 0xEC000000 + core*0x100000, text at +0x1000). Response is
 * NUL-terminated ASCII, no framing. Fresh boot ~37 KB, buffer capacity
 * 0xF0000. MUST be called before any GET_CONF traffic: every GET_CONF emits
 * one log line and evicts early boot entries. A ~0x68-byte reply means a
 * degraded context (distinct failure, not a truncated log) and is reported
 * via out_len + return value 1. Returns 0 on success.
 */
int a53_get_msgbuf(a53_context *ctx, void *dst, size_t max_len, size_t *out_len);

/*
 * MP4_GET_SYSHUB_TLB (0x01200111): read the A53's Syshub TLB entries (the
 * G6-window <-> physical remap table). Each entry serializes as a 0x20-byte
 * record {u32 id, u32 tlb0..tlb3, u32 sub, u32 attr1}. dst should be at
 * least max_entries * 0x20. The command mirrors the kernel's coredump
 * builder exactly: {self=0x20, total=0x20, type, cmd_no, u64 start,
 * u64 count} with the args inline (bytes-verified in mp4_coredump_entry).
 * a53_get_syshub_tlb = the exact kernel mirror (start=1, count=3); use
 * a53_get_syshub_tlb_range for other ranges. Returns the number of record
 * bytes (0 = none), or -1 with errno on transport failure.
 */
int a53_get_syshub_tlb_range(a53_context *ctx, uint32_t start, uint32_t count,
                             void *dst, size_t max_bytes, size_t *out_bytes);

int a53_get_syshub_tlb(a53_context *ctx, void *dst, size_t max_bytes,
                       size_t *out_bytes);

/*
 * MP4_ADDRESS_TRANSLATION (0x01200011): ask the A53 to translate a virtual
 * address through its own MMU at EL0/EL1/EL3. The reply carries 4 PAR_EL1
 * values (64-bit each). Returns 0 on success (pars filled), -1 with errno
 * otherwise. par[] may be NULL to discard.
 */
int a53_address_translation(a53_context *ctx, uint64_t va, uint64_t par[4]);

/*
 * GET_REG (0x01050020): the sanctioned A53-mediated read of the debug
 * driver's own state. ids semantics (1.00 decode): 0x00..0x1e = the 31 u64
 * context slots, 0x1f/0x21/0x1001/0x1002/0x100a/0xc010/0xc01b/0xc01c =
 * the special fields; unknown ids return -1. Response records are
 * 0x18 bytes: {u32 0x10, u32 id, u64 0x800000000, u64 value}.
 * On success the raw response text (records concatenated) is copied to dst
 * (up to max_bytes) and *out_bytes reports the real length.
 */
int a53_get_reg_slots(a53_context *ctx, const uint32_t *ids, uint32_t count,
                      void *dst, size_t max_bytes, size_t *out_bytes);

/* Extended GET_REG: id_tag = OR-ed into every sent id (the A53's own
 * inventory lists them as 0xff0100xx); echo_a/echo_b = the two u32 fields
 * the handler echoes back (semantics unknown on 13.60). */
int a53_get_reg_slots_ex(a53_context *ctx, const uint32_t *ids, uint32_t count,
                         uint32_t id_tag, uint32_t echo_a, uint32_t echo_b,
                         void *dst, size_t max_bytes, size_t *out_bytes);

/*
 * Generic exchange returning the FULL raw response area (from the end of our
 * request to the capture end). Use for the multi-block walks: the 13.60
 * buffer carries several result blocks (GET_REG + GET_BACKTRACE + GET_MMU)
 * with the "PD5s" framing — the caller scans for the result types itself.
 */
int a53_exchange_raw(a53_context *ctx, uint32_t cmd_type, uint32_t cmd_self_size,
                     const void *cmd_args, uint32_t args_len,
                     void *dst, size_t max_bytes, size_t *out_bytes);

/*
 * Write path, evidence-gated. Fails with ENOTSUP until write_command_no and
 * write_access_and_type are configured on the context from verified evidence.
 * When configured, it sends the write command mirroring the read lifecycle
 * (GET_CONF preamble, same mailbox trigger), with the write payload placed
 * inline after the memory argument (unverified placement — this is the layout
 * the closed-loop probe tests). The response parser requires the
 * corresponding 0x02xxxxxx result opcode, matching sequence, address echo,
 * requested length echo, and zero status. Success of a53_write() alone is not
 * proof of a memory change: use a53_write_probe() for the read-back
 * verification.
 */
int a53_write(a53_context *ctx, uint32_t address, const void *src,
              size_t length);

/*
 * Closed-loop write verification against the SRAM window. Writes a 16-byte
 * test pattern at `address`, reads the location back with a53_read(), compares,
 * then restores the original bytes. Only meaningful for addresses inside
 * [0, 0xC0000). Returns 0 when the read-back matches (write primitive
 * confirmed for that address), -1 otherwise:
 *   ENOTSUP  write capability not configured on the context,
 *   EIO      transport succeeded but memory did not change as requested,
 *   EPROTO   no valid write-result record was returned,
 *   EFAULT   read-back or restore transport failed.
 * The original memory content is always restored when the initial read-back
 * snapshot succeeded.
 */
int a53_write_probe(a53_context *ctx, uint32_t address, int *out_verified);

/* Copy an already-published /dev/mp4/dump stream to an output descriptor.
 * This does not start a dump or select an A53 address. max_bytes must be
 * nonzero; an empty stream fails with EIO and an oversized stream with
 * EFBIG. bytes_copied may report a partial count on failure. */
int a53_dump_copy_stream(int input_fd, int output_fd, uint64_t max_bytes,
                         uint64_t *bytes_copied);

#ifdef __cplusplus
}
#endif

#endif
