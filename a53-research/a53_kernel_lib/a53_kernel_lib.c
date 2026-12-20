#include "a53_kernel_lib.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/payload.h>

#define BUS_DATA_OFFSET       0x2098228ULL
/* result opcode = request type with the top byte 0x01 -> 0x02 (the observed
 * kernel pattern, e.g. request 0x01040021 -> result 0x02040021). Layout
 * inference shared with the read/write pairs, not a proven contract. */
#define SDBGP_RESULT_OF(type) (((type) & 0x00ffffffu) | 0x02000000u)
#define DECI5S_MAGIC          0x73354450U
#define DECI5S_SRC_KERNEL     0x80FF0180U
#define DECI5S_DST_MP4        0x80FF0201U
#define DECI5S_PROTO_SDBGP    0x20000201U
#define DECI5S_DCMP           0x18U
#define SDBGP_GET_CONF        0x01010010U
#define SDBGP_READ            0x01040021U
#define SDBGP_READ_RESPONSE   0x02040021U
#define MEM_TYPE_PA_TO_EL3    0x020100U
#define SDBGP_ACCESS_READ     0x01U
#define MP4_COREDUMP_CMD      0x20303000U
#define SYSCORE_AUTH_ID       0x4800000000000007ULL
#define IOCTL_START           0x800c410bU
#define IOCTL_FINISH          0x8008410fU
#define IOCTL_ALTER_STATE     0x40184115U
#define SRAM_CHUNK_SIZE       0x1000U
#define RESPONSE_BUFFER_SIZE  0x3000U
#define COMMAND_BUFFER_SIZE   0x100U
#define DEVICE_LIST_LIMIT     200
#define SESSION_TIMEOUT_SEC   10
#define READ_TIMEOUT_SEC      15

struct deci5s_hdr {
    uint32_t magic;
    uint32_t self_size;
    uint32_t packet_size;
    uint32_t src;
    uint32_t dst;
    uint32_t protocol_id;
    uint32_t attr;
    uint32_t user_data;
    uint64_t timestamp;
};

struct deci5s_cmd_hdr {
    struct deci5s_hdr header;
    uint32_t dcmp;
    uint32_t code;
    uint32_t sequence_no;
    uint32_t packet_no;
    uint32_t attr;
    uint8_t num_commands;
    uint8_t reserved[3];
};

struct sdbgp_command {
    uint32_t self_size;
    uint32_t total_size;
    uint32_t type;
    uint32_t flags;
    uint32_t command_no;
    uint32_t packet_no;
};

struct sdbgp_read_command {
    struct sdbgp_command common;
    uint32_t reserved;
    uint32_t n_args;
};

struct deci5s_mem_arg {
    uint32_t self_size;
    uint32_t access_and_type;
    uint64_t addr;
    uint64_t size;
};

struct mem_result {
    uint32_t self_size;
    uint32_t access_and_type;
    uint64_t addr;
    uint64_t requested;
    uint64_t transferred;
    uint32_t status;
    uint32_t padding;
};

_Static_assert(sizeof(struct deci5s_hdr) == 40, "unexpected DECI5S header size");
_Static_assert(sizeof(struct deci5s_cmd_hdr) == 64, "unexpected DECI5S command header size");
_Static_assert(sizeof(struct sdbgp_command) == 24, "unexpected SDBGP header size");
_Static_assert(sizeof(struct sdbgp_read_command) == 32, "unexpected SDBGP read header size");
_Static_assert(sizeof(struct deci5s_mem_arg) == 24, "unexpected memory argument size");
_Static_assert(sizeof(struct mem_result) == 40, "unexpected memory result size");

extern int revoke(const char *path) __attribute__((weak));

static int add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out)
{
    if (UINT64_MAX - a < b) {
        return 1;
    }
    *out = a + b;
    return 0;
}

static int kernel_read32(uint64_t address, uint32_t *value)
{
    return kernel_copyout(address, value, sizeof(*value)) == 0 ? 0 : -1;
}

static int kernel_read64(uint64_t address, uint64_t *value)
{
    return kernel_copyout(address, value, sizeof(*value)) == 0 ? 0 : -1;
}

static int kernel_write32(uint64_t address, uint32_t value)
{
    return kernel_copyin(&value, address, sizeof(value)) == 0 ? 0 : -1;
}

struct auth_scope {
    uint64_t previous_auth_id;
    int active;
};

static void auth_scope_begin(struct auth_scope *scope)
{
    pid_t pid = getpid();
    scope->previous_auth_id = kernel_get_ucred_authid(pid);
    kernel_set_ucred_authid(pid, SYSCORE_AUTH_ID);
    scope->active = 1;
}

static void auth_scope_end(struct auth_scope *scope)
{
    if (scope->active) {
        kernel_set_ucred_authid(getpid(), scope->previous_auth_id);
        scope->active = 0;
    }
}

static int locate_mp4_device(a53_context *ctx)
{
    payload_args_t *args = payload_get_args();
    uint64_t bus_address;
    uint64_t dev;

    if (args == NULL || args->kdata_base_addr == 0) {
        errno = ENODEV;
        return -1;
    }
    ctx->kernel_base = (uint64_t)args->kdata_base_addr;
    if (add_overflow_u64(ctx->kernel_base, BUS_DATA_OFFSET, &bus_address) ||
        kernel_read64(bus_address, &dev) != 0 || dev == 0) {
        errno = EFAULT;
        return -1;
    }

    for (unsigned int count = 0; dev != 0 && count < DEVICE_LIST_LIMIT; ++count) {
        uint64_t nameunit = 0;
        uint64_t next = 0;
        uint32_t name = 0;

        if (add_overflow_u64(dev, 0x58, &bus_address) ||
            kernel_read64(bus_address, &nameunit) != 0) {
            errno = EFAULT;
            return -1;
        }
        if (nameunit != 0 && kernel_read32(nameunit, &name) == 0 &&
            name == 0x3034706dU) { /* device name "mp40" */
            uint64_t resource = 0;
            if (add_overflow_u64(dev, 0x88, &bus_address) ||
                kernel_read64(bus_address, &ctx->mp4sc) != 0 || ctx->mp4sc == 0 ||
                add_overflow_u64(ctx->mp4sc, 0x18, &bus_address) ||
                kernel_read64(bus_address, &resource) != 0 || resource == 0 ||
                add_overflow_u64(resource, 0x10, &bus_address) ||
                kernel_read64(bus_address, &ctx->zcn_bar2) != 0 ||
                ctx->zcn_bar2 == 0) {
                errno = EFAULT;
                return -1;
            }
            return 0;
        }
        if (add_overflow_u64(dev, 0x18, &bus_address) ||
            kernel_read64(bus_address, &next) != 0) {
            errno = EFAULT;
            return -1;
        }
        dev = next;
    }

    errno = ENODEV;
    return -1;
}

static int wait_for_device_event(int kq, int fd, int timeout_seconds)
{
    struct kevent change;
    struct kevent event;
    struct timespec timeout = { timeout_seconds, 0 };

    EV_SET(&change, (uintptr_t)fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &change, 1, NULL, 0, NULL) < 0) {
        return -1;
    }
    int count = kevent(kq, NULL, 0, &event, 1, &timeout);
    if (count <= 0) {
        if (count == 0) errno = ETIMEDOUT;
        return -1;
    }
    return 0;
}

static int initialize_mailbox(a53_context *ctx)
{
    static const char device_path[] = "/dev/mp4/dump";
    uint32_t start_context[6] = { 12, 0, 0, 0, 0, 0 };
    uint32_t finish_context[2] = { 8, 0 };
    uint8_t snapshot[0x1000];
    struct auth_scope auth = { 0, 0 };
    int fd = -1;
    int kq = -1;
    int started = 0;
    int result = -1;
    int saved_errno = 0;

    auth_scope_begin(&auth);
    if (revoke != NULL) (void)revoke(device_path);
    fd = open(device_path, O_RDONLY);
    if (fd < 0) goto cleanup;
    kq = kqueue();
    if (kq < 0 || ioctl(fd, IOCTL_START, start_context) < 0) goto cleanup;
    started = 1;
    if (wait_for_device_event(kq, fd, SESSION_TIMEOUT_SEC) != 0 ||
        ioctl(fd, IOCTL_ALTER_STATE, start_context) < 0) goto cleanup;

    if (kernel_copyout(ctx->mp4sc, snapshot, sizeof(snapshot)) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    uint64_t state_addr = 0;
    uint64_t flags_addr = 0;
    for (uint32_t offset = 4; offset < sizeof(snapshot); offset += 4) {
        uint32_t flags = 0;
        memcpy(&flags, snapshot + offset, sizeof(flags));
        if ((flags & 0xffffU) != 0x212U) continue;

        const uint32_t deltas[] = { 4, 8 };
        for (size_t i = 0; i < sizeof(deltas) / sizeof(deltas[0]); ++i) {
            if (offset < deltas[i]) continue;
            uint32_t state = 0;
            memcpy(&state, snapshot + offset - deltas[i], sizeof(state));
            uint32_t phase = (state & 0xffffU) & ~0x10U;
            if (phase == 3U || phase == 7U || phase == 0xfU) {
                state_addr = ctx->mp4sc + offset - deltas[i];
                flags_addr = ctx->mp4sc + offset;
                break;
            }
        }
        if (state_addr != 0) break;
    }

    if (ioctl(fd, IOCTL_FINISH, finish_context) < 0) goto cleanup;
    started = 0;
    if (state_addr == 0 || flags_addr == 0) {
        errno = ENODEV;
        goto cleanup;
    }

    if (kernel_copyout(ctx->mp4sc, snapshot, sizeof(snapshot)) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    uint64_t first_slot = (flags_addr - ctx->mp4sc) / sizeof(uint64_t);
    uint64_t buffer_slot = 0;
    for (uint64_t i = first_slot; i < sizeof(snapshot) / sizeof(uint64_t); ++i) {
        uint64_t candidate = 0;
        memcpy(&candidate, snapshot + i * sizeof(uint64_t), sizeof(candidate));
        if ((candidate >> 40) == 0xffffffULL && (candidate & 0xfffffULL) == 0) {
            buffer_slot = ctx->mp4sc + i * sizeof(uint64_t);
            break;
        }
    }
    if (buffer_slot == 0 || buffer_slot < ctx->mp4sc + 16) {
        errno = ENODEV;
        goto cleanup;
    }

    ctx->state_addr = state_addr;
    ctx->flags_addr = flags_addr;
    ctx->buffer_slot = buffer_slot;
    ctx->iommu_slot = buffer_slot - 8;
    ctx->size_slot = buffer_slot - 16;
    result = 0;

cleanup:
    saved_errno = errno;
    if (started && fd >= 0) {
        if (ioctl(fd, IOCTL_FINISH, finish_context) < 0 && result == 0) {
            result = -1;
            saved_errno = errno;
        }
    }
    if (kq >= 0) close(kq);
    if (fd >= 0) close(fd);
    auth_scope_end(&auth);
    if (result != 0) errno = saved_errno != 0 ? saved_errno : EIO;
    return result;
}

int a53_context_init(a53_context *ctx)
{
    if (ctx == NULL) {
        errno = EINVAL;
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->last_status = -1;

    if (locate_mp4_device(ctx) != 0 || initialize_mailbox(ctx) != 0) {
        int saved_errno = errno;
        memset(ctx, 0, sizeof(*ctx));
        ctx->last_status = -1;
        errno = saved_errno;
        return -1;
    }
    ctx->initialized = 1;
    return 0;
}

void a53_context_destroy(a53_context *ctx)
{
    if (ctx != NULL) {
        memset(ctx, 0, sizeof(*ctx));
        ctx->last_status = -1;
    }
}

static int find_valid_read_result(const uint8_t *raw, size_t raw_capacity,
                                  uint32_t request_total, uint32_t request_sequence,
                                  uint64_t address, uint32_t length,
                                  void *destination, int *status_out,
                                  int ctx_debug, uint32_t expected_access,
                                  uint32_t expected_mem_type)
{
    const size_t response_offset = request_total;
    if (response_offset > raw_capacity ||
        raw_capacity - response_offset < sizeof(struct deci5s_cmd_hdr)) {
        errno = EPROTO;
        return -1;
    }

    struct deci5s_cmd_hdr response;
    memcpy(&response, raw + response_offset, sizeof(response));
    if (response.header.magic != DECI5S_MAGIC ||
        response.header.self_size != sizeof(struct deci5s_hdr) ||
        response.sequence_no != request_sequence ||
        response.header.packet_size < sizeof(struct deci5s_cmd_hdr) ||
        response.header.packet_size > raw_capacity - response_offset) {
        errno = EPROTO;
        return -1;
    }

    size_t position = response_offset + sizeof(response);
    size_t end = response_offset + response.header.packet_size;
    for (uint32_t index = 0; index < response.num_commands; ++index) {
        if (position > end || end - position < sizeof(struct sdbgp_command)) {
            errno = EPROTO;
            return -1;
        }
        struct sdbgp_command command;
        memcpy(&command, raw + position, sizeof(command));
        /* self_size equality is NOT required: the proven dump_1360.c parser
         * only bounds-checks total_size and matches the type (the real GET_CONF
         * response command carries self_size = 0x38, which the strict check
         * rejected before the READ result was ever reached). */
        if (ctx_debug) {
            printf("[dbg] walk cmd[%u] at +0x%zx: self=0x%x total=0x%x "
                   "type=0x%08x cmd_no=%u\n", index, position - response_offset,
                   command.self_size, command.total_size, command.type,
                   command.command_no);
        }        if (command.total_size < sizeof(command) ||
            command.total_size > end - position) {
            errno = EPROTO;
            return -1;
        }

        if (command.type == SDBGP_READ_RESPONSE) {
            if (command.command_no != 1 ||
                command.total_size < sizeof(command) + sizeof(struct mem_result)) {
                errno = EPROTO;
                return -1;
            }

            size_t result_end = position + command.total_size;
            for (size_t result_offset = position + sizeof(command);
                 result_offset <= result_end - sizeof(struct mem_result);
                 result_offset += 4) {
                struct mem_result record;
                memcpy(&record, raw + result_offset, sizeof(record));
                if (record.self_size != sizeof(record)) continue;

                uint32_t result_access = record.access_and_type & 0xffU;
                uint32_t result_type = (record.access_and_type >> 8) & 0x00ffffffU;
                *status_out = (int)record.status;
                /* The A53 echoes the requested memory type (verified on
                 * hardware: 0x020100/0x020000/0x020200 all echo exactly).
                 * Accept the requested type plus the set the proven
                 * dump_1360.c parser observed. */
                int type_known = (result_type == expected_mem_type);
                static const uint32_t known_result_types[] = {
                    0x020000u, 0x400000u, 0x430000u
                };
                for (size_t ti = 0;
                     !type_known &&
                     ti < sizeof(known_result_types) / sizeof(known_result_types[0]);
                     ++ti) {
                    if (result_type == known_result_types[ti]) {
                        type_known = 1;
                    }
                }
                if (!type_known ||
                    result_access != expected_access ||
                    record.addr != address || record.requested != length ||
                    record.transferred != length || record.status != 0) {
                    errno = EIO;
                    return -1;
                }

                size_t data_offset = result_offset + record.self_size;
                if (data_offset > result_end ||
                    result_end - data_offset < record.transferred ||
                    record.transferred != length) {
                    errno = EPROTO;
                    return -1;
                }
                memcpy(destination, raw + data_offset, length);
                return 0;
            }
            errno = EPROTO;
            return -1;
        }

        position += command.total_size;
    }
    errno = EPROTO;
    return -1;
}

/*
 * Access-size encoding, mirrored from dump_1360.c (proven on hardware): the
 * low byte of access_and_type is not a read/write flag but an access WIDTH
 * code derived from (address | length). Hardcoding 0x01 produced requests the
 * strict parser could not validate (first probe run: SDBGP status 0xffffffff,
 * EPROTO).
 */
static uint32_t encoded_access_size(uint64_t address, uint32_t length) {
    uint32_t combined = (uint32_t)address | length;
    if (combined & 1u) return 1u;
    if (combined & 2u) return 3u;
    if (combined & 4u) return 4u;
    if (combined & 8u) return 5u;
    return 6u;
}

static void a53_debug_dump(const char *tag, const uint8_t *buf, size_t len) {
    printf("[dbg] %s (%zu bytes):\n", tag, len);
    for (size_t i = 0; i < len; i += 16) {
        printf("  %04zx:", i);
        for (size_t j = 0; j < 16 && i + j < len; ++j) {
            printf(" %02x", buf[i + j]);
        }
        printf("\n");
    }
}

static int read_chunk(a53_context *ctx, uint64_t address, uint32_t length,
                      void *destination)
{
    static const char device_path[] = "/dev/mp4/dump";
    const uint32_t command_part = sizeof(struct sdbgp_read_command) +
                                  sizeof(struct deci5s_mem_arg);
    const uint32_t total = sizeof(struct deci5s_cmd_hdr) +
                           sizeof(struct sdbgp_command) + command_part;
    _Alignas(8) uint8_t packet[COMMAND_BUFFER_SIZE];
    _Alignas(8) uint8_t raw[RESPONSE_BUFFER_SIZE];
    uint64_t buffer = 0;
    uint64_t iommu = 0;
    uint64_t raw_size = 0;
    uint32_t request_sequence = 0;
    uint64_t register_address;
    size_t capture_capacity;
    struct auth_scope auth = { 0, 0 };
    int fd = -1;
    int kq = -1;
    int result = -1;
    int saved_errno = 0;
    uint32_t finish_context[2] = { 8, 0 };

    ctx->last_status = -1;
    if (length == 0 || length > SRAM_CHUNK_SIZE || address + length > A53_SRAM_WINDOW_SIZE) {
        errno = EINVAL;
        return -1;
    }
    capture_capacity = (size_t)total + 0x220U + length;
    if (capture_capacity > sizeof(raw)) {
        errno = EOVERFLOW;
        return -1;
    }

    auth_scope_begin(&auth);
    if (revoke != NULL) (void)revoke(device_path);
    fd = open(device_path, O_RDONLY);
    if (fd < 0) goto cleanup;
    kq = kqueue();
    if (kq < 0) goto cleanup;
    struct kevent change;
    EV_SET(&change, (uintptr_t)fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &change, 1, NULL, 0, NULL) < 0) goto cleanup;

    if (kernel_write32(ctx->state_addr, ~0x10U) != 0 ||
        kernel_write32(ctx->flags_addr, 0x210U) != 0 ||
        kernel_read64(ctx->buffer_slot, &buffer) != 0 || buffer == 0 ||
        kernel_read64(ctx->iommu_slot, &iommu) != 0 ||
        kernel_read64(ctx->size_slot, &raw_size) != 0 ||
        raw_size < capture_capacity || raw_size > UINT32_MAX ||
        kernel_read32(ctx->mp4sc + 0x160, &request_sequence) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    ++request_sequence;

    memset(packet, 0, sizeof(packet));
    struct deci5s_cmd_hdr *outgoing = (struct deci5s_cmd_hdr *)packet;
    outgoing->header.magic = DECI5S_MAGIC;
    outgoing->header.self_size = sizeof(struct deci5s_hdr);
    outgoing->header.packet_size = total;
    outgoing->header.src = DECI5S_SRC_KERNEL;
    outgoing->header.dst = DECI5S_DST_MP4;
    outgoing->header.protocol_id = DECI5S_PROTO_SDBGP;
    outgoing->dcmp = DECI5S_DCMP;
    outgoing->code = total - sizeof(struct deci5s_hdr);
    outgoing->sequence_no = request_sequence;
    outgoing->attr = 1;
    outgoing->num_commands = 2;

    struct sdbgp_command *configuration =
        (struct sdbgp_command *)(packet + sizeof(*outgoing));
    configuration->self_size = sizeof(*configuration);
    configuration->total_size = sizeof(*configuration);
    configuration->type = SDBGP_GET_CONF;

    struct sdbgp_read_command *read_command =
        (struct sdbgp_read_command *)(packet + sizeof(*outgoing) +
                                      sizeof(*configuration));
    read_command->common.self_size = sizeof(*read_command);
    read_command->common.total_size = command_part;
    read_command->common.type = SDBGP_READ;
    read_command->common.command_no = 1;
    read_command->n_args = 1;

    struct deci5s_mem_arg argument;
    argument.self_size = sizeof(argument);
    uint32_t mem_type = (ctx->mem_type_override != 0) ? ctx->mem_type_override
                                                      : MEM_TYPE_PA_TO_EL3;
    argument.access_and_type = (mem_type << 8) |
                               encoded_access_size(address, length);
    ctx->last_mem_type = mem_type;
    argument.addr = address;
    argument.size = length;
    memcpy((uint8_t *)read_command + sizeof(*read_command),
           &argument, sizeof(argument));

    if (kernel_copyin(packet, buffer, total) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    if (add_overflow_u64(ctx->zcn_bar2, 0xf7000, &register_address) ||
        kernel_write32(register_address, (uint32_t)(iommu >> 32)) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf8000, &register_address) ||
        kernel_write32(register_address, (uint32_t)iommu) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf9000, &register_address) ||
        kernel_write32(register_address, (uint32_t)raw_size) != 0 ||
        kernel_write32(ctx->mp4sc + 0x160, request_sequence) != 0 ||
        kernel_write32(ctx->mp4sc + 0x164, MP4_COREDUMP_CMD) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf6000, &register_address) ||
        kernel_write32(register_address, MP4_COREDUMP_CMD) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    struct kevent event;
    struct timespec timeout = { READ_TIMEOUT_SEC, 0 };
    int event_count = kevent(kq, NULL, 0, &event, 1, &timeout);
    if (event_count <= 0) {
        if (event_count == 0) errno = ETIMEDOUT;
        goto cleanup;
    }
    if (kernel_copyout(buffer, raw, capture_capacity) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    result = find_valid_read_result(raw, capture_capacity, total, request_sequence,
                                    address, length, destination, &ctx->last_status,
                                    ctx->trace_walk, encoded_access_size(address, length),
                                    ctx->last_mem_type);
    if (result != 0 && ctx->trace_walk) {
        struct deci5s_cmd_hdr rh;
        memcpy(&rh, raw + total, sizeof(rh));
        printf("[dbg] resp hdr: magic=%s self=0x%x size=0x%x seq=%u ncmd=%u\n",
               rh.header.magic == DECI5S_MAGIC ? "ok" : "BAD",
               rh.header.self_size, rh.header.packet_size,
               rh.sequence_no, rh.num_commands);
    }
    if (result != 0 && ctx->debug) {
        printf("[dbg] read parse failed, last_status=%d\n", ctx->last_status);
        a53_debug_dump("request echo (first 0x50)",
                       raw, total < 0x50 ? total : 0x50);
        size_t response_bytes = capture_capacity - total;
        if (response_bytes > 0x200) response_bytes = 0x200;
        a53_debug_dump("response (first 0x200)", raw + total, response_bytes);
        if (response_bytes > 0x180) {
            size_t cmd1_bytes = response_bytes - 0x180;
            if (cmd1_bytes > 0x100) cmd1_bytes = 0x100;
            a53_debug_dump("response command area (+0x180..)", raw + total + 0x180,
                           cmd1_bytes);
        }
    }

cleanup:
    saved_errno = errno;
    if (fd >= 0 && ioctl(fd, IOCTL_FINISH, finish_context) < 0 && result == 0) {
        result = -1;
        saved_errno = errno;
    }
    if (kq >= 0) close(kq);
    if (fd >= 0) close(fd);
    auth_scope_end(&auth);
    if (result != 0) errno = saved_errno != 0 ? saved_errno : EIO;
    return result;
}

int a53_read(a53_context *ctx, uint32_t address, void *dst, size_t length)
{
    if (ctx == NULL || !ctx->initialized || (dst == NULL && length != 0)) {
        errno = EINVAL;
        return -1;
    }
    if (length == 0) return 0;
    if (length > A53_SRAM_WINDOW_SIZE || address >= A53_SRAM_WINDOW_SIZE ||
        length > A53_SRAM_WINDOW_SIZE - address) {
        errno = ERANGE;
        return -1;
    }

    uint8_t *staging = malloc(length);
    if (staging == NULL) return -1;
    size_t offset = 0;
    ctx->last_status = -1;
    while (offset < length) {
        size_t remaining = length - offset;
        uint32_t chunk = remaining > SRAM_CHUNK_SIZE ? SRAM_CHUNK_SIZE :
                         (uint32_t)remaining;
        if (read_chunk(ctx, (uint64_t)address + offset, chunk, staging + offset) != 0) {
            int saved_errno = errno;
            free(staging);
            errno = saved_errno;
            return -1;
        }
        offset += chunk;
    }
    memcpy(dst, staging, length);
    free(staging);
    return 0;
}

int a53_read_raw(a53_context *ctx, uint32_t address, void *dst, size_t length)
{
    if (ctx == NULL || !ctx->initialized || (dst == NULL && length != 0)) {
        errno = EINVAL;
        return -1;
    }
    if (length == 0) return 0;
    if (length > A53_SRAM_WINDOW_SIZE) {
        errno = ERANGE;
        return -1;
    }

    uint8_t *staging = malloc(length);
    if (staging == NULL) return -1;
    size_t offset = 0;
    ctx->last_status = -1;
    while (offset < length) {
        size_t remaining = length - offset;
        uint32_t chunk = remaining > SRAM_CHUNK_SIZE ? SRAM_CHUNK_SIZE :
                         (uint32_t)remaining;
        if (read_chunk(ctx, (uint64_t)address + offset, chunk, staging + offset) != 0) {
            int saved_errno = errno;
            free(staging);
            errno = saved_errno;
            return -1;
        }
        offset += chunk;
    }
    memcpy(dst, staging, length);
    free(staging);
    return 0;
}

#define SDBGP_GET_MSGBUF       0x01190201u
#define SDBGP_MSGBUF_RESPONSE  0x02190201u
#define MSGBUF_MAX_CAPACITY    0xF0000u

int a53_get_msgbuf(a53_context *ctx, void *dst, size_t max_len, size_t *out_len)
{
    static const char device_path[] = "/dev/mp4/dump";
    const uint32_t total = sizeof(struct deci5s_cmd_hdr) + sizeof(struct sdbgp_command) + 8u;
    uint8_t *raw = NULL;
    uint64_t buffer = 0, iommu = 0, raw_size = 0;
    uint32_t request_sequence = 0;
    uint64_t register_address;
    struct auth_scope auth = { 0, 0 };
    int fd = -1, kq = -1;
    int result = -1;
    int saved_errno = 0;
    uint32_t finish_context[2] = { 8, 0 };

    if (out_len) *out_len = 0;
    ctx->last_status = -1;
    if (dst == NULL || max_len == 0) {
        errno = EINVAL;
        return -1;
    }
    raw = malloc(0x100000u);
    if (raw == NULL) return -1;

    auth_scope_begin(&auth);
    if (revoke != NULL) (void)revoke(device_path);
    fd = open(device_path, O_RDONLY);
    if (fd < 0) goto cleanup;
    kq = kqueue();
    if (kq < 0) goto cleanup;
    struct kevent change;
    EV_SET(&change, (uintptr_t)fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &change, 1, NULL, 0, NULL) < 0) goto cleanup;

    if (kernel_write32(ctx->state_addr, ~0x10U) != 0 ||
        kernel_write32(ctx->flags_addr, 0x210U) != 0 ||
        kernel_read64(ctx->buffer_slot, &buffer) != 0 || buffer == 0 ||
        kernel_read64(ctx->iommu_slot, &iommu) != 0 ||
        kernel_read64(ctx->size_slot, &raw_size) != 0 ||
        raw_size < total || raw_size > UINT32_MAX ||
        kernel_read32(ctx->mp4sc + 0x160, &request_sequence) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    ++request_sequence;

    memset(raw, 0, 0x100);
    struct deci5s_cmd_hdr *outgoing = (struct deci5s_cmd_hdr *)raw;
    outgoing->header.magic = DECI5S_MAGIC;
    outgoing->header.self_size = sizeof(struct deci5s_hdr);
    outgoing->header.packet_size = total;
    outgoing->header.src = DECI5S_SRC_KERNEL;
    outgoing->header.dst = DECI5S_DST_MP4;
    outgoing->header.protocol_id = DECI5S_PROTO_SDBGP;
    outgoing->dcmp = DECI5S_DCMP;
    outgoing->code = total - sizeof(struct deci5s_hdr);
    outgoing->sequence_no = request_sequence;
    outgoing->attr = 1;
    outgoing->num_commands = 1;  /* single command: no GET_CONF preamble,
                                    so no extra log line is emitted */

    struct sdbgp_command *mbcmd = (struct sdbgp_command *)(raw + sizeof(*outgoing));
    mbcmd->self_size = sizeof(*mbcmd);
    mbcmd->total_size = sizeof(*mbcmd) + 8u;
    mbcmd->type = SDBGP_GET_MSGBUF;
    mbcmd->command_no = 1;
    uint32_t args[2] = { 0u, 0u };  /* { 0, core } — both ignored by the A53 */
    memcpy((uint8_t *)mbcmd + sizeof(*mbcmd), args, sizeof(args));

    if (kernel_copyin(raw, buffer, total) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    if (add_overflow_u64(ctx->zcn_bar2, 0xf7000, &register_address) ||
        kernel_write32(register_address, (uint32_t)(iommu >> 32)) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf8000, &register_address) ||
        kernel_write32(register_address, (uint32_t)iommu) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf9000, &register_address) ||
        kernel_write32(register_address, (uint32_t)raw_size) != 0 ||
        kernel_write32(ctx->mp4sc + 0x160, request_sequence) != 0 ||
        kernel_write32(ctx->mp4sc + 0x164, MP4_COREDUMP_CMD) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf6000, &register_address) ||
        kernel_write32(register_address, MP4_COREDUMP_CMD) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    struct kevent event;
    struct timespec timeout = { READ_TIMEOUT_SEC * 3, 0 };
    int event_count = kevent(kq, NULL, 0, &event, 1, &timeout);
    if (event_count <= 0) {
        if (event_count == 0) errno = ETIMEDOUT;
        goto cleanup;
    }
    size_t capture = (size_t)total + 0x220u + MSGBUF_MAX_CAPACITY;
    if (capture > 0x100000u) capture = 0x100000u;
    if (capture > raw_size) capture = (size_t)raw_size;
    if (kernel_copyout(buffer, raw, capture) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    struct deci5s_cmd_hdr response;
    memcpy(&response, raw + total, sizeof(response));
    if (response.header.magic != DECI5S_MAGIC ||
        response.header.self_size != sizeof(struct deci5s_hdr) ||
        response.sequence_no != request_sequence ||
        response.header.packet_size < sizeof(struct deci5s_cmd_hdr) ||
        response.header.packet_size > capture - total) {
        if (ctx->debug) {
            printf("[dbg] exchange raw response (refused/malformed), "
                   "request_total=%zu, capture=%zu:\n", total, capture);
            size_t dump_len = capture - total;
            if (dump_len > 0x100) dump_len = 0x100;
            for (size_t k = 0; k < dump_len; k += 16) {
                printf("[dbg]  +%04zx  ", k);
                for (size_t j = 0; j < 16 && k + j < dump_len; ++j)
                    printf("%02x ", raw[total + k + j]);
                printf("\n");
            }
        }
        errno = EPROTO;
        goto cleanup;
    }

    size_t position = total + sizeof(response);
    size_t end = total + response.header.packet_size;
    int found = 0;
    for (uint32_t index = 0; index < response.num_commands; ++index) {
        if (position > end || end - position < sizeof(struct sdbgp_command)) {
            break;
        }
        struct sdbgp_command command;
        memcpy(&command, raw + position, sizeof(command));
        if (command.total_size < sizeof(command) ||
            command.total_size > end - position) {
            break;
        }
        if (command.type == SDBGP_MSGBUF_RESPONSE) {
            found = 1;
            size_t text_start = position + 0x28u;  /* 0x28-byte response header */
            size_t text_end = position + command.total_size;
            if (text_end <= text_start) break;
            size_t text_len = text_end - text_start;
            /* strip one trailing NUL if present */
            if (text_len > 0 &&
                ((uint8_t *)raw)[text_end - 1] == 0) {
                text_len -= 1;
            }
            if (text_len > max_len) text_len = max_len;
            memcpy(dst, raw + text_start, text_len);
            if (out_len) *out_len = text_len;
            result = (text_len >= 0x68u) ? 0 : 1;  /* 1 = degraded 0x68 stub */
            break;
        }
        position += command.total_size;
    }
    if (!found) errno = EPROTO;

cleanup:
    saved_errno = errno;
    if (fd >= 0 && ioctl(fd, IOCTL_FINISH, finish_context) < 0 && result <= 0) {
        result = -1;
        saved_errno = errno;
    }
    if (kq >= 0) close(kq);
    if (fd >= 0) close(fd);
    auth_scope_end(&auth);
    free(raw);
    if (result < 0) errno = saved_errno != 0 ? saved_errno : EIO;
    return result;
}

#define SDBGP_GET_SYSHUB_TLB   0x01200111u
#define SDBGP_SYSHUB_RESPONSE  0x02120011u
#define SDBGP_ADDR_TRANSLATION 0x01200011u
#define SDBGP_TRANSL_RESPONSE  0x02120011u

/* shared single-command packet helper: mirrors a53_get_msgbuf's transport
 * (no GET_CONF preamble), finds the echo-type response command, and returns
 * pointers into the raw capture for command-specific parsing. */
static int a53_single_cmd_exchange(a53_context *ctx, uint32_t cmd_type,
                                   uint32_t cmd_self_size,
                                   const void *cmd_args, uint32_t args_len,
                                   uint8_t **raw_out, size_t *capture_out,
                                   size_t *cmd_offset_out, size_t *cmd_total_out)
{
    static const char device_path[] = "/dev/mp4/dump";
    const uint32_t total = sizeof(struct deci5s_cmd_hdr) +
                           sizeof(struct sdbgp_command) + args_len;
    uint8_t *raw = NULL;
    uint64_t buffer = 0, iommu = 0, raw_size = 0;
    uint32_t request_sequence = 0;
    uint64_t register_address;
    struct auth_scope auth = { 0, 0 };
    int fd = -1, kq = -1;
    int result = -1;
    int saved_errno = 0;
    uint32_t finish_context[2] = { 8, 0 };

    ctx->last_status = -1;
    raw = malloc(0x100000u);
    if (raw == NULL) return -1;

    auth_scope_begin(&auth);
    if (revoke != NULL) (void)revoke(device_path);
    fd = open(device_path, O_RDONLY);
    if (fd < 0) goto cleanup;
    kq = kqueue();
    if (kq < 0) goto cleanup;
    struct kevent change;
    EV_SET(&change, (uintptr_t)fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &change, 1, NULL, 0, NULL) < 0) goto cleanup;

    if (kernel_write32(ctx->state_addr, ~0x10U) != 0 ||
        kernel_write32(ctx->flags_addr, 0x210U) != 0 ||
        kernel_read64(ctx->buffer_slot, &buffer) != 0 || buffer == 0 ||
        kernel_read64(ctx->iommu_slot, &iommu) != 0 ||
        kernel_read64(ctx->size_slot, &raw_size) != 0 ||
        raw_size < total || raw_size > UINT32_MAX ||
        kernel_read32(ctx->mp4sc + 0x160, &request_sequence) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    ++request_sequence;

    memset(raw, 0, total);
    struct deci5s_cmd_hdr *outgoing = (struct deci5s_cmd_hdr *)raw;
    outgoing->header.magic = DECI5S_MAGIC;
    outgoing->header.self_size = sizeof(struct deci5s_hdr);
    outgoing->header.packet_size = total;
    outgoing->header.src = DECI5S_SRC_KERNEL;
    outgoing->header.dst = DECI5S_DST_MP4;
    outgoing->header.protocol_id = DECI5S_PROTO_SDBGP;
    outgoing->dcmp = DECI5S_DCMP;
    outgoing->code = total - sizeof(struct deci5s_hdr);
    outgoing->sequence_no = request_sequence;
    outgoing->attr = 1;
    outgoing->num_commands = 1;

    struct sdbgp_command *cmd =
        (struct sdbgp_command *)(raw + sizeof(*outgoing));
    /* self_size comes from the caller: the kernel's TLB commands declare
     * self = 0x20 = total with the args inline (mp4_coredump_entry packet
     * layout, bytes-verified); other commands keep the 0x10 core + args. */
    cmd->self_size = cmd_self_size;
    cmd->total_size = sizeof(*cmd) + args_len;
    cmd->type = cmd_type;
    cmd->command_no = 1;
    if (args_len) memcpy((uint8_t *)cmd + sizeof(*cmd), cmd_args, args_len);

    if (kernel_copyin(raw, buffer, total) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    if (add_overflow_u64(ctx->zcn_bar2, 0xf7000, &register_address) ||
        kernel_write32(register_address, (uint32_t)(iommu >> 32)) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf8000, &register_address) ||
        kernel_write32(register_address, (uint32_t)iommu) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf9000, &register_address) ||
        kernel_write32(register_address, (uint32_t)raw_size) != 0 ||
        kernel_write32(ctx->mp4sc + 0x160, request_sequence) != 0 ||
        kernel_write32(ctx->mp4sc + 0x164, MP4_COREDUMP_CMD) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf6000, &register_address) ||
        kernel_write32(register_address, MP4_COREDUMP_CMD) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    struct kevent event;
    struct timespec timeout = { READ_TIMEOUT_SEC * 3, 0 };
    int event_count = kevent(kq, NULL, 0, &event, 1, &timeout);
    if (event_count <= 0) {
        if (event_count == 0) errno = ETIMEDOUT;
        goto cleanup;
    }
    size_t capture = (size_t)total + 0x220u + 0x80000u;
    if (capture > 0x100000u) capture = 0x100000u;
    if (capture > raw_size) capture = (size_t)raw_size;
    if (kernel_copyout(buffer, raw, capture) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    struct deci5s_cmd_hdr response;
    memcpy(&response, raw + total, sizeof(response));

    /* ROBUST LOCATE: the 13.60 response framing differs from our assumed
     * header (the real magic is ASCII "PD5s", the header is 0x44 bytes).
     * Scan the response area for the expected result type u32; the command
     * struct = {self, total, type, cmd_no} 8 bytes before it. */
    {
        const uint32_t want = SDBGP_RESULT_OF(cmd_type);
        for (size_t p = total; p + 12 <= capture; p += 4) {
            uint32_t t;
            memcpy(&t, raw + p + 8, 4);
            if (t != want) continue;
            uint32_t cself = 0, ctotal = 0;
            memcpy(&cself, raw + p, 4);
            memcpy(&ctotal, raw + p + 4, 4);
            if (ctotal < 0x10u || ctotal > capture - p || cself == 0) continue;
            if (ctx->debug)
                printf("[dbg] exchange: scan-located result at +%zx "
                       "(self=0x%x total=0x%x type=0x%08x)\n",
                       p, cself, ctotal, t);
            if (raw_out) *raw_out = raw;
            if (capture_out) *capture_out = capture;
            if (cmd_offset_out) *cmd_offset_out = p;
            if (cmd_total_out) *cmd_total_out = ctotal;
            result = 0;
            goto cleanup;
        }
        if (ctx->debug) {
            printf("[dbg] exchange: scan found no result type 0x%08x in the "
                   "response area — dumping:\n", SDBGP_RESULT_OF(cmd_type));
            size_t dump_len = capture - total;
            if (dump_len > 0x100) dump_len = 0x100;
            for (size_t k = 0; k < dump_len; k += 16) {
                printf("[dbg]  +%04zx  ", k);
                for (size_t j = 0; j < 16 && k + j < dump_len; ++j)
                    printf("%02x ", raw[total + k + j]);
                printf("\n");
            }
        }
        errno = EPROTO;
        goto cleanup;
    }

    /* unreachable: the scan above either locates the result or fails */

cleanup:
    saved_errno = errno;
    if (fd >= 0 && ioctl(fd, IOCTL_FINISH, finish_context) < 0 && result == 0) {
        result = -1;
        saved_errno = errno;
    }
    if (kq >= 0) close(kq);
    if (fd >= 0) close(fd);
    auth_scope_end(&auth);
    if (result != 0) {
        errno = saved_errno != 0 ? saved_errno : EIO;
        free(raw);
    }
    /* on success, raw ownership transfers to the caller */
    return result;
}

int a53_get_syshub_tlb_range(a53_context *ctx, uint32_t start, uint32_t count,
                             void *dst, size_t max_bytes, size_t *out_bytes)
{
    if (out_bytes) *out_bytes = 0;
    if (dst == NULL || max_bytes < 0x20u) {
        errno = EINVAL;
        return -1;
    }
    /* the kernel's coredump packet sends this command as
     *   {self=0x20, total=0x20, type=0x01200111, cmd_no, arg0=start, arg1=count}
     * with the args INLINE as two u64s (bytes verified in
     * mp4_coredump_entry). Our earlier attempt sent self=0x10 with no args
     * and the response came back empty. */
    uint64_t args[2] = { start, count };
    uint8_t *raw = NULL;
    size_t capture = 0, cmd_off = 0, cmd_total = 0;
    int rc = a53_single_cmd_exchange(ctx, SDBGP_GET_SYSHUB_TLB, 0x20u, args,
                                     sizeof(args), &raw, &capture, &cmd_off,
                                     &cmd_total);
    if (rc != 0) return -1;

    /* response command: 24-byte header, then 0x20-byte info records */
    size_t text_start = cmd_off + 0x18u;
    size_t text_end = cmd_off + cmd_total;
    if (text_end <= text_start) {
        errno = EPROTO;
        free(raw);
        return -1;
    }
    size_t avail = text_end - text_start;
    /* records may not be NUL-framed; copy what the command carries */
    if (avail > max_bytes) avail = max_bytes;
    memcpy(dst, raw + text_start, avail);
    if (out_bytes) *out_bytes = avail;
    free(raw);
    return 0;
}

int a53_get_syshub_tlb(a53_context *ctx, void *dst, size_t max_bytes,
                       size_t *out_bytes)
{
    /* the exact kernel mirror: start=1, count=3 */
    return a53_get_syshub_tlb_range(ctx, 1u, 3u, dst, max_bytes, out_bytes);
}

int a53_address_translation(a53_context *ctx, uint64_t va, uint64_t par[4])
{
    uint8_t args[8];
    memcpy(args, &va, sizeof(va));
    uint8_t *raw = NULL;
    size_t capture = 0, cmd_off = 0, cmd_total = 0;
    int rc = a53_single_cmd_exchange(ctx, SDBGP_ADDR_TRANSLATION,
                                     sizeof(struct sdbgp_command), args, 8,
                                     &raw, &capture, &cmd_off, &cmd_total);
    if (rc != 0) return -1;

    if (cmd_total < 0x40u) {
        errno = EPROTO;
        free(raw);
        return -1;
    }
    if (par != NULL) {
        memcpy(&par[0], raw + cmd_off + 0x20u, sizeof(uint64_t) * 4);
    }
    free(raw);
    return 0;
}

/*
 * Generic exchange returning the FULL raw response area. The 13.60 buffer
 * carries multiple result blocks with the "PD5s" framing — the caller walks
 * them. The internal scan-locate still validates that the expected result
 * type exists (rc == 0) before the copy.
 */
int a53_exchange_raw(a53_context *ctx, uint32_t cmd_type, uint32_t cmd_self_size,
                     const void *cmd_args, uint32_t args_len,
                     void *dst, size_t max_bytes, size_t *out_bytes)
{
    if (out_bytes) *out_bytes = 0;
    if (dst == NULL || max_bytes == 0) { errno = EINVAL; return -1; }
    uint8_t *raw = NULL;
    size_t capture = 0, cmd_off = 0, cmd_total = 0;
    int rc = a53_single_cmd_exchange(ctx, cmd_type, cmd_self_size,
                                     cmd_args, args_len, &raw, &capture,
                                     &cmd_off, &cmd_total);
    if (rc != 0) return -1;
    size_t area = capture - cmd_off;
    if (area > max_bytes) area = max_bytes;
    memcpy(dst, raw + cmd_off, area);
    if (out_bytes) *out_bytes = area;
    free(raw);
    return 0;
}

/*
 * GET_REG (0x01050020, 1.00 spec table VA 0x01151d0, handler 0x10d264).
 * Request args (offsets relative to the args area, from the 1.00 handler):
 *   +0x00 8 B reserved (handler ignores; sent zero)
 *   +0x08 u32 echoed to response +0x18, +0x0c u32 echoed to +0x1c
 *   +0x10 u32 count
 *   +0x18 u32 ids[count]   (the array: x26 = cmd start + 0x28)
 * Response per id: 0x18-byte record {u32 0x10, u32 id, u64 0x800000000,
 * u64 value} — mp4_debug_status_get_reg maps ids 0x00..0x1e to ctx+0x10+id*8,
 * 0x1f->+0x108, 0x21->+0x128, 0x1001/02/0a->+0x130/138/140,
 * 0xc010/b/c->+0x148/150/158, default -> -1.
 * self_size mirrors the bytes-verified syshub convention: the full
 * command size (0x10 core + args).
 */
int a53_get_reg_slots(a53_context *ctx, const uint32_t *ids, uint32_t count,
                      void *dst, size_t max_bytes, size_t *out_bytes)
{
    return a53_get_reg_slots_ex(ctx, ids, count, 0u, 0u, 0u,
                                dst, max_bytes, out_bytes);
}

/*
 * Extended variant: id_tag (OR-ed into every id — the A53's own inventory
 * lists ids as 0xff0100xx), echo_a/echo_b = the two u32 fields the handler
 * echoes back (semantics unknown; the CPU/core selector candidates).
 */
int a53_get_reg_slots_ex(a53_context *ctx, const uint32_t *ids, uint32_t count,
                         uint32_t id_tag, uint32_t echo_a, uint32_t echo_b,
                         void *dst, size_t max_bytes, size_t *out_bytes)
{
    if (out_bytes) *out_bytes = 0;
    if (ids == NULL || count == 0 || count > 0x100u || dst == NULL) {
        errno = EINVAL;
        return -1;
    }
    uint32_t args_len = 0x18u + count * 4u;
    uint8_t *args = malloc(args_len);
    if (args == NULL) return -1;
    memset(args, 0, args_len);
    memcpy(args + 0x08, &echo_a, 4);
    memcpy(args + 0x0c, &echo_b, 4);
    memcpy(args + 0x10, &count, 4);
    for (uint32_t k = 0; k < count; ++k) {
        uint32_t tagged = ids[k] | id_tag;
        memcpy(args + 0x18 + k * 4u, &tagged, 4);
    }

    uint8_t *raw = NULL;
    size_t capture = 0, cmd_off = 0, cmd_total = 0;
    int rc = a53_single_cmd_exchange(ctx, 0x01050020u, 0x10u + args_len,
                                     args, args_len, &raw, &capture, &cmd_off,
                                     &cmd_total);
    free(args);
    if (rc != 0) return -1;

    /* dump the response command region on debug — a short reply here is an
     * error record we must SEE before interpreting anything */
    if (ctx->debug) {
        printf("[dbg] GET_REG response: cmd_off=%zu cmd_total=%zu\n",
               cmd_off, cmd_total);
        size_t dump_len = cmd_total;
        if (dump_len > 0x100) dump_len = 0x100;
        for (size_t k = 0; k < dump_len; k += 16) {
            printf("[dbg]  +%04zx  ", k);
            for (size_t j = 0; j < 16 && k + j < dump_len; ++j)
                printf("%02x ", raw[cmd_off + k + j]);
            printf("\n");
        }
    }

    /* response command: 24-byte header, then 0x18-byte records. A reply
     * shorter than the record header = an error record — pass what exists
     * to the caller (out_bytes reports the truth) instead of failing here. */
    size_t text_start = cmd_off + 0x18u;
    size_t text_end = cmd_off + cmd_total;
    size_t avail = (text_end > text_start) ? (text_end - text_start) : 0;
    if (avail > max_bytes) avail = max_bytes;
    if (avail) memcpy(dst, raw + text_start, avail);
    if (out_bytes) *out_bytes = avail;
    free(raw);
    return 0;
}

/*
 * Write-path constants. The command value comes from the context (evidence
 * gated); the result opcode follows the observed kernel pattern
 * (result type = request type with the top byte 0x01 -> 0x02), e.g.
 * request 0x01040031 -> result 0x02040031. This is a layout inference shared
 * with the read pair (0x01040021/0x02040021), not a proven contract.
 */
/* SDBGP_RESULT_OF defined at the top of this file */

static int find_valid_write_result(const uint8_t *raw, size_t raw_capacity,
                                   uint32_t request_total,
                                   uint32_t request_sequence,
                                   uint32_t write_command_no,
                                   uint64_t address, uint32_t length,
                                   int *status_out, int ctx_debug)
{
    const uint32_t expected_type = SDBGP_RESULT_OF(write_command_no);
    const size_t response_offset = request_total;
    if (response_offset > raw_capacity ||
        raw_capacity - response_offset < sizeof(struct deci5s_cmd_hdr)) {
        errno = EPROTO;
        return -1;
    }

    /* Raw response dump on debug: shows the refusal bytes for EVERY
     * downstream failure (EPROTO/EIO) without a second transport run. */
    if (ctx_debug) {
        size_t dump_len = raw_capacity - response_offset;
        if (dump_len > 0x100) dump_len = 0x100;
        printf("[dbg] write raw response @+%zu (%zu bytes):\n",
               response_offset, dump_len);
        for (size_t k = 0; k < dump_len; k += 16) {
            printf("[dbg]  +%04zx  ", k);
            for (size_t j = 0; j < 16 && k + j < dump_len; ++j)
                printf("%02x ", raw[response_offset + k + j]);
            printf("\n");
        }
    }

    struct deci5s_cmd_hdr response;
    memcpy(&response, raw + response_offset, sizeof(response));
    if (response.header.magic != DECI5S_MAGIC ||
        response.header.self_size != sizeof(struct deci5s_hdr) ||
        response.sequence_no != request_sequence ||
        response.header.packet_size < sizeof(struct deci5s_cmd_hdr) ||
        response.header.packet_size > raw_capacity - response_offset) {
        errno = EPROTO;
        return -1;
    }

    size_t position = response_offset + sizeof(response);
    size_t end = response_offset + response.header.packet_size;
    for (uint32_t index = 0; index < response.num_commands; ++index) {
        if (position > end || end - position < sizeof(struct sdbgp_command)) {
            errno = EPROTO;
            return -1;
        }
        struct sdbgp_command command;
        memcpy(&command, raw + position, sizeof(command));
        /* self_size equality is NOT required (see find_valid_read_result). */
        if (command.total_size < sizeof(command) ||
            command.total_size > end - position) {
            errno = EPROTO;
            return -1;
        }

        if (command.type == expected_type) {
            if (command.command_no != 1) {
                errno = EPROTO;
                return -1;
            }
            size_t result_end = position + command.total_size;
            for (size_t result_offset = position + sizeof(command);
                 result_offset <= result_end - sizeof(struct mem_result);
                 result_offset += 4) {
                struct mem_result record;
                memcpy(&record, raw + result_offset, sizeof(record));
                if (record.self_size != sizeof(record)) continue;

                *status_out = (int)record.status;
                if (record.addr != address || record.requested != length ||
                    record.status != 0) {
                    errno = EIO;
                    return -1;
                }
                /* transferred semantics for writes are not established; the
                 * hardware returned status=0 with an unexpected transferred
                 * value on the first probe — accept anything and let the
                 * closed-loop read-back decide the verdict. */
                if (ctx_debug) {
                    printf("[dbg] write result: transferred=%llu\n",
                           (unsigned long long)record.transferred);
                }
                return 0;
            }
            errno = EPROTO;
            return -1;
        }

        position += command.total_size;
    }
    errno = EPROTO;
    return -1;
}

static int write_chunk(a53_context *ctx, uint64_t address, uint32_t length,
                       const void *source)
{
    static const char device_path[] = "/dev/mp4/dump";
    const uint32_t command_part = sizeof(struct sdbgp_read_command) +
                                  sizeof(struct deci5s_mem_arg) + length;
    const uint32_t total = sizeof(struct deci5s_cmd_hdr) +
                           sizeof(struct sdbgp_command) + command_part;
    _Alignas(8) uint8_t packet[0x1400];
    _Alignas(8) uint8_t raw[RESPONSE_BUFFER_SIZE];
    uint64_t buffer = 0;
    uint64_t iommu = 0;
    uint64_t raw_size = 0;
    uint32_t request_sequence = 0;
    uint64_t register_address;
    size_t capture_capacity;
    struct auth_scope auth = { 0, 0 };
    int fd = -1;
    int kq = -1;
    int result = -1;
    int saved_errno = 0;
    uint32_t finish_context[2] = { 8, 0 };

    ctx->last_status = -1;
    if (length == 0 || length > SRAM_CHUNK_SIZE || total > sizeof(packet)) {
        errno = EINVAL;
        return -1;
    }
    capture_capacity = (size_t)total + 0x220U;
    if (capture_capacity > sizeof(raw)) {
        errno = EOVERFLOW;
        return -1;
    }

    auth_scope_begin(&auth);
    if (revoke != NULL) (void)revoke(device_path);
    fd = open(device_path, O_RDONLY);
    if (fd < 0) goto cleanup;
    kq = kqueue();
    if (kq < 0) goto cleanup;
    struct kevent change;
    EV_SET(&change, (uintptr_t)fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &change, 1, NULL, 0, NULL) < 0) goto cleanup;

    if (kernel_write32(ctx->state_addr, ~0x10U) != 0 ||
        kernel_write32(ctx->flags_addr, 0x210U) != 0 ||
        kernel_read64(ctx->buffer_slot, &buffer) != 0 || buffer == 0 ||
        kernel_read64(ctx->iommu_slot, &iommu) != 0 ||
        kernel_read64(ctx->size_slot, &raw_size) != 0 ||
        raw_size < capture_capacity || raw_size > UINT32_MAX ||
        kernel_read32(ctx->mp4sc + 0x160, &request_sequence) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    ++request_sequence;

    memset(packet, 0, sizeof(packet));
    struct deci5s_cmd_hdr *outgoing = (struct deci5s_cmd_hdr *)packet;
    outgoing->header.magic = DECI5S_MAGIC;
    outgoing->header.self_size = sizeof(struct deci5s_hdr);
    outgoing->header.packet_size = total;
    outgoing->header.src = DECI5S_SRC_KERNEL;
    outgoing->header.dst = DECI5S_DST_MP4;
    outgoing->header.protocol_id = DECI5S_PROTO_SDBGP;
    outgoing->dcmp = DECI5S_DCMP;
    outgoing->code = total - sizeof(struct deci5s_hdr);
    outgoing->sequence_no = request_sequence;
    outgoing->attr = 1;
    outgoing->num_commands = 2;

    struct sdbgp_command *configuration =
        (struct sdbgp_command *)(packet + sizeof(*outgoing));
    configuration->self_size = sizeof(*configuration);
    configuration->total_size = sizeof(*configuration);
    configuration->type = SDBGP_GET_CONF;

    struct sdbgp_read_command *write_command =
        (struct sdbgp_read_command *)(packet + sizeof(*outgoing) +
                                      sizeof(*configuration));
    write_command->common.self_size = sizeof(*write_command);
    write_command->common.total_size = command_part;
    write_command->common.type = ctx->write_command_no;
    write_command->common.command_no = 1;
    write_command->n_args = 1;

    struct deci5s_mem_arg argument;
    argument.self_size = sizeof(argument);
    argument.access_and_type = ctx->write_access_and_type;
    argument.addr = address;
    argument.size = length;
    memcpy((uint8_t *)write_command + sizeof(*write_command),
           &argument, sizeof(argument));
    memcpy((uint8_t *)write_command + sizeof(*write_command) + sizeof(argument),
           source, length);

    if (kernel_copyin(packet, buffer, total) != 0) {
        errno = EFAULT;
        goto cleanup;
    }
    if (add_overflow_u64(ctx->zcn_bar2, 0xf7000, &register_address) ||
        kernel_write32(register_address, (uint32_t)(iommu >> 32)) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf8000, &register_address) ||
        kernel_write32(register_address, (uint32_t)iommu) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf9000, &register_address) ||
        kernel_write32(register_address, (uint32_t)raw_size) != 0 ||
        kernel_write32(ctx->mp4sc + 0x160, request_sequence) != 0 ||
        kernel_write32(ctx->mp4sc + 0x164, MP4_COREDUMP_CMD) != 0 ||
        add_overflow_u64(ctx->zcn_bar2, 0xf6000, &register_address) ||
        kernel_write32(register_address, MP4_COREDUMP_CMD) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    struct kevent event;
    struct timespec timeout = { READ_TIMEOUT_SEC, 0 };
    int event_count = kevent(kq, NULL, 0, &event, 1, &timeout);
    if (event_count <= 0) {
        if (event_count == 0) errno = ETIMEDOUT;
        goto cleanup;
    }
    if (kernel_copyout(buffer, raw, capture_capacity) != 0) {
        errno = EFAULT;
        goto cleanup;
    }

    result = find_valid_write_result(raw, capture_capacity, total,
                                     request_sequence, ctx->write_command_no,
                                     address, length, &ctx->last_status,
                                     ctx->trace_walk);

cleanup:
    saved_errno = errno;
    if (fd >= 0 && ioctl(fd, IOCTL_FINISH, finish_context) < 0 && result == 0) {
        result = -1;
        saved_errno = errno;
    }
    if (kq >= 0) close(kq);
    if (fd >= 0) close(fd);
    auth_scope_end(&auth);
    if (result != 0) errno = saved_errno != 0 ? saved_errno : EIO;
    return result;
}

int a53_write(a53_context *ctx, uint32_t address, const void *src, size_t length)
{
    if (ctx == NULL || !ctx->initialized || (src == NULL && length != 0)) {
        errno = EINVAL;
        return -1;
    }
    if (ctx->write_command_no == 0 || ctx->write_access_and_type == 0) {
        /* capability not configured from verified evidence */
        errno = ENOTSUP;
        return -1;
    }
    if (length == 0) return 0;
    if (length > A53_SRAM_WINDOW_SIZE) {
        errno = ERANGE;
        return -1;
    }

    size_t offset = 0;
    ctx->last_status = -1;
    while (offset < length) {
        size_t remaining = length - offset;
        uint32_t chunk = remaining > SRAM_CHUNK_SIZE ? SRAM_CHUNK_SIZE :
                         (uint32_t)remaining;
        if (write_chunk(ctx, (uint64_t)address + offset, chunk,
                        (const uint8_t *)src + offset) != 0) {
            return -1;
        }
        offset += chunk;
    }
    return 0;
}

#define A53_WRITE_PROBE_PATTERN { 0xa5a50101u, 0x5a5aa1a2u, \
                                  0x13572468u, 0xcafef00du }

int a53_write_probe(a53_context *ctx, uint32_t address, int *out_verified)
{
    static const uint32_t pattern[4] = A53_WRITE_PROBE_PATTERN;
    uint8_t snapshot[16];
    uint8_t readback[16];
    int verified = 0;
    int result;

    if (out_verified != NULL) *out_verified = 0;
    if (ctx == NULL || !ctx->initialized || address > A53_SRAM_WINDOW_SIZE ||
        address + sizeof(pattern) > A53_SRAM_WINDOW_SIZE) {
        errno = EINVAL;
        return -1;
    }
    if (ctx->write_command_no == 0 || ctx->write_access_and_type == 0) {
        errno = ENOTSUP;
        return -1;
    }

    if (a53_read(ctx, address, snapshot, sizeof(snapshot)) != 0) {
        return -1; /* EFAULT: transport failed before the experiment */
    }

    result = a53_write(ctx, address, pattern, sizeof(pattern));
    if (result != 0) {
        int saved_errno = errno;
        (void)a53_read(ctx, address, readback, sizeof(readback));
        if (memcmp(readback, snapshot, sizeof(snapshot)) != 0) {
            /* best-effort restore, never hides the probe verdict */
            (void)a53_write(ctx, address, snapshot, sizeof(snapshot));
        }
        errno = saved_errno;
        return -1;
    }

    if (a53_read(ctx, address, readback, sizeof(readback)) != 0) {
        int saved_errno = errno;
        (void)a53_write(ctx, address, snapshot, sizeof(snapshot));
        errno = saved_errno;
        errno = EFAULT;
        return -1;
    }

    if (memcmp(readback, pattern, sizeof(pattern)) == 0) {
        verified = 1;
    }

    /* restore original content regardless of the verdict */
    if (a53_write(ctx, address, snapshot, sizeof(snapshot)) != 0) {
        errno = EIO;
        return -1;
    }

    if (!verified) {
        errno = EIO;
        return -1;
    }
    if (out_verified != NULL) *out_verified = 1;
    return 0;
}
