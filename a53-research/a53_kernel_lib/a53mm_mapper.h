#ifndef A53MM_MAPPER_H
#define A53MM_MAPPER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Device and ioctl observed in the 13.60 kernel image. */
#define A53MM_DEVICE_PATH "/dev/a53mm"
#define A53MM_IOCTL_GIVE_DIRECT_MEM_TO_MAPPER 0xC030AC02UL
#define A53MM_MAPPER_ALIGNMENT 0x200000ULL

/*
 * The kernel ioctl copies six 64-bit slots. The first five are passed to
 * a53mm_give_direct_mem_to_mapper(); the sixth is a user pointer where the
 * kernel copies an 8-byte mapped offset. The meanings of slots 0..4 are not
 * fully recoverable from this ELF, so this ABI type intentionally leaves them
 * opaque. This ioctl shares/maps host-owned memory for the A53 mapper; it does
 * not read or write arbitrary A53 addresses.
 */
typedef struct a53mm_give_dmem_ioctl {
    uint64_t slot[5];
    uint64_t result_user_pointer;
} a53mm_give_dmem_ioctl;

/*
 * Calls only ioctl 0xC030AC02. The kernel-observed checks are applied before
 * the call: slot[0] must be nonnegative, slot[1] < 0x5000000000, slot[2] and
 * slot[3] must be 2 MiB aligned, and slot[4] must be 0 or 1. A zero slot[3]
 * is accepted by the kernel and treated as a 2 MiB mapping size.
 *
 * On success, *mapped_offset receives the 64-bit value copied out by the
 * kernel. This is a mapper offset, not an A53 memory-read result. Returns 0
 * on success; returns -1 and sets errno on validation or ioctl failure.
 * `fd` must refer to `/dev/a53mm`, opened by the caller with the required
 * permissions.
 */
int a53mm_give_direct_mem_to_mapper(int fd, const uint64_t slots[5],
                                   uint64_t *mapped_offset);

#ifdef __cplusplus
}
#endif

#endif
