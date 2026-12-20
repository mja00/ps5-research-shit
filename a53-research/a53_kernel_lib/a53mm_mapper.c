#include "a53mm_mapper.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

_Static_assert(sizeof(a53mm_give_dmem_ioctl) == 0x30,
               "A53MM ioctl argument must be six 64-bit slots");
_Static_assert(offsetof(a53mm_give_dmem_ioctl, result_user_pointer) == 0x28,
               "A53MM ioctl result pointer must occupy slot 5");
_Static_assert(sizeof(uintptr_t) <= sizeof(uint64_t),
               "A53MM ioctl ABI assumes pointers fit in 64 bits");

int a53mm_give_direct_mem_to_mapper(int fd, const uint64_t slots[5],
                                   uint64_t *mapped_offset)
{
    a53mm_give_dmem_ioctl request;

    if (fd < 0 || slots == NULL || mapped_offset == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (slots[0] > INT64_MAX || slots[1] > INT64_MAX ||
        slots[1] >= 0x5000000000ULL ||
        (slots[2] & (A53MM_MAPPER_ALIGNMENT - 1)) != 0 ||
        (slots[3] & (A53MM_MAPPER_ALIGNMENT - 1)) != 0 || slots[4] >= 2) {
        errno = EINVAL;
        return -1;
    }

    request.slot[0] = slots[0];
    request.slot[1] = slots[1];
    request.slot[2] = slots[2];
    request.slot[3] = slots[3];
    request.slot[4] = slots[4];
    request.result_user_pointer = (uint64_t)(uintptr_t)mapped_offset;
    *mapped_offset = 0;

    if (ioctl(fd, A53MM_IOCTL_GIVE_DIRECT_MEM_TO_MAPPER, &request) < 0) {
        /* The kernel may copy the offset out before a later submission fails. */
        *mapped_offset = 0;
        return -1;
    }
    return 0;
}
