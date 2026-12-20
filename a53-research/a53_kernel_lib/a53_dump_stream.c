#include "a53_dump_stream.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

#define A53_DUMP_IO_CHUNK 0x4000u

static int write_all(int fd, const uint8_t *buffer, size_t length,
                     size_t *written_out)
{
    size_t offset = 0;

    if (written_out != NULL) *written_out = 0;

    while (offset < length) {
        ssize_t count = write(fd, buffer + offset, length - offset);
        if (count < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (count == 0) {
            errno = EIO;
            return -1;
        }
        offset += (size_t)count;
        if (written_out != NULL) *written_out = offset;
    }
    return 0;
}

int a53_dump_copy_stream(int input_fd, int output_fd, uint64_t max_bytes,
                         uint64_t *bytes_copied)
{
    uint8_t buffer[A53_DUMP_IO_CHUNK];
    uint8_t probe;
    uint64_t total = 0;

    if (bytes_copied != NULL) *bytes_copied = 0;
    if (input_fd < 0 || output_fd < 0 || input_fd == output_fd || max_bytes == 0) {
        errno = EINVAL;
        return -1;
    }

    for (;;) {
        size_t wanted;
        ssize_t count;

        if (total == max_bytes) {
            do {
                count = read(input_fd, &probe, 1);
            } while (count < 0 && errno == EINTR);
            if (count < 0) {
                if (bytes_copied != NULL) *bytes_copied = total;
                return -1;
            }
            if (count > 0) {
                errno = EFBIG;
                if (bytes_copied != NULL) *bytes_copied = total;
                return -1;
            }
            break;
        }

        uint64_t remaining = max_bytes - total;
        wanted = remaining < sizeof(buffer) ? (size_t)remaining : sizeof(buffer);
        do {
            count = read(input_fd, buffer, wanted);
        } while (count < 0 && errno == EINTR);

        if (count < 0) {
            if (bytes_copied != NULL) *bytes_copied = total;
            return -1;
        }
        if (count == 0) break;
        size_t written = 0;
        if (write_all(output_fd, buffer, (size_t)count, &written) != 0) {
            total += (uint64_t)written;
            if (bytes_copied != NULL) *bytes_copied = total;
            return -1;
        }
        total += (uint64_t)count;
    }

    if (total == 0) {
        /* Treat an unexpectedly empty coredump stream as an I/O failure. */
        errno = EIO;
        return -1;
    }
    if (bytes_copied != NULL) *bytes_copied = total;
    return 0;
}
