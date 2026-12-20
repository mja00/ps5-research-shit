#ifndef A53_DUMP_STREAM_H
#define A53_DUMP_STREAM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Copy bytes from an already-published /dev/mp4/dump stream to an output fd.
 * This only consumes the kernel's existing coredump stream: it does not start
 * a dump, send SDBGP commands, select an A53 address, or change credentials.
 *
 * `max_bytes` is a mandatory output bound. On success, `bytes_copied` receives
 * the number of bytes copied; an empty stream is reported as EIO.
 * Returns 0 on success, -1 with errno set on failure.
 */
int a53_dump_copy_stream(int input_fd, int output_fd, uint64_t max_bytes,
                         uint64_t *bytes_copied);

#ifdef __cplusplus
}
#endif

#endif
