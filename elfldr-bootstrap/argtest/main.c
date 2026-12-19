/* payload_args kernel-R/W validation payload.
 * Reads kernel security_flags via the SDK's rwpipe/rwpair (provided in
 * payload_args by our probe731). Returns the value through payloadout.
 * Success = probe731 reads 0x17 (our jailbreak's security_flags).
 */
#include <ps5/kernel.h>
#include <ps5/payload.h>
#include <stdint.h>

int
main(void) {
  uint32_t sec = 0;
  if (kernel_get_secflags(&sec)) {
    return -1;        /* kernel R/W failed */
  }
  return (int)sec;    /* expect 0x17 */
}
