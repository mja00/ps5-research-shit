// PS5 14.00 kernel dumper — streams kernel .text/.data to a PC listener.
// Uses the SDK payload_args kernel R/W (kernel_copyout), which returns EFAULT
// on unmapped VA instead of panicking (unlike /dev/dmem via FTP).
#include <ps5/kernel.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

#define PC_IP   "192.168.48.64"   // our desktop (host.py host)
#define PC_PORT 9099
#define CHUNK   0x10000           // 64 KB
#define SPAN    0x2000000         // 32 MB from TEXT_BASE (covers text+rodata+data)

static int send_all(int s, const void *p, size_t n) {
  const char *b = p; size_t off = 0;
  while (off < n) { ssize_t k = write(s, b + off, n - off); if (k <= 0) return -1; off += k; }
  return 0;
}

int main(void) {
  intptr_t text = KERNEL_ADDRESS_TEXT_BASE;   // slid runtime base
  uint32_t fw   = kernel_get_fw_version();

  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return 1;
  struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET; sa.sin_port = htons(PC_PORT);
  inet_pton(AF_INET, PC_IP, &sa.sin_addr);
  if (connect(s, (struct sockaddr*)&sa, sizeof(sa)) < 0) { close(s); return 2; }

  // header: magic, fw, slid text base, span — so the PC knows the load address
  struct { char magic[8]; uint32_t fw; uint32_t pad; uint64_t text_base; uint64_t span; } hdr;
  memcpy(hdr.magic, "PS5KDUMP", 8);
  hdr.fw = fw; hdr.pad = 0; hdr.text_base = (uint64_t)text; hdr.span = SPAN;
  if (send_all(s, &hdr, sizeof(hdr)) < 0) { close(s); return 3; }

  char buf[CHUNK];
  int fail_run = 0;
  for (size_t off = 0; off < SPAN; off += CHUNK) {
    if (kernel_copyout(text + off, buf, CHUNK) != 0) {
      memset(buf, 0, CHUNK);   // unmapped -> zeros, keep offsets aligned
      if (++fail_run > 64) break;   // 4 MB of solid unmapped = past the image, stop
    } else {
      fail_run = 0;
    }
    if (send_all(s, buf, CHUNK) < 0) break;
  }
  close(s);
  return 0;
}
