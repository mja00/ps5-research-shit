// PS5 14.00 kernel .data dumper — page-sized (4KB) chunks, streams to PC.
// v2: starts at DATA_BASE (readable runtime state), avoids .text (XOM/pipe panic),
// uses 0x1000 chunks to stay within the kernel pipe buffer.
#include <ps5/kernel.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>

#define PC_IP   "192.168.48.64"
#define PC_PORT 9099
#define CHUNK   0x1000            // page-sized, pipe-safe
#define SPAN    0x3200000         // 50 MB of .data/.bss from DATA_BASE (covers idt/tss/gdt/pcpu @ 0x2f0xxxx)

static int send_all(int s, const void *p, size_t n) {
  const char *b = p; size_t off = 0;
  while (off < n) { ssize_t k = write(s, b + off, n - off); if (k <= 0) return -1; off += k; }
  return 0;
}

int main(void) {
  intptr_t data = KERNEL_ADDRESS_DATA_BASE;   // slid, readable runtime data
  intptr_t text = KERNEL_ADDRESS_TEXT_BASE;
  uint32_t fw   = kernel_get_fw_version();

  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return 1;
  struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET; sa.sin_port = htons(PC_PORT);
  inet_pton(AF_INET, PC_IP, &sa.sin_addr);
  if (connect(s, (struct sockaddr*)&sa, sizeof(sa)) < 0) { close(s); return 2; }

  struct { char magic[8]; uint32_t fw; uint32_t pad; uint64_t base; uint64_t text; uint64_t span; } hdr;
  memcpy(hdr.magic, "PS5KDAT2", 8);
  hdr.fw = fw; hdr.pad = 0; hdr.base = (uint64_t)data; hdr.text = (uint64_t)text; hdr.span = SPAN;
  if (send_all(s, &hdr, sizeof(hdr)) < 0) { close(s); return 3; }

  char buf[CHUNK];
  int fail_run = 0;
  for (size_t off = 0; off < SPAN; off += CHUNK) {
    if (kernel_copyout(data + off, buf, CHUNK) != 0) {
      memset(buf, 0, CHUNK);
      if (++fail_run > 256) break;   // 1 MB solid unmapped -> stop
    } else {
      fail_run = 0;
    }
    if (send_all(s, buf, CHUNK) < 0) break;
  }
  close(s);
  return 0;
}
