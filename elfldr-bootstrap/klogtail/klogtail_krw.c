// klogtail_krw (Option B / fallback) - PS5 14.00 kernel-log streamer via kernel R/W.
//
// Use this ONLY if Option A (klogtail.c, sysctl kern.msgbuf) reports a nonzero
// first_sysctl_rc (node gated/absent). This reads the struct msgbuf directly
// out of kdata with kernel_copyout -- the SAME proven-safe primitive kdump.c
// uses (reads kdata VAs, never .text / XOM / /dev/dmem, so no pipe/dmem panic).
//
// No static msgbufp offset required: it SCANS kdata for the struct msgbuf
// signature (msg_magic == 0x063061). struct msgbuf (FreeBSD LP64):
//   +0x00 char*  msg_ptr      (kernel VA of the ring buffer)
//   +0x08 u32    msg_magic == 0x063061
//   +0x0c u32    msg_size     (ring size, power-of-2-ish, <= 0x100000)
//   +0x10 u32    msg_wseq     (write seq; wpos = wseq % msg_size)
//   +0x14 u32    msg_rseq
//
// Each poll it copies out the whole ring + wpos and ships it. During the short
// boot->kstuff->panic window the ring almost never wraps, so ring[0..wpos] is
// already linear oldest->newest text (recv_klog.py trims at wpos; see caveat).
//
// Protocol to PC (recv_klog.py --krw):
//   header once: "PS5KLOGK"(8) u32 fw  u64 msgbuf_struct_va
//   frames:      u32 wpos ; u32 size ; size bytes (ring image)
//
// Build:  make klogtail_krw.elf      Run: recv_klog.py --krw ; send elf to :9021.

#include <ps5/kernel.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

#define PC_IP     "192.168.48.64"   // <-- set to your PC
#define PC_PORT   9098
#define SCAN_SPAN 0x1800000         // 24 MiB of kdata (same span kdump scans)
#define CHUNK     0x1000
#define MSG_MAGIC 0x00063061u
#define MAX_RING  0x100000          // 1 MiB ceiling for the ring copyout
#define POLL_US   20000

static int send_all(int s, const void *p, size_t n) {
  const char *b = p; size_t off = 0;
  while (off < n) { ssize_t k = write(s, b + off, n - off); if (k <= 0) return -1; off += k; }
  return 0;
}

// Find struct msgbuf in kdata by its magic + sane neighbours. Returns kVA or 0.
static intptr_t find_msgbuf(void) {
  intptr_t base = KERNEL_ADDRESS_DATA_BASE;
  unsigned char page[CHUNK];
  for (size_t off = 0; off < SCAN_SPAN; off += CHUNK) {
    if (kernel_copyout(base + off, page, CHUNK) != 0) continue;   // tolerate unmapped
    // magic sits at struct+0x08, so a candidate struct starts 8 bytes earlier.
    for (size_t i = 0; i + 0x10 <= CHUNK; i += 8) {
      uint32_t magic = *(uint32_t*)(page + i);
      if (magic != MSG_MAGIC) continue;
      intptr_t sva = base + off + i - 0x08;    // struct base
      uint64_t ptr; uint32_t size;
      if (kernel_copyout(sva + 0x00, &ptr,  8) != 0) continue;
      if (kernel_copyout(sva + 0x0c, &size, 4) != 0) continue;
      if ((ptr >> 40) != 0xffffffu) continue;             // ring must be a kernel VA
      if (size < 0x1000 || size > MAX_RING) continue;      // sane ring size
      return sva;
    }
  }
  return 0;
}

int main(void) {
  uint32_t fw = kernel_get_fw_version();
  intptr_t sva = find_msgbuf();
  if (!sva) return 20;                 // no msgbuf found -> report via exit code

  uint64_t ptr = 0; uint32_t size = 0;
  if (kernel_copyout(sva + 0x00, &ptr,  8) != 0) return 21;
  if (kernel_copyout(sva + 0x0c, &size, 4) != 0) return 22;
  if (size > MAX_RING) size = MAX_RING;

  char *ring = (char*)malloc(size);
  char *prev = (char*)malloc(size);
  if (!ring || !prev) return 10;
  uint32_t prev_wpos = 0xffffffffu;

  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return 1;
  struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET; sa.sin_port = htons(PC_PORT);
  inet_pton(AF_INET, PC_IP, &sa.sin_addr);
  if (connect(s, (struct sockaddr*)&sa, sizeof(sa)) < 0) { close(s); return 2; }

  struct { char magic[8]; uint32_t fw; uint32_t pad; uint64_t sva; } hdr;
  memcpy(hdr.magic, "PS5KLOGK", 8);
  hdr.fw = fw; hdr.pad = 0; hdr.sva = (uint64_t)sva;
  if (send_all(s, &hdr, sizeof(hdr)) < 0) { close(s); return 3; }

  for (;;) {
    uint32_t wseq = 0;
    if (kernel_copyout(sva + 0x10, &wseq, 4) != 0) break;
    uint32_t wpos = (size ? (wseq % size) : 0);
    if (kernel_copyout(ptr, ring, size) != 0) break;

    if (wpos != prev_wpos || memcmp(ring, prev, size)) {
      if (send_all(s, &wpos, 4) < 0) break;
      if (send_all(s, &size, 4) < 0) break;
      if (send_all(s, ring, size) < 0) break;
      memcpy(prev, ring, size);
      prev_wpos = wpos;
    }
    usleep(POLL_US);
  }
  close(s);
  return 0;
}
