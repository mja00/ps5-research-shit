// klogtail (Option A) - PS5 14.00 kernel-log streamer.
//
// Streams the kernel message buffer (msgbuf == what kstuff's klog_printf feeds
// via syscall 601 "sceKernelDebugOutText") to a PC in real time, so the klog
// trail persists OFF-console before kstuff panics and reboots the box.
//
// Pure userland: reads the log with sysctl("kern.msgbuf"). NO kernel R/W, NO
// /dev access, NO socket overlap -> cannot panic the kernel. The payload runs
// with the exploit's elevated creds, so the kern.msgbuf RD node is readable
// (PS5 exposes it; see security.bsd.unprivileged_read_msgbuf gate in F7).
//
// Protocol to the PC (recv_klog.py):
//   header once:  "PS5KLOG1"(8) u32 fw  u32 first_sysctl_rc
//   then frames:  u32 len ; len bytes   (a full msgbuf snapshot, sent on change)
//
// Build:  make           (needs PS5_PAYLOAD_SDK; links -lkernel_sys for sysctl)
// Run  :  recv_klog.py on PC first, then send klogtail.elf to elfldr :9021.
//
// klogtail_listen.elf (-DKLOG_LISTEN) listens on the console's :9099 instead, so a
// shared build works on any network: send it, then `recv_klog.py --connect <PS5_IP>`.

#include <ps5/kernel.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

#define PC_IP    "192.168.48.64"   // <-- set to your PC
#define PC_PORT  9099
#define CAP      0x100000          // 1 MiB: >= msgbuf size (<=0xF0000 observed)
#define POLL_US  20000             // 20 ms poll; fast enough to catch the step before panic

static int send_all(int s, const void *p, size_t n) {
  const char *b = p; size_t off = 0;
  while (off < n) { ssize_t k = write(s, b + off, n - off); if (k <= 0) return -1; off += k; }
  return 0;
}

static int send_frame(int s, const char *buf, uint32_t len) {
  if (send_all(s, &len, 4) < 0) return -1;
  if (len && send_all(s, buf, len) < 0) return -1;
  return 0;
}

int main(void) {
  uint32_t fw = kernel_get_fw_version();

  char *buf  = (char*)malloc(CAP);
  char *prev = (char*)malloc(CAP);
  if (!buf || !prev) return 10;
  uint32_t prev_len = 0xffffffffu;   // force first send

  // Prime one read so we can report the sysctl result to the PC immediately.
  size_t got = CAP;
  int first_rc = sysctlbyname("kern.msgbuf", buf, &got, NULL, 0);

  struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET; sa.sin_port = htons(PC_PORT);
#ifdef KLOG_LISTEN
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if (srv < 0) return 1;
  int one = 1;
  setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(srv, (struct sockaddr*)&sa, sizeof(sa)) < 0 || listen(srv, 1) < 0) { close(srv); return 2; }
  // A dropped receiver can reconnect without resending the payload.
  for (;;) {
  int s = accept(srv, NULL, NULL);
  if (s < 0) continue;
  prev_len = 0xffffffffu;
#else
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return 1;
  inet_pton(AF_INET, PC_IP, &sa.sin_addr);
  if (connect(s, (struct sockaddr*)&sa, sizeof(sa)) < 0) { close(s); return 2; }
#endif

  struct { char magic[8]; uint32_t fw; int32_t rc; } hdr;
  memcpy(hdr.magic, "PS5KLOG1", 8);
  hdr.fw = fw; hdr.rc = first_rc;
  if (send_all(s, &hdr, sizeof(hdr)) < 0) { close(s); return 3; }

  for (;;) {
    got = CAP;
    int rc = sysctlbyname("kern.msgbuf", buf, &got, NULL, 0);
    if (rc != 0) got = 0;                       // keep streaming; empty frame = "no data this poll"
    uint32_t len = (uint32_t)got;

    if (len != prev_len || (len && memcmp(buf, prev, len))) {
      if (send_frame(s, buf, len) < 0) break;    // PC gone / console dying
      memcpy(prev, buf, len);
      prev_len = len;
    }
    usleep(POLL_US);
  }
  close(s);
#ifdef KLOG_LISTEN
  }
#endif
  return 0;
}
