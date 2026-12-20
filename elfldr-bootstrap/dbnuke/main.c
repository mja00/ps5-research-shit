/* dbnuke — recursively unlink the User's Guide WebView localStorage SQLite DB
 * that pins firstDup=17 (self-inflicted by an earlier localStorage carrier sweep).
 *
 * The DB lives in a per-sandbox nullfs overlay, host-visible only under
 * /mnt/sandbox/NPXS40087_00N/... with a salted-hash origin dir name that is NOT
 * computable offline. So instead of guessing the path, we recursively walk the
 * sandbox webkit trees and unlink every localstorage.sqlite3{,-wal,-shm} we find.
 *
 * Reports progress + each deletion over TCP to the PC (PC_IP:PORT), and also via
 * notify. Pure userland FS ops (opendir/readdir/unlink) — cannot panic the kernel.
 */
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>

#define PC_IP   "192.168.48.64"
#define PC_PORT 9099

static int g_sock = -1;
static int g_deleted = 0;
static int g_seen = 0;

static void
sendline(const char *s) {
  if (g_sock >= 0) {
    send(g_sock, s, strlen(s), 0);
    send(g_sock, "\n", 1, 0);
  }
}

/* match localstorage.sqlite3 and its -wal / -shm siblings */
static int
is_target(const char *name) {
  return strncmp(name, "localstorage.sqlite3", 20) == 0;
}

/* bounded recursive walk; depth cap avoids runaway on cyclic mounts */
static void
walk(const char *path, int depth) {
  if (depth > 24) return;
  DIR *d = opendir(path);
  if (!d) return;

  struct dirent *e;
  char child[PATH_MAX];
  char msg[PATH_MAX + 64];

  while ((e = readdir(d)) != NULL) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    if ((size_t)snprintf(child, sizeof(child), "%s/%s", path, e->d_name) >= sizeof(child))
      continue;

    struct stat st;
    if (lstat(child, &st) != 0) continue;

    if (S_ISDIR(st.st_mode)) {
      walk(child, depth + 1);
    } else if (is_target(e->d_name)) {
      g_seen++;
      if (unlink(child) == 0) {
        g_deleted++;
        snprintf(msg, sizeof(msg), "DELETED %s", child);
      } else {
        snprintf(msg, sizeof(msg), "FAILED  %s (errno=%d)", child, errno);
      }
      sendline(msg);
    }
  }
  closedir(d);
}

int
main() {
  /* connect to PC for progress (best-effort) */
  g_sock = socket(AF_INET, SOCK_STREAM, 0);
  if (g_sock >= 0) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(PC_PORT);
    inet_pton(AF_INET, PC_IP, &a.sin_addr);
    if (connect(g_sock, (struct sockaddr *)&a, sizeof(a)) != 0) {
      close(g_sock);
      g_sock = -1;
    }
  }

  sendline("=== dbnuke: scanning for localstorage.sqlite3* ===");

  /* The WebView webkit store is a per-sandbox overlay; the host-visible roots are
   * under /mnt/sandbox. Walk each likely sandbox instance's webkit subtree, plus
   * the bare /user path as a fallback. Keep the walk scoped so it's fast. */
  const char *roots[] = {
    "/mnt/sandbox/NPXS40087_000/user/system/webkit",
    "/mnt/sandbox/NPXS40087_001/user/system/webkit",
    "/mnt/sandbox/NPXS40087_002/user/system/webkit",
    "/user/system/webkit",
    /* broad fallback: whole sandbox webkit scan if the above miss */
    "/mnt/sandbox",
  };
  size_t nroots = sizeof(roots) / sizeof(roots[0]);

  for (size_t i = 0; i < nroots; i++) {
    char m[PATH_MAX + 32];
    snprintf(m, sizeof(m), "--- root: %s", roots[i]);
    sendline(m);
    /* the broad /mnt/sandbox walk is last; only reach it if nothing found yet */
    if (strcmp(roots[i], "/mnt/sandbox") == 0 && g_deleted > 0) {
      sendline("    (skipped broad scan; already deleted)");
      break;
    }
    walk(roots[i], 0);
  }

  char summary[128];
  snprintf(summary, sizeof(summary),
           "=== dbnuke done: seen=%d deleted=%d — reboot the PS5 now ===",
           g_seen, g_deleted);
  sendline(summary);

  if (g_sock >= 0) {
    /* give the socket a moment to flush before exit */
    usleep(200000);
    close(g_sock);
  }
  return 0;
}
