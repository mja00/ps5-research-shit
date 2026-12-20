# Deleting the User's Guide localStorage DB over ftpsrv — method + why LIST fails

**Scope:** how to reach and `DELE` the self-inflicted localStorage SQLite DB
(`localstorage.sqlite3` + `-wal` + `-shm`) that pins `firstDup=17`, using the
`ftpsrv-ps5.elf` loader payload (`:2121`) that runs in the SceRedisServer elfldr
context. Static analysis of `elfldr-bootstrap/ftpsrv-ps5.elf` (not stripped) and
the PS5 sandbox/mount model. **The operator runs the FTP ops; this is the exact
sequence and the path to target.**

Companion: **WebKitStoragePath** supplies the on-disk *filename / per-origin
subdir* from `libSceNKWebKit.sprx`. This doc supplies the *host directory* and
the *FTP command sequence*. Treat `<ORIGINDIR>` / `<DBFILE>` below as that peer's
output; defaults are given.

---

## Verdict

**EXPLOITABLE / actionable (high confidence).** `LIST`/`MLSD` return empty for
`/user/system/webkit/webbrowser` because they enumerate with `opendir`/`readdir`,
and that path, resolved from ftpsrv's own namespace, is the **wrong (empty)
directory** — `/user` is sandbox-relative and the WebProcess's copy is a
per-sandbox nullfs overlay. **`DELE`/`SIZE`/`RETR`/`CWD` do not enumerate**: they
call `remove`/`stat`/`open`/`stat` on the *verbatim* path, so they reach any file
**by exact name** even where `opendir` shows nothing. The fix is therefore a
blind, exact-name `SIZE`-probe → `DELE` against the **WebProcess sandbox host
path** `/mnt/sandbox/NPXS40087_00N/user/system/webkit/webbrowser/...`, not the
bare `/user/...` ftpsrv showed as empty.

---

## 1. Why LIST and MLSD come back empty — binary evidence

ftpsrv path handling has **no jail/chroot remap**. `ftp_abspath` (`0x1160`):

```
0x117e  cmp (arg),'/'            ; first byte of the user argument
0x11c9  strncpy(out, arg, 0x400) ; ABSOLUTE arg -> used VERBATIM
0x11a8  snprintf(tmp,0x401,"%s/%s", sess->cwd /*sess+0xc*/, arg) ; else cwd+"/"+arg
```
Format string at vaddr `0x1a59e` = `"%s/%s"`. No sandbox/jaildir prefix is ever
prepended. ftpsrv resolves every absolute path against **its own process root**.
The SceRedisServer elfldr escapes the jail (reaches `/mnt/sandbox/*`), so that
root is the **host root `/`** — i.e. the real `user` partition, *not* the
WebProcess's sandbox view.

`LIST` (`ftp_cmd_LIST 0x17d0`) and `MLSD` (`ftp_cmd_MLSD 0x1e90`) enumerate:

```
LIST  0x181b  opendir(target)          ; then 0x1898 readdir, 0x192e stat/entry
MLSD  0x1eab  opendir(sess+0xc = cwd)  ; then 0x1f28 readdir, 0x1f7b stat/entry
```

Two consequences, both match the observed behavior:

* **`/user/system/webkit/webbrowser` is sandbox-relative.** The exploit probe
  sees it inside the **NPXS40087 `SceNKWebProcess`** jail (klog: the
  `manuals.playstation.net/document/en/ps5/` WebView = `NPXS40087 SceNKWebProcess`).
  The kernel uses **nullfs** for jail `/user` mounts (`j_nullfs_vop_*` in the
  14.22 image). The WebProcess's webkit-role store is a **per-sandbox overlay**
  visible on the host only under `/mnt/sandbox/NPXS40087_00N/...`. ftpsrv's bare
  `/user/system/webkit/webbrowser` is a *different* (SceShell/empty) directory —
  so `opendir` succeeds but yields nothing. This is why host-side LIST is empty
  even though the in-sandbox probe writes `.../p756m/dmem/cnt0` fine (that write
  is into a **devfs the probe itself `nmount`s** at `p756m` — `payload.probe714.js:1222`
  `fstype="devfs"` — it only proves the dir is writable inside the jail, not that
  the DB lives at ftpsrv's bare path).

* **MLSD ignores its argument** (`0x1eab opendir(sess+0xc)` uses the session CWD,
  never `rsi`/the arg). So `MLSD /any/path` always lists the current CWD, which
  after login is `/` — exactly the "MLSD returned root" symptom. To MLSD/LIST a
  directory you must `CWD` into it first; but even then the enumeration is of the
  wrong (empty) host dir unless CWD targets the sandbox-qualified path.

**So "found nothing" via LIST/MLSD is not evidence the file is absent — the
enumerator was pointed at the wrong directory and cannot cross into the overlay.**

---

## 2. Why DELE / SIZE / RETR / CWD reach files by exact name

These never call `opendir`; they do a direct `namei` on the verbatim path:

```
DELE 0x1749 ftp_abspath -> 0x1755 remove(path)   ; = unlink(file). success "226 File deleted"
SIZE 0x29ec ftp_abspath -> 0x29ff stat(path)      ; success "213 <size>"
RETR 0x263a fstat/0x2663 lseek on an opened fd     ; opens path, streams it
CWD  0x1649 ftp_abspath -> 0x165c stat(path)       ; validates dir, then stores cwd
```

`remove`/`stat`/`open` resolve straight through nullfs/overlay boundaries to the
leaf. **They succeed on a file whose directory `readdir` refuses to list.** This
is the documented "SIZE/direct-access works even when LIST doesn't" behavior.

Reply decoding (so the operator can read results):
* `226 File deleted` — DELE succeeded (file is gone).
* `213 <n>` — SIZE found it (exists; `<n>` bytes) → now DELE it.
* `550 No such file or directory` — ENOENT: that exact path does **not** exist in
  ftpsrv's namespace → try the next candidate root (do **not** conclude "absent"
  until all roots fail).
* `550 Permission denied` / other `550 <errno>` — exists but blocked (unexpected;
  ftpsrv is root). `ftp_perror` prints the real `strerror`, so the errno tells
  you path-wrong (ENOENT) vs present-but-blocked.

---

## 3. Host path to target

WebView process = **`NPXS40087` `SceNKWebProcess`** (klog `kstuff-klog-trail`:
`NPXS40087 SceNKWebProcess`, `url: https://manuals.playstation.net/document/en/ps5/`).
Its live sandbox root is `/mnt/sandbox/NPXS40087_000` (suffix may be `_001`…; the
WebView must be **alive** — which it is while the loader that launched it runs —
or the sandbox is unmounted and the overlay gone).

Candidate directories, in priority order (probe each with `SIZE`):

| # | Directory (prefix for `<ORIGINDIR>/<DBFILE>`) | Rationale |
|---|---|---|
| **R1** | `/mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser` | WebProcess sandbox overlay — the view the probe actually writes to. **Primary.** |
| R1′ | `/mnt/sandbox/NPXS40087_001/user/system/webkit/webbrowser` (…`_002`) | if more than one WebProcess instance is/was mounted |
| R2 | `/user/system/webkit/webbrowser` | bare host partition — valid if `/user` is a plain shared nullfs (the one LIST showed empty; still try by exact name) |
| R3 | `/mnt/sandbox/pfsmnt/NPXS40087-*/...system/webkit/webbrowser` | if the role store is a pfs image mounted under pfsmnt |

`<ORIGINDIR>` (per-origin subdir) and `<DBFILE>` come from WebKitStoragePath.
Known-good defaults for modern WebKit (Neko 1400, "general storage directory for
IndexedDB and LocalStorage"):

* Modern unified layout: `<role>/<salt-hashed-origin-dir>/LocalStorage/localstorage.sqlite3`
  (+ `-wal`, `-shm`). The origin-dir name is a salted base64url hash — **not
  guessable**; get it from WebKitStoragePath, or delete the salt (see §6).
* Legacy flat layout: `<role>/.localStorage/https_manuals.playstation.net_0.localstorage`
  (+ `-wal`, `-shm`). (`.localstorage` string is present in the sprx.)

---

## 4. The FTP operation sequence (operator)

Connect to `:2121` (the ftpsrv the elfldr loader exposes), log in, `TYPE I`.
Do **not** rely on `LIST`/`MLSD`. Work by exact name. For each candidate root `R`
and each of the three files `localstorage.sqlite3`, `localstorage.sqlite3-wal`,
`localstorage.sqlite3-shm` (substitute `<ORIGINDIR>`/`<DBFILE>` from
WebKitStoragePath):

```
# 1. existence probe (no enumeration needed)
SIZE /mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser/<ORIGINDIR>/LocalStorage/localstorage.sqlite3
#   -> "213 <n>"  = present, go delete it
#   -> "550 No such file or directory" = try next root / next layout

# 2. delete the three WAL fds' backing files (delete -wal/-shm first, then the db)
DELE /mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser/<ORIGINDIR>/LocalStorage/localstorage.sqlite3-shm
DELE /mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser/<ORIGINDIR>/LocalStorage/localstorage.sqlite3-wal
DELE /mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser/<ORIGINDIR>/LocalStorage/localstorage.sqlite3
#   each -> "226 File deleted"
```

Equivalent relative form (handy when sweeping one dir — `CWD` validates via `stat`,
so it enters the non-enumerable dir fine):

```
CWD  /mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser/<ORIGINDIR>/LocalStorage
DELE localstorage.sqlite3-shm
DELE localstorage.sqlite3-wal
DELE localstorage.sqlite3
```

If the modern-layout `SIZE` probes all 550, repeat §4 against the **legacy flat**
names and against roots R2/R3:

```
SIZE /mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser/.localStorage/https_manuals.playstation.net_0.localstorage
DELE /mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser/.localStorage/https_manuals.playstation.net_0.localstorage{,-wal,-shm}
```

Also clean any Databases/WebSQL remnant for the origin if present
(`Databases.db` + per-origin dir), though the 3-fd baseline shift is the
localStorage WAL set specifically.

**Confirm the fix:** after deletion, cold-reboot (or reload the User's Guide),
re-run the probe, and read `firstDup` — it should report **14**, not 17, and stay
14 across reboots.

---

## 5. Fallback that sidesteps path ambiguity entirely (most reliable)

The exploit payload already runs **as root inside the NPXS40087 jail with the
correct `/user` view**. The single most robust deletion is to have the payload
itself `unlink("/user/system/webkit/webbrowser/<ORIGINDIR>/LocalStorage/localstorage.sqlite3")`
(and `-wal`/`-shm`) from inside the WebProcess context — the same namespace that
*wrote* the DB — removing every sandbox-mapping guess. Use this if the FTP
exact-name sweep returns 550 on all roots (meaning ftpsrv's escaped namespace
does not expose the overlay at any of R1–R3). It needs no new primitive: it is an
`open`/`unlink` through the existing poc syscall path, issued once before/at
loader handoff. The FTP route (§4) is preferred only because it needs no payload
rebuild; this is the guaranteed-correct backstop.

---

## 6. Caveats / open items

* **`<ORIGINDIR>` hash is not guessable.** Modern WebKit names the per-origin dir
  with a salted hash. Options: (a) get the exact name from WebKitStoragePath;
  (b) if LIST could enumerate we'd just read it — it can't, so (c) delete the
  storage **salt** (`DeviceIdHashSalts`/the general-storage salt file) so WebKit
  computes a *new* origin dir on next load and never reopens the old DB — with no
  localStorage code in our page, the new origin has no DB → no 3 WAL fds →
  `firstDup=14`. The old dir is orphaned but harmless. Confirm the salt filename
  with WebKitStoragePath before using this.
* **Sandbox suffix.** `_000` is the usual instance; if `SIZE` 550s everywhere,
  the operator should discover the live suffix. `MLSD`/`LIST` of
  `/mnt/sandbox/` *does* enumerate (that tree is a normal host dir, readable by
  the escaped ftpsrv) — use it to read the actual `NPXS40087_00N` name, then
  resume the exact-name sweep inside it. (It's only the webkit overlay leaf that
  won't enumerate.)
* **WebView must be alive** during the FTP ops for the sandbox overlay to be
  mounted — satisfied because the loader was launched from that same WebView
  session. If deletion is attempted after the WebView dies, target R2/R3 (the
  persistent host/pfs backing) instead, since `/mnt/sandbox/NPXS40087_00N` is
  torn down on process exit.
* **Scope.** Delete only the `webbrowser`-role localStorage DB for the
  `manuals.playstation.net` origin. Do not `RMD` the role dir or touch other
  origins — that risks the shared WebProcess store. `remove` on a directory maps
  to `rmdir` and fails on non-empty anyway, so file-granular `DELE` is the only
  operation needed.

---

## Evidence index (ftpsrv-ps5.elf, vaddrs)

* `ftp_abspath 0x1160`: abs branch `strncpy` verbatim `0x11c9`; rel fmt `"%s/%s"` @`0x1a59e`; **no jail prefix**.
* `ftp_cmd_LIST 0x17d0`: `opendir 0x181b`, `readdir 0x1898`, per-entry `stat 0x192e`.
* `ftp_cmd_MLSD 0x1e90`: `opendir(sess+0xc=cwd) 0x1eab` — **argument ignored**.
* `ftp_cmd_DELE 0x1700`: `abspath 0x1749` → `remove 0x1755`; success `"226 File deleted"`@`0x1a2e5`.
* `ftp_cmd_SIZE 0x2990`: `abspath 0x29ec` → `stat 0x29ff`; success `"213 "`, fail `"550 No such file or directory"`@`0x1ab7a`.
* `ftp_cmd_CWD 0x1600`: `abspath 0x1649` → `stat 0x165c` (validates, no opendir).
* `ftp_perror 0x10f0`: emits `550 <strerror>` — errno is readable to tell ENOENT from EACCES.
* Jail helpers exported (`kernel_set_proc_rootdir 0xcfb0`, `jail_attach 0x6bf0`) but **not** used in any path op; escape happens in the elfldr host, so ftpsrv's root = host `/`.
* WebView identity: `kstuff-klog-trail-kekcall-ok.txt` — `NPXS40087 SceNKWebProcess`, `url: https://manuals.playstation.net/document/en/ps5/`.
* Kernel uses nullfs for jail `/user` (`j_nullfs_vop_*`, 14.22 image) → per-sandbox overlay model.
