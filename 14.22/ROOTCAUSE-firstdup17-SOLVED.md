# firstDup=17 root cause: SOLVED (self-inflicted localStorage DB)

## The cause
Commit `46e6d51` (14:20, Dec 19) added a **localStorage carrier-sweep** to arw.js.
The first run after it created a WebKit **localStorage SQLite DB** (WAL mode:
`localstorage.sqlite3` + `-wal` + `-shm` = **3 fds**) for our page's origin
(manuals.playstation.net) in the **User's Guide WebView's** LocalStorage dir.

Commit `1425f19` removed the localStorage *code* — but **never deleted the DB file**.
WebKit opens an existing per-origin localStorage DB **at every page load**
(eagerly, regardless of whether JS touches localStorage). So the 3 WAL fds are
open before the probe runs → the probe's first dup lands at **fd 17 instead of 14**.

## Why nothing fixed it
- **Cold boots / Safe Mode rebuild:** the DB is on-disk WebKit data, not RAM.
- **Browser-pkg removal:** unrelated — the DB is the User's Guide's, not the Browser's.
- **"Clear website data" in Settings:** clears the Internet Browser app's storage,
  NOT the User's Guide WebView's storage (different app/sandbox).

## Evidence
- firstDup 100% deterministic: 407 runs =14 (probe714/730 era), then clean switch
  to 244 runs =17 (probe749/750/757 era) in chronological file order — a single
  permanent flip, matching a one-time persistent-state change.
- Probe fd-open sequences (open_gc, 3x shm, socketpair, open_zero, rtm_socket,
  rtm_close, dupFirst) are BYTE-IDENTICAL between probe714 and probe757 — so the
  +3 is NOT from the probe; it's the WebProcess baseline.
- NKWebKit strings: `localstorage.sqlite3`, `.localstorage`, WAL. RE finding
  (BmallocCalibration §4) independently predicted "+3 = 3 SQLite WAL fds from an
  in-process localStorage carrier."

## THE FIX (permanent)
Delete the localStorage DB from the User's Guide WebView's storage, via FTP (root):
  find / delete:  **localstorage.sqlite3**, **localstorage.sqlite3-wal**,
  **localstorage.sqlite3-shm** (and any `*.localstorage`) under the User's Guide
  (NPXS…) WebsiteData/LocalStorage dir and /user/ webkit storage.
After deletion, with no localStorage code in our page, WebKit has no DB to open
→ firstDup reverts to **14** → MotoSquid's reliable hit rate returns, permanently.

## Catch-22 + path
Deleting the file needs FTP = needs the loader = needs one more exploit land at
firstDup=17 (proven doable, just grindy). Sequence:
  grind to re-land loader (17) -> send ftpsrv -> delete localstorage.sqlite3* ->
  reboot/reload -> firstDup=14 -> reliable from then on.

LESSON: never use localStorage (or any persistent WebKit storage) from the
exploit page. It writes an on-disk DB that permanently shifts the fd baseline.
Already enforced: arw.js has no localStorage; main.js comment warns against it.
