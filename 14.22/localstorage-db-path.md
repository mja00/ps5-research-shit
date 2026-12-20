# User's Guide WebView localStorage DB — exact path derivation (static RE)

**Goal:** locate the localStorage SQLite DB that the carrier-sweep created in the
User's Guide WebView origin (`manuals.playstation.net`) so its 3 WAL fds can be
deleted via FTP, restoring `firstDup=17 -> 14`.

**Method:** pure static RE of the decrypted 14.00 WebKit stack in
`dumps/14.00/webkit/` (same engine ships on 14.22): `libSceNKWebKit.sprx`
(WebKit 605.1.15 / Safari 17.0, build `Neko.1400.PPR.Dist`), plus
`libSceNKWebKitRequirements.sprx` (statically-linked SQLite) and
`NKWebProcess.self`. All addresses are file-vaddr in `libSceNKWebKit.sprx`
(DYN; `vaddr = file_paddr - 0x4000`). No console needed for the scheme; the
one on-console value required to name the *modern* directory is the 8-byte
`salt` file (see §5).

---

## 1. Verdict

**NEEDS-DATA (for the modern path's exact dir name) / EXPLOITABLE-by-nuke.**

The WebProcess uses **modern WebKit "general storage directory"** layout. The
localStorage DB is:

```
<WEBKIT_STORAGE_ROOT>/<H>/<H>/LocalStorage/localstorage.sqlite3   (+ -wal, -shm)
```

where `H = base64url( SHA-256( "https://manuals.playstation.net" || salt[8] ) )`
and `salt[8]` is a **random 8-byte value** read from `<WEBKIT_STORAGE_ROOT>/salt`.
For a first-party page `topOrigin == clientOrigin`, so **both directory levels
are the identical string `H`**. The three on-disk files that hold the 3 WAL fds
are `localstorage.sqlite3`, `localstorage.sqlite3-wal`, `localstorage.sqlite3-shm`
(SQLite WAL mode — `-wal`/`-shm` suffix strings confirmed in the binary).

Because `H` is a salted SHA-256, **it cannot be precomputed offline**. Two ways
to get the exact name on the box:
- read the 8-byte `salt` file over FTP and compute `H` locally (algorithm fully
  recovered below, §4-5), **or**
- delete the whole storage root recursively (kills every per-origin dir + salt),
  which is scheme-agnostic and the most robust fix (§7).

A **legacy/deterministic** fallback filename also exists in the engine
(`https_manuals.playstation.net_0.localstorage`, §6) — try it directly; no salt
needed. It is the pre-migration name and may still be present.

---

## 2. Evidence — the filenames and subdir names are real

String table (file offsets in `libSceNKWebKit.sprx`):

| string | paddr | vaddr | role |
|---|---|---|---|
| `localstorage.sqlite3` | 0x30195b1 | 0x30155b1 | modern LocalStorage DB filename |
| `LocalStorage` | 0x2f6e91e | 0x2f6a91e | per-origin type subdir |
| `IndexedDB` / `CacheStorage` / `ServiceWorker` / `FileSystem` / `SessionStorage` | — | — | sibling type subdirs |
| `salt` | 0x2f1fd72 | 0x2f1bd72 | per-root salt file |
| `origin` | 0x2fa7fc4 | 0x2fa3fc4 | plaintext-origin marker file written in each origin dir |
| `.localstorage` | 0x2f49f5a | 0x2f45f5a | legacy LocalStorage filename suffix |
| `file__0` | — | — | databaseIdentifier sample (`<proto>_<host>_<port>`, default port→`0`) |
| `-wal`, `-shm`, `%s-shm` | — | — | SQLite WAL sidecar naming |

---

## 3. Evidence — path construction trace (modern scheme)

### 3a. DB filename join — `<originDir>/LocalStorage/localstorage.sqlite3`

`OriginStorageManager::typeStoragePath` (fn @ **0x6f1f20**) is a switch on the
storage-type enum that appends the type subdir to the origin dir via
`FileSystem::pathByAppendingComponent` (**0xdedd0**):

```
0x6f1f92: lea rsi, [rip+...]      ; "LocalStorage" (len 0xc)
0x6f1f65: lea rsi, [rip+...]      ; "CacheStorage"
0x6f1f80: lea rsi, [rip+...]      ; "IndexedDB"
0x6f1f53: lea rsi, [rip+...]      ; "FileSystem"
0x6f1f6e: lea rsi, [rip+...]      ; "SessionStorage"
0x6f1ff8: call 0xdedd0            ; pathByAppendingComponent(originDir, "LocalStorage")
```

Then the LocalStorage-DB builder (fn @ **0x6e14e0**) appends the filename:

```
0x6e1519: lea rcx, [rip+0x2934091]  ; "localstorage.sqlite3"
0x6e1520: call 0xdedd0              ; pathByAppendingComponent(.../LocalStorage, "localstorage.sqlite3")
```

### 3b. Origin dir = `<root>/<encTop>/<encOpening>`

`NetworkStorageManager::originDirectoryPath` (fn @ **0x6e4570**) encodes the two
origins of the `ClientOrigin` (topOrigin at +0x00, clientOrigin at +0x20) and
joins them under the root with `FileSystem::pathByAppendingComponents`
(**0x1670c0**):

```
0x6e45c3: call 0x6f7d80   ; encodeSecurityOriginForFileName(topOrigin,  salt) -> [rbp-0x38]
0x6e4627: call 0x6f7d80   ; encodeSecurityOriginForFileName(clientOrigin, salt) -> [rbp-0x40]
0x6e4752: call 0x1670c0   ; pathByAppendingComponents(root, {encTop, encOpening})
```

### 3c. Root holds the salt + an `origin` file per dir

Every storage-manager ctor does `pathByAppendingComponent(root,"salt")` then
`FileSystem::readOrMakeSalt` (**0x29a280**) and caches the 8-byte salt
(e.g. @0x6fa35c, 0x6c48a3, 0x68f3c6, 0x6a9de7, 0x6bdcd1). Each origin dir also
gets a plaintext `origin` file (fn @0x6c4d90 builds the `{..., "origin"}`
component list, `edx=6`).

---

## 4. Evidence — the origin→dirname algorithm (`encodeSecurityOriginForFileName`, fn @ 0x6f7d80)

```
0x6f7db1: call 0x3744f0        ; CryptoDigest::create(alg = 2)      ; esi=2
0x6f7dc2: call 0x74990         ; SecurityOriginData::toString()      ; -> origin string
0x6f7de3: call 0x7eed0         ; digest.addBytes(originString_utf8, len)
0x6f7df5: call 0x7eed0         ; digest.addBytes(salt, 8)            ; [rbp-0x30] = salt, len=8
0x6f7e02: call 0x1bb150        ; digest.computeHash()
0x6f7e16: call 0x2c2f50        ; base64URLEncodeToString(hash)       ; -> String
```

- **Hash = SHA-256.** `CryptoDigest::create` (0x3744f0) jump-tables on the
  algorithm enum `{SHA_1=0, SHA_224=1, SHA_256=2, SHA_384=3, SHA_512=4}`;
  the call site passes `esi=2` ⇒ **SHA-256** (32-byte digest).
- **Input order = `originString` then `salt`** (addBytes origin first, salt second).
- **salt = 8 bytes** (`FileSystem::Salt`, from `readOrMakeSalt` on `<root>/salt`).
- **Output = base64url, no padding** ⇒ 32 bytes → **43-char** dir name, chars
  `[A-Za-z0-9-_]` (filesystem-safe, no `/`).
- `SecurityOriginData::toString()` yields `"https://manuals.playstation.net"`
  (scheme default port 443 is omitted). First-party ⇒ topOrigin == clientOrigin
  ⇒ **the two path levels are the same 43-char string.**

Reference implementation (equivalent to recovered code):
```python
H = base64.urlsafe_b64encode(
        hashlib.sha256(b"https://manuals.playstation.net" + salt8).digest()
    ).decode().rstrip("=")      # 43 chars
```

---

## 5. Modern candidate path (needs the on-console salt)

```
<WEBKIT_STORAGE_ROOT>/salt                                    <- read 8 bytes
<WEBKIT_STORAGE_ROOT>/<H>/<H>/LocalStorage/localstorage.sqlite3
<WEBKIT_STORAGE_ROOT>/<H>/<H>/LocalStorage/localstorage.sqlite3-wal
<WEBKIT_STORAGE_ROOT>/<H>/<H>/LocalStorage/localstorage.sqlite3-shm
<WEBKIT_STORAGE_ROOT>/<H>/<H>/origin                          <- plaintext "https://manuals.playstation.net" (sanity-check the dir)
```
`H = base64url(SHA256("https://manuals.playstation.net" + salt8))`.

**Operational note (defeats the LIST-empty quirk):** FTP `RETR
<root>/salt` (exact name, no LIST needed), compute `H`, then `DELE` the three
LocalStorage files by exact name. The `origin` file in the same dir should read
`https://manuals.playstation.net`, confirming the right dir before deleting.

> If the WebView was loaded on a **non-default port**, `toString()` becomes
> `https://manuals.playstation.net:<port>` and the classic id port field is that
> number instead of `0`. 443 is overwhelmingly the case for this manual host.

---

## 6. Legacy/deterministic candidate (no salt — try these first by exact name)

The engine still carries the classic `LocalStorageDatabaseTracker` reader
(fn @0x6e0f90: scans a dir, matches `endsWith(".localstorage")`, strips the
13-char suffix to recover the `databaseIdentifier`). Pre-migration filename:

- `databaseIdentifier("https://manuals.playstation.net")` = **`https_manuals.playstation.net_0`**
  (`<proto>_<host>_<port>`, default port → `0`; cf. `file__0` in the binary).

```
<LOCALSTORAGE_DIR>/https_manuals.playstation.net_0.localstorage
<LOCALSTORAGE_DIR>/https_manuals.playstation.net_0.localstorage-wal
<LOCALSTORAGE_DIR>/https_manuals.playstation.net_0.localstorage-shm
```
These are **deterministic** (no salt), so they can be `DELE`'d by exact name
blind. `<LOCALSTORAGE_DIR>` is typically `<root>/LocalStorage` or a sibling the
app configured.

---

## 7. Scheme-agnostic nuke (most robust; recommended primary fix)

Because the modern dir is a salted hash, the surest FTP-only fix that needs no
salt computation is to remove the **entire WebKit storage tree** for this
WebView. That deletes every per-origin dir *and* the `salt` file; WebKit
re-creates an empty tree (new salt, zero origins) on next launch → no stale
localStorage, no stray WAL fds.

Remove (recursively; files via `DELE`, dirs via `RMD`) everything under:
```
<WEBKIT_STORAGE_ROOT>/        (salt + <H>/<H>/… origin dirs)
```
and, if present, the legacy `<LOCALSTORAGE_DIR>/*.localstorage*` files.

---

## 8. Where `<WEBKIT_STORAGE_ROOT>` resolves on disk

The base path is **not hardcoded in these modules** — `NKWebProcess.self` and
`libSceNKWebKit.sprx` receive it at runtime via
`WebProcess_SetWebsiteDataStoreParameters` from the UIProcess (the User's Guide
app shell). `libSceNKWebKitRequirements.sprx` only range-checks it
(`ERROR: max storageDirectory len over. storageDirectory:%d len:%d`).

Known anchor (from the exploit probe writing
`/user/system/webkit/webbrowser/p756m/dmem/cnt0` from inside the User's Guide
WebView sandbox): the WebKit data base for this WebView is the
**`/user/system/webkit/webbrowser/`** subtree (`p756m` is a per-process random
dmem dir; `cnt0` is scratch, *not* the storage root). The localStorage root is a
storage subdir under that base — most likely one of:

```
/user/system/webkit/webbrowser/<storage-subdir>/
    e.g.  .../data/   .../WebsiteData/   .../storage/   (app-chosen name)
```

The **sandbox-view path** above differs from the **ftpsrv/root raw-FS view**
(SceRedisServer context): `LIST /user/system/webkit/webbrowser` returns empty
due to the per-app sandbox remap, but `DELE`/`RETR` by exact name reaches the
real inode. Resolving the ftpsrv-visible absolute prefix (the raw
`/mnt/sandbox/NPXS*/…` or `/user/…` mapping) is the companion task
(peer `SandboxPathMap`). Combine that prefix with the relative structure in §5/§6.

---

## 9. Prioritized FTP `DELE`/`RETR` list

Let `R` = `<WEBKIT_STORAGE_ROOT>` (= the ftpsrv-visible storage root under the
`/user/system/webkit/webbrowser/` subtree; `L` = legacy LocalStorage dir, often `R/LocalStorage`).

**P0 — deterministic, no salt (try blind first):**
```
DELE  L/https_manuals.playstation.net_0.localstorage
DELE  L/https_manuals.playstation.net_0.localstorage-wal
DELE  L/https_manuals.playstation.net_0.localstorage-shm
```

**P1 — modern, exact (compute H from the salt):**
```
RETR  R/salt                       # 8 bytes -> salt8
# H = base64url(sha256(b"https://manuals.playstation.net" + salt8)).rstrip("=")
RETR  R/<H>/<H>/origin             # verify == "https://manuals.playstation.net"
DELE  R/<H>/<H>/LocalStorage/localstorage.sqlite3
DELE  R/<H>/<H>/LocalStorage/localstorage.sqlite3-wal
DELE  R/<H>/<H>/LocalStorage/localstorage.sqlite3-shm
```

**P2 — scheme-agnostic nuke (if P0/P1 can't name the dir):** recursively delete
everything under `R/` (every `<H>/<H>/…` origin dir + `salt`), and any
`L/*.localstorage*`. Forces a clean empty storage tree on next WebView launch.

**Verify after deletion:** relaunch the User's Guide WebView and re-check
`firstDup`. Removing the 3 `localstorage.sqlite3{,-wal,-shm}` fds should shift
the WebProcess fd baseline back to `firstDup=14`.
