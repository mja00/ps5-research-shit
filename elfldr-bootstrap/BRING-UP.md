# elfldr -> AniketosHEN bring-up (14.00)

Prereq: probe731 landed a hit with `argtest.elf` and read `*payloadout == 0x17`.
That proves multi-segment load, RELATIVE relocs, `payload_args` and kernel R/W.

Files here: `elfldr-ps5.elf` (394568 B), `AniketosHEN.elf` (8813968 B, v0.04w),
`send-payload.sh`. Console: `192.168.48.93` (override with `PS5_IP`).

## 1. Swap argtest for elfldr in probe731

Change the embedded/fetched blob from `argtest.elf` to `elfldr-ps5.elf`. Nothing
else in the loader should change; sizes are the only difference.

| | argtest.elf | elfldr-ps5.elf |
|---|---|---|
| LOAD segs | 3 | 3 (`0x0 RWE`, `0x10000 RW`, `0x5c000 RW`, last has `.bss`) |
| span (roundup 0x4000) | 0x18000 | **0x60000** (jitshm must be >= this) |
| entry | 0x0 | 0x0 |
| RELATIVE (8) | 140 | 140 |
| GLOB_DAT (6) | 0 | **24** |

The loader still applies **only RELATIVE**. The 24 GLOB_DAT relocs are resolved
by elfldr's own crt at startup through `payload_args->sys_dynlib_dlsym` (offset
0x00), so a correct dlsym pointer is now load-bearing. Do not add GLOB_DAT
handling to the loader. Copy segments to their vaddrs, zero the `.bss` tail
(`memsz > filesz` on the third LOAD), apply RELATIVE, then call `base + 0` with
`rdi = payload_args`.

Unlike argtest, elfldr does real work synchronously in the WebProcess: enables
debug mode, raises privs via our kernel R/W, ptraces `SceRedisServer`, injects
its `:9021` daemon, restores, returns. Expect the call to take a moment; the
JS must not time out or navigate away while it runs.

## 2. Land a hit

Run the usual exploit flow. Beacon must show the hit landed and the call into
elfldr returned (probe731's `P731$` beacon). If the WebProcess dies instead,
the kernel R/W or dlsym in `payload_args` is wrong: go back to argtest.

Do this **once per boot**. A second elfldr run while the daemon is up has not
been tried; reboot (or re-land) rather than stacking daemons.

## 3. Confirm :9021 opens (from the host)

```sh
./elfldr-bootstrap/send-payload.sh -c -w 30     # waits up to 30s, exit 0 if open
# equivalents
nc -zv -w 2 192.168.48.93 9021
timeout 2 bash -c 'exec 3<>/dev/tcp/192.168.48.93/9021' && echo open
```

A closed port should refuse instantly (expected, not yet seen on this console),
so a refusal most likely means elfldr did not daemonize. Each probe is a connect-and-close with zero
bytes; do not spam it. `send-payload.sh` without `-c` does **not** probe first:
it sends directly and retries on refusal.

## 4. Send AniketosHEN

```sh
./elfldr-bootstrap/send-payload.sh elfldr-bootstrap/AniketosHEN.elf
```

Defaults: IP `192.168.48.93`, port 9021, retries every 2 s for 60 s
(`-w SECS`). `nc -N` half-closes after the file, which elfldr needs as
end-of-ELF. Exit 0 means all bytes were handed to the daemon; elfldr sends no
reply, so success is judged on the console.

Tested only against a loopback listener: late-starting listener, 8.8 MB payload
arrives byte-identical (sha256), timeout and missing-file paths exit nonzero.

## 5. What to expect

Strings from the HEN binary (not yet observed live):

- Notification "AniketosHEN is starting...". The system UI (SceShellUI)
  restarts and the toolbox loads in about **1.5 minutes**. Do not resend.
- Then a notification pointing to the AniketosHEN Toolbox (open it with the
  Toolbox shortcut configured in HEN settings; default binding unknown).
- HEN uses ports **9020 (private elfldr), 9021, 9047, 9048**. After it is up,
  `send-payload.sh -c -p 9020` should open too.
- Failure notifications: "Failed to load the AniketosHEN toolbox (timeout,
  ShellUI left running)", "SceShellUI restarted while loading the AniketosHEN
  toolbox", "AniketosHEN refused to start: <x> is already running" (another HEN
  or payload holds the ports; reboot and land again).
- If a previous start did not finish, HEN says it will unload and start again,
  restarting the system UI.

If :9021 is open but nothing happens after sending, the daemon accepted the
bytes but rejected the ELF (`ELF type not supported`) or the kernel-side
privileges it needs are missing; resend once, then check console logs.
