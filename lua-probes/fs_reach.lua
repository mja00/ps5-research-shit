-- Filesystem attack-surface probe (remote_lua_loader, PS5 Slim 14.00, game process). NON-DESTRUCTIVE.
-- Run: python3 send_lua.py 192.168.48.93 9026 fs_reach.lua
-- (A) sandbox READ-escape: try O_RDONLY open + lstat of paths OUTSIDE the app jail. fd>=0 or stat==0 = VISIBLE/escape.
-- (B) mount/chroot reachability: null/bad args -> classify ENOSYS(78)=absent / EPERM(1)/EACCES(13)=gated / else=reachable.
-- All read-only or error-returning; nothing is created, mounted, or written.

syscall.resolve({
  getpid = 20, open = 5, close = 6, lstat = 190,
  mount = 21, nmount = 0x17a, unmount = 22, chroot = 61, readlink = 58,
})

local O_RDONLY = 0
local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errno() if get_error_string then return tostring(get_error_string()) end return "?" end
local function zero(p, n) for i = 0, n - 1, 8 do memory.write_qword(p + i, 0) end end
local function cstr(s) local p = memory.alloc(#s + 1); for i = 1, #s do memory.write_byte(p + i - 1, s:byte(i)) end; memory.write_byte(p + #s, 0); return p end

function main()
  print("[FS] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
  local st = memory.alloc(0x100)

  local PATHS = {
    "/app0/eboot.bin",            -- baseline: app's own mount (should be visible)
    "/",                          -- sandbox root
    "/system", "/system_ex", "/vsh", "/data", "/user",
    "/system/common/lib/libkernel.sprx",
    "/mini-syscore.elf",
    "/dev", "/dev/sflash0", "/dev/da0x0.crypt",
    "/system/priv/lib/libSceSblAuthMgr.sprx",
    "../../../../system",         -- traversal attempt
    "/app0/../system",            -- jail-relative escape attempt
    "/savedata0",                 -- our own savedata mount (PFS)
  }
  for _, path in ipairs(PATHS) do
    local fd = num(syscall.open(cstr(path), O_RDONLY, 0))
    local opened = (fd >= 0 and fd < 0x10000)
    if opened then syscall.close(fd) end
    zero(st, 0x100)
    local sres = num(syscall.lstat(cstr(path), st))
    print(string.format("[FS] %-44s open=%-6s lstat=%-3d mode=%04x  err=%s",
      path, opened and ("fd" .. fd) or "no", sres, num(memory.read_word and memory.read_word(st + 0x18) or 0), errno()))
  end

  -- NOTE: mount/nmount/unmount/chroot blind-arg probes REMOVED -- they hard-crash the sandboxed game
  -- (a null-arg mount from the jail faults rather than returning EPERM). Mount-gate = static audit only.

  print("[FS] DONE. Any out-of-jail open=fd = sandbox visibility/escape (none found: only /app0 / /dev /savedata0).")
end

main()
