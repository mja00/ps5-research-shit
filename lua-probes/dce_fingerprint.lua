-- Diagnose fstat fingerprinting for /dev/dce before closing inherited refs.
-- Run: python3 send_lua.py 192.168.48.93 9026 dce_fingerprint.lua
syscall.resolve({ getpid = 20, open = 5, close = 6, fstat = 189 })

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function cstr(s) local p = memory.alloc(#s + 1); for i = 1, #s do memory.write_byte(p + i - 1, s:byte(i)) end; memory.write_byte(p + #s, 0); return p end

local sb = memory.alloc(0x100)
local function dump(tag, fd)
  for i = 0, 0xff do memory.write_byte(sb + i, 0) end
  local r = num(syscall.fstat(fd, sb))
  print(string.format("[FP] %s fd=%d ret=%d err=%s q0=0x%x q8=0x%x mode=0x%x",
    tag, fd, r, errstr(), num(memory.read_dword(sb)), num(memory.read_dword(sb + 4)),
    num(memory.read_word(sb + 24))))
end

function main()
  local path = cstr("/dev/dce")
  local fd = num(syscall.open(path, 2, 0))
  print("[FP] open fd=" .. fd .. " err=" .. errstr())
  if fd >= 0 then dump("fresh_dce", fd); syscall.close(fd) end
  for _, f in ipairs({0, 1, 2, 3, 4, 5, 6, 7}) do dump("std", f) end
  print("[FP] done")
end
main()