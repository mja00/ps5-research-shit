-- AJM reachability in the GAME process (remote_lua_loader, PS5 14.00).
-- /dev/ajm & /dev/ajmi are EPERM in the WebKit sandbox; a game process should open them.
-- NON-DESTRUCTIVE: open + close only (plus a benign stat-style ioctl probe at the end, no batch).
-- Run: python3 send_lua.py 192.168.48.93 9026 ajm_reach.lua

syscall.resolve({ getpid = 20, open = 5, close = 6, ioctl = 54 })

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function cstr(s)
  local p = memory.alloc(#s + 1)
  for i = 1, #s do memory.write_byte(p + i - 1, s:byte(i)) end
  memory.write_byte(p + #s, 0)
  return p
end

function main()
  print("[AJM] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
  for _, name in ipairs({ "/dev/ajm", "/dev/ajmi" }) do
    local fd = num(syscall.open(cstr(name), 2, 0))  -- O_RDWR
    print(string.format("[AJM] open(%s, O_RDWR) = %d  err=%s", name, fd, errstr()))
    if fd >= 0 and fd < 0x10000 then
      syscall.close(fd)
    end
  end
  print("[AJM] done")
end
main()
