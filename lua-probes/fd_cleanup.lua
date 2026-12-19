-- Blind-close leaked fds. Preserve loader core fds (0..15: listen/control/stdio).
-- Run: python3 send_lua.py 192.168.48.93 9026 fd_cleanup.lua
syscall.resolve({ getpid = 20, close = 6, socket = 97 })
local function num(x) if type(x) == "number" then return x end return x:tonumber() end
function main()
  print("[FDC] pid=" .. num(syscall.getpid()))
  -- probe current state
  local s0 = num(syscall.socket(2, 2, 0))
  print("[FDC] pre socket()=" .. s0)
  if s0 >= 0 then syscall.close(s0) end
  -- blind close 16..4096
  for fd = 16, 4096 do syscall.close(fd) end
  local s1 = num(syscall.socket(2, 2, 0))
  print("[FDC] post socket()=" .. s1 .. "  (>=0 => fds recovered)")
  if s1 >= 0 then syscall.close(s1) end
  print("[FDC] done")
end
main()
