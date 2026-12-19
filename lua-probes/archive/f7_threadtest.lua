-- Validate the thread harness used by f7_fire: thread:new(ropchain)+push_syscall(close)+run(true)+join.
-- Child closes a dummy socket; main verifies it's closed. No dce, no fire. Safe.
-- Run: python3 send_lua.py 192.168.48.93 9026 f7_threadtest.lua
syscall.resolve({ getpid = 20, close = 6, socket = 97, fcntl = 0x5c, cpuset_setaffinity = 0x1e8 })
local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function zero(p,n) for i=0,n-1,8 do memory.write_qword(p+i,0) end end

function main()
  print("[TT] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
  local mask = memory.alloc(0x10); zero(mask,0x10); memory.write_word(mask,1)
  print("[TT] pin core0 ret=" .. num(syscall.cpuset_setaffinity(3,1,-1,0x10,mask)))

  local s = num(syscall.socket(2, 2, 0))               -- AF_INET UDP, dummy
  print("[TT] dummy sock=" .. s)
  local f_pre = num(syscall.fcntl(s, 1, 0))             -- F_GETFD: >=0 if open
  print("[TT] pre fcntl(F_GETFD)=" .. f_pre .. " (>=0 open)")

  local chain = ropchain({ fcall_stub_padding_size = 0x50000 })
  chain:push_syscall(syscall.close, s)
  local child = thread:new(chain)
  child:run(true)
  child:join()
  print("[TT] child joined")

  local f_post = num(syscall.fcntl(s, 1, 0))            -- should be -1 (EBADF) if child closed it
  print("[TT] post fcntl(F_GETFD)=" .. f_post .. " => " .. (f_post < 0 and "CHILD CLOSED IT (thread harness OK)" or "still open (child did NOT run)"))
  print("[TT] done")
end
main()
