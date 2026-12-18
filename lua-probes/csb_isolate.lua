-- ISOLATION DIAGNOSTIC: does the hand-rolled create+connect mechanism work END-TO-END when the
-- server is one the game IS allowed to use? Same raw syscall-622 path as csb_drive.lua, but the
-- target service = "SceUserService" (a game legitimately talks to this constantly).
--   * If Connect RETURNS FAST + ok  -> mechanism is sound; the CsbMgr wall is a daemon ACCEPT-ACL.
--   * If Connect BLOCKS -> watchdog kill (loader dies) -> our connect path itself is suspect.
-- Run: python3 ../remote_lua_loader/payloads/send_lua.py 192.168.48.93 9026 csb_isolate.lua
local SYS_IPMI = 0x26e
local MAGIC = uint64("0xDEADBADECAFEBEAF")
local SVC = "SceUserService"

local function hx32(v) return string.format("0x%x", (type(v)=="number" and v or v:tonumber()) % 0x100000000) end
local function ipmi(cmd, kid, resptr, msgptr, insize)
  return syscall.ipmimgr(cmd, kid, resptr, msgptr, insize, MAGIC)
end

function main()
  syscall.resolve({ ipmimgr = SYS_IPMI })
  print(string.format("[ISO] pid=%d uid=%d  target=%s", syscall.getpid():tonumber(), syscall.getuid():tonumber(), SVC))

  local res   = memory.alloc(8)
  local pObj  = memory.alloc(0x200); for i=0,0x3f do memory.write_qword(pObj+i*8,0) end
  local pName = memory.alloc(64);    for i=0,7   do memory.write_qword(pName+i*8,0) end
  for i=1,#SVC do memory.write_byte(pName+(i-1), SVC:byte(i)) end
  local pCfg  = memory.alloc(336);   for i=0,41  do memory.write_qword(pCfg+i*8,0) end
  memory.write_qword(pCfg+0x00, 0x150)
  memory.write_dword(pCfg+0x08, 1)
  memory.write_qword(pCfg+0x10, 0x1000)
  memory.write_qword(pCfg+0x18, 0x1000)
  memory.write_dword(pCfg+0x20, 1)
  memory.write_qword(pCfg+0x28, 0x1000)
  memory.write_qword(pCfg+0x30, 0x1000)
  memory.write_dword(pCfg+0x38, 0)
  memory.write_dword(pCfg+0x140, 0)
  memory.write_dword(pCfg+0x144, 0)

  -- cmd2 CreateClient
  local m2 = memory.alloc(24)
  memory.write_qword(m2+0, pObj); memory.write_qword(m2+8, pName); memory.write_qword(m2+16, pCfg)
  memory.write_dword(res, 0xffffffff)
  print(string.format("[ISO] cmd2 CreateClient('%s') ...", SVC))
  local r2 = ipmi(2, 0, res, m2, 24):tonumber()
  local kid = memory.read_dword(res):tonumber()
  print(string.format("[ISO]   syscall_ret=%s kid=%s", hx32(r2), hx32(kid)))
  if kid == 0xffffffff or kid >= 0x80000000 then print("[ISO]   CreateClient failed -> stop."); return end

  -- cmd1024 Connect, bounded 2s timeout backstop
  local o1 = memory.alloc(8); memory.write_qword(o1,0)
  local o2 = memory.alloc(8); memory.write_qword(o2,0); memory.write_dword(o2, 2000000) -- 2s
  local m3 = memory.alloc(32)
  memory.write_qword(m3+0,0); memory.write_qword(m3+8,0); memory.write_qword(m3+16,o1); memory.write_qword(m3+24,o2)
  memory.write_dword(res, 0xffffffff)
  print("[ISO] cmd1024 Connect(kid) ...  (fast return => mechanism sound; CsbMgr wall = accept-ACL)")
  local r3 = ipmi(1024, kid, res, m3, 32):tonumber()
  print(string.format("[ISO]   Connect syscall_ret=%s result=%s o1=%s o2=%s",
    hx32(r3), hx32(memory.read_dword(res)), hx32(memory.read_dword(o1)), hx32(memory.read_dword(o2))))
  local rv = memory.read_dword(res):tonumber()
  if r3 == 0 and rv < 0x80000000 then
    print("[ISO]   CONNECT ACCEPTED -> create+connect mechanism PROVEN end-to-end.")
  else
    print("[ISO]   Connect returned error (not a block) -> mechanism reaches server, server declined.")
  end
  print("[ISO] done (loader survived => no watchdog block)")
end
main()
