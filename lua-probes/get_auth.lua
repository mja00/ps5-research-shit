-- Leak our process authid (ucred+0x58) and cap bits 60-62 (ucred+0x60) via get_authinfo (sc587).
-- Answers: (1) is authid bit 0 set? (the S1 cap-62 write condition byte[ucred+0x58]&1)
--          (2) current cap-62 state (verification oracle for the S1 write).
-- sys_get_authinfo(pid, outbuf136): pid=0 => self; unpriv path copies authid (if whitelisted) to buf[0],
--   (ucred+0x60 & 0x7000000000000000) to buf[1]. NON-DESTRUCTIVE.
-- Run: python3 send_lua.py 192.168.48.93 9026 get_auth.lua

syscall.resolve({ getpid = 20, get_authinfo = 587 })

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end

function main()
  print("[AUTH] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
  local buf = memory.alloc(136)
  for i = 0, 135, 8 do memory.write_qword(buf + i, 0) end
  local r = num(syscall.get_authinfo(0, buf))
  print(string.format("[AUTH] get_authinfo(0,buf) ret=%d err=%s", r, errstr()))
  local authid = memory.read_qword(buf + 0)
  local caps   = memory.read_qword(buf + 8)
  print(string.format("[AUTH] authid (buf[0]) = 0x%016x", num(authid)))
  print(string.format("[AUTH] caps60_62 (buf[1]) = 0x%016x", num(caps)))
  print(string.format("[AUTH] authid bit0 (S1 condition) = %d  (1=odd => S1 cap-62 write FIRES)", num(authid) % 2))
  local caps_hi = num(memory.read_byte(buf + 8 + 7))
  print(string.format("[AUTH] caps MSB=0x%02x ; cap-62 set? %s", caps_hi, (caps_hi >= 0x40 and caps_hi < 0x80) and "YES" or "no"))
  -- dump first 32 bytes raw for context
  io.write("[AUTH] raw buf[0..3]: ")
  for i = 0, 3 do io.write(string.format("0x%016x ", num(memory.read_qword(buf + i*8)))) end
  print("")
  print("[AUTH] done")
end
main()
