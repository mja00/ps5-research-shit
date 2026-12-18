-- Read our process authid via sys_get_authinfo(0x24b). Submit gate needs authid ==
-- 0x4800000000000009 or 0x480100000000002C. Dump the authinfo buffer and flag matches.
syscall.resolve({ getpid=20, get_authinfo=0x24b })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end

function main()
  local pid=num(syscall.getpid()); p("[AU] pid=%d", pid)
  local buf=memory.alloc(0x100); for i=0,31 do memory.write_qword(buf+i*8,0) end
  local r=num(syscall.get_authinfo(pid, buf))
  p("[AU] get_authinfo ret=%d err=%s", r, errs())
  local g1=uint64("0x4800000000000009"); local g2=uint64("0x480100000000002C")
  for i=0,15 do
    local w=memory.read_qword(buf+i*8)
    local m = (num(w)==num(g1) or num(w)==num(g2)) and "  <== SUBMIT-AUTHID MATCH" or ""
    if num(w)~=0 or i<4 then p("[AU] +%#04x = %s%s", i*8, hex(w), m) end
  end
  p("[AU] done")
end
main()
