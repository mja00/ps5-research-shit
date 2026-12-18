-- F14 precondition test: does the GAME process hold SCE capability bit 62? (remote_lua_loader, 14.00)
--
-- F14 (/dev/hid ioctl 0xc0484851 sub-op 2) is a real unprivileged aimable OOB kernel read, but its deref
-- needs a LIVE type-0 HID class, registerable ONLY via ioctl 0x80084805, hard-gated by cap bit 62 (cred+0x60).
-- WebKit lacks cap 62 (console-confirmed: get_proc_type_info returned cap bit62 clear) -> F14 dead there.
-- The game process is a DIFFERENT, wider sandbox. If IT holds cap 62, we can register a type-0 class and
-- unlock the aimable kernel read. Decisive, cheap, non-crashing test:
--   (1) get_proc_type_info(612) -> proc type + cap flags for THIS process.
--   (2) open /dev/hid, fire the cap-62-gated register ioctl 0x80084805. Its gate fires BEFORE arg use, so a
--       zeroed arg is fine: EPERM(1) => no cap62 (F14 stays bounded); EINVAL/0/other => cap62 PRESENT = unlock.
-- Run: python3 send_lua.py 192.168.48.93 9026 hid_cap62.lua

syscall.resolve({
  getpid = 20, open = 5, close = 6, ioctl = 0x36, get_proc_type_info = 612,
})

local O_RDWR = 2
local HID_REGISTER   = 0x80084805
local HID_UNREGISTER = 0x80084806

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function zero(p, n) for i = 0, n - 1, 8 do memory.write_qword(p + i, 0) end end
local function hexq(v) return string.format("0x%x", v) end
local function cstr(s)
  local p = memory.alloc(#s + 1)
  for i = 1, #s do memory.write_byte(p + i - 1, s:byte(i)) end
  memory.write_byte(p + #s, 0); return p
end

function main()
  print("[C62] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))

  -- (1) proc type / cap flags. arg0=0 (self). Output goes to retval + maybe the buffer; dump both.
  local ob = memory.alloc(0x20); zero(ob, 0x20)
  local pt = num(syscall.get_proc_type_info(ob))
  print(string.format("[C62] get_proc_type_info ret=%s buf0=%s buf1=%s err=%s  (WebKit was type2/cap62-clear)",
    hexq(pt), hexq(num(memory.read_qword(ob))), hexq(num(memory.read_qword(ob + 8))), errstr()))

  -- (2) cap-62 register-ioctl gate test
  local hfd = num(syscall.open(cstr("/dev/hid"), O_RDWR, 0))
  print("[C62] hid_fd=" .. hfd .. " err=" .. errstr())
  if hfd >= 0 and hfd < 0x10000 then
    local a = memory.alloc(8); zero(a, 8)
    local rr = num(syscall.ioctl(hfd, HID_REGISTER, a))
    local re = errstr()
    print("[C62] register(0x80084805) ret=" .. rr .. " err=" .. re ..
          "  => " .. (re:find("Operation not permitted") and "EPERM = NO cap62 (F14 stays bounded)"
                       or "NOT EPERM = CAP62 PRESENT => F14 UNLOCKABLE"))
    local ur = num(syscall.ioctl(hfd, HID_UNREGISTER, a))
    print("[C62] unregister(0x80084806) ret=" .. ur .. " err=" .. errstr())
    syscall.close(hfd)
  end
  print("[C62] done")
end

main()
