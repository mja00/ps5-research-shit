-- F7 viability diagnostic: does a /dev/dce softc ALREADY exist for this game pid?
-- f_attach does the softc lookup BY CALLING PID. If EV_ADD(sel6,-13) succeeds WITHOUT us opening /dev/dce,
-- a softc pre-exists => the GAME holds dce open => our close() can never drive refcount->0 => F7 UAF unfreeable
-- in this process (explains f7_fire: EV_ADD 48/48 + EV_ENABLE 48/48, no free, no crash). (== WebKit dce_f7ref.)
-- Run: python3 send_lua.py 192.168.48.93 9026 f7_diag.lua
syscall.resolve({ getpid = 20, open = 5, close = 6, kqueue = 362, kevent = 363 })
local DCE_FILTER, SEL = 0xfff3, 6
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function zero(p,n) for i=0,n-1,8 do memory.write_qword(p+i,0) end end
local function cstr(s) local p=memory.alloc(#s+1); for i=1,#s do memory.write_byte(p+i-1,s:byte(i)) end; memory.write_byte(p+#s,0); return p end
local function mk(p,key,flags) zero(p,32); memory.write_dword(p,key); memory.write_dword(p+4,SEL*0x10000); memory.write_word(p+8,DCE_FILTER); memory.write_word(p+10,flags) end

function main()
  print("[DG] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
  local kev = memory.alloc(32)

  -- (1) NO-OPEN EV_ADD: fresh kqueue, do NOT open /dev/dce ourselves.
  local kq1 = num(syscall.kqueue())
  mk(kev, 1, 1)  -- EV_ADD
  local noopen = num(syscall.kevent(kq1, kev, 1, 0, 0, 0))
  print("[DG] no-open EV_ADD = " .. noopen .. "  => " ..
        (noopen == 0 and "softc PRE-EXISTS (game holds dce; F7 unfreeable here)" or "no pre-existing softc (-1 expected if F7 viable)"))
  syscall.close(kq1)

  -- (2) WITH our own open: EV_ADD should work either way.
  local dce = num(syscall.open(cstr("/dev/dce"), 2, 0))
  local kq2 = num(syscall.kqueue())
  mk(kev, 2, 1)
  local withopen = num(syscall.kevent(kq2, kev, 1, 0, 0, 0))
  print("[DG] dce_fd=" .. dce .. " with-open EV_ADD = " .. withopen)
  syscall.close(kq2)
  syscall.close(dce)
  print("[DG] done")
end
main()
