-- Weird/non-classic jailbreak hunt: SAFE reachability+gate probe of leftover debug/Sony-special syscalls.
-- (remote_lua_loader, PS5 Slim 14.00, game process. Run: python3 send_lua.py 192.168.48.93 9026 weird_syscall_reach.lua)
--
-- Scope = READ/LEAK + validating setters ONLY. test_debug_rwmem(0x26b) and mdbg_call(0x23d) are DELIBERATELY
-- EXCLUDED: they do real kernel memory work; firing them blind-aimed can hard-crash the (unkillable) game.
-- Wait for the static signatures before touching those.
--
-- Classify each by ret + errno:
--   ENOSYS(78)          -> syscall absent / wrong number
--   EPERM(1)/EACCES(13) -> present but privilege-gated (walled for us)
--   else (0/EINVAL(22)/EFAULT(14)/...) -> DISPATCHED + ungated = reachable (green)
-- get_authinfo / get_proc_type_info: if ret==0 and the buffer fills, we also LEAK content (dump it).

syscall.resolve({
  getpid = 20,
  get_authinfo = 0x24b,
  get_proc_type_info = 0x264,
  mac_get_proc = 0x180, mac_set_proc = 0x181,
  budget_get = 0x23c, budget_set = 0x23b,
})

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function zero(p, n) for i = 0, n - 1, 8 do memory.write_qword(p + i, 0) end end

local function report(tag, ret)
  print(string.format("[WX] %-26s ret=%-7d err=%s", tag, ret, errstr()))
  return ret
end

local function hexdump(p, n)
  local out = {}
  for i = 0, n - 1, 8 do
    out[#out + 1] = string.format("%04x: %016x", i, num(memory.read_qword(p + i)))
  end
  return table.concat(out, "\n      ")
end

function main()
  local mypid = num(syscall.getpid())
  print("[WX] pid=" .. mypid .. " fw=" .. tostring(FW_VERSION))

  local buf = memory.alloc(0x200)

  -- (1) get_authinfo(pid, outbuf): PS4-era authid leak. Try self, 0, 1 to test cross-process leak.
  for _, pid in ipairs({ mypid, 0, 1 }) do
    zero(buf, 0x120)
    local r = report("get_authinfo pid=" .. pid, num(syscall.get_authinfo(pid, buf)))
    if r == 0 then
      print("      LEAK (0x88):\n      " .. hexdump(buf, 0x88))
    end
  end

  -- (2) get_proc_type_info(info): info[0]=size hint. Leak proc type/flags (incl. possible kptrs).
  zero(buf, 0x120)
  memory.write_qword(buf, 0x10)
  local r = report("get_proc_type_info", num(syscall.get_proc_type_info(buf)))
  if r == 0 then print("      LEAK (0x30):\n      " .. hexdump(buf, 0x30)) end

  -- (3) mac_get_proc(mac*): mac = {m_buflen, m_string}. Give a real 0x100 string buf -> leak label if ungated.
  zero(buf, 0x120)
  local sbuf = memory.alloc(0x100); zero(sbuf, 0x100)
  memory.write_qword(buf, 0x100)          -- m_buflen
  memory.write_qword(buf + 8, sbuf)       -- m_string
  r = report("mac_get_proc", num(syscall.mac_get_proc(buf)))
  if r == 0 then print("      LABEL: " .. hexdump(sbuf, 0x40)) end

  -- (4) GATE-ONLY (null/zero args -> validate-and-bail; no memory touched): the setters.
  report("mac_set_proc(null)", num(syscall.mac_set_proc(0)))
  report("budget_get(0,0)", num(syscall.budget_get(0, 0)))
  report("budget_set(0,0,0)", num(syscall.budget_set(0, 0, 0)))

  print("[WX] DONE. Green = not ENOSYS/EPERM. Any ret==0 leak above is a live info-leak finding.")
end

main()
