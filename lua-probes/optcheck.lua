-- Diagnose which IPv6 sticky options accept a 56B buffer and what clean getsockopt len is.
syscall.resolve({ socket = 97, setsockopt = 105, getsockopt = 0x76, close = 6, getpid = 20 })
local AF_INET6, SOCK_DGRAM, IPPROTO_IPV6 = 0x1c, 2, 41
local VLEN = 56
local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end

local NAMES = { [49]="HOPOPTS", [50]="DSTOPTS", [51]="RTHDR", [57]="RTHDRDSTOPTS" }

-- RTHDR type 0, len 6 (56B), 3 addrs
local rthdr = memory.alloc(VLEN)
for i = 0, VLEN - 1 do memory.write_byte(rthdr + i, i >= 8 and 0xa1 or 0) end
memory.write_byte(rthdr + 1, 6); memory.write_byte(rthdr + 2, 0); memory.write_byte(rthdr + 3, 3)
-- opts header: nxt,len=6, PadN(type1,len52), zero fill
local opts = memory.alloc(VLEN); for i = 0, VLEN - 1 do memory.write_byte(opts + i, 0) end
memory.write_byte(opts + 1, 6); memory.write_byte(opts + 2, 1); memory.write_byte(opts + 3, VLEN - 4)

local out = memory.alloc(0x200); local lp = memory.alloc(4)
p("[OPT] pid=%d", num(syscall.getpid()))
for _, ot in ipairs({ 51, 49, 50, 57 }) do
  local s = num(syscall.socket(AF_INET6, SOCK_DGRAM, 0))
  local buf = (ot == 51) and rthdr or opts
  local r = num(syscall.setsockopt(s, IPPROTO_IPV6, ot, buf, VLEN))
  local se = errstr()
  memory.write_dword(lp, 0x200)
  local g = num(syscall.getsockopt(s, IPPROTO_IPV6, ot, out, lp))
  local len = num(memory.read_dword(lp))
  p("[OPT] %-12s set=%d(%s) get=%d len=%d", NAMES[ot], r, r ~= 0 and se or "ok", g, len)
  syscall.close(s)
end
-- also try RTHDR at a few sizes to find clean zone/len
p("[OPT] --- RTHDR size sweep ---")
for _, L in ipairs({ 24, 40, 56, 72, 88, 136, 152 }) do
  local b = memory.alloc(L)
  for i = 0, L - 1 do memory.write_byte(b + i, i >= 8 and 0xa1 or 0) end
  memory.write_byte(b + 1, math.floor(L / 8) - 1); memory.write_byte(b + 3, 1)
  local s = num(syscall.socket(AF_INET6, SOCK_DGRAM, 0))
  local r = num(syscall.setsockopt(s, IPPROTO_IPV6, 51, b, L))
  p("[OPT] RTHDR L=%d set=%d(%s)", L, r, r ~= 0 and errstr() or "ok")
  syscall.close(s)
end
p("[OPT] done")
