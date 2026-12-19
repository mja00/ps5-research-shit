-- Game-process reachability triage (remote_lua_loader, PS5 Slim 14.00, same console as galberik).
--
-- Every EPERM/MAC wall in the galberik audit was WebCore-sandbox-specific. This probe re-tests the
-- reopened-candidate avenues from the WIDER game-process sandbox, to pick the 14.00 kernel-exploit path.
-- NON-DESTRUCTIVE: open()/setsockopt()/virtual_query only; closes every fd it opens; no writes to kernel
-- objects, no UAF, cannot panic. Errno is read directly via get_error_string() (no carrier needed here).
--
-- Decisive signals:
--   [DEV] /dev/ajm OPEN   -> the reopened PRIZE: ajm ioctl aimable-index read becomes testable (WebKit was EPERM)
--   [DEV] /dev/dmem0 OPEN -> DMEM->computed-DMAP linchpin back in play (WebKit CPU-map was EPERM)
--   [SOCK] IPV6_HOPOPTS ret=0/EINVAL (not EPERM) -> priv_check 0x1f9 passes -> 2048-zone persistent holder (F6 reclaim)
--   [VQ]  virtual_query ret=0 -> phys disclosure of our own pages (WebKit got sandbox EINVAL)
--
-- Run: python3 send_lua.py 192.168.48.93 9026 reach1.lua   (from the remote_lua_loader repo)

syscall.resolve({
  getpid = 20, open = 5, close = 6, ioctl = 54, mmap = 0x1dd, munmap = 73,
  socket = 0x61, setsockopt = 0x69, getsockopt = 0x76, virtual_query = 0x23c,
})

local O_RDWR = 2
local AF_INET6, SOCK_DGRAM = 28, 2
local IPPROTO_IPV6 = 41
local IPV6_HOPOPTS, IPV6_RTHDR = 49, 51   -- console-proven values from galberik

local function num(x)
  if type(x) == "number" then return x end
  return x:tonumber()
end

local function errstr()
  if get_error_string then return tostring(get_error_string()) end
  return "?"
end

local function cstr(s)
  local p = memory.alloc(#s + 1)
  for i = 1, #s do memory.write_byte(p + i - 1, s:byte(i)) end
  memory.write_byte(p + #s, 0)
  return p
end

local function ok_fd(n) return n >= 0 and n < 0x10000 end

-- Reopened-candidate device nodes. ajm/ajmi first (the prize: a visual novel drives audio decode).
local DEVS = {
  "/dev/ajm", "/dev/ajmi",
  "/dev/dce", "/dev/dmem0", "/dev/dmem1",
  "/dev/hid", "/dev/gc", "/dev/gbase",
  "/dev/sbl_srv", "/dev/notification0", "/dev/camera", "/dev/av_control",
  "/dev/mem", "/dev/kmem",
}

function main()
  print("[REACH] game-process sweep  pid=" .. num(syscall.getpid()) .. "  fw=" .. tostring(FW_VERSION))

  local opened = {}
  for _, name in ipairs(DEVS) do
    local fd = num(syscall.open(cstr(name), O_RDWR, 0))
    if ok_fd(fd) then
      opened[#opened + 1] = name .. "=" .. fd
      print("[DEV] " .. name .. "  OPEN fd=" .. fd)
      syscall.close(fd)
    else
      print("[DEV] " .. name .. "  fail=" .. fd .. " err=" .. errstr())
    end
  end
  print("[DEV] opened=" .. #opened .. "  [" .. table.concat(opened, " ") .. "]")

  -- IPV6_HOPOPTS 2048 = priv_check 0x1f9 gate (WebKit EPERM). Valid-ish buf: hdr + Pad1 fill.
  local sd = num(syscall.socket(AF_INET6, SOCK_DGRAM, 0))
  if ok_fd(sd) then
    local LEN = 2048
    local buf = memory.alloc(LEN)
    for i = 0, LEN - 1 do memory.write_byte(buf + i, 0) end
    memory.write_byte(buf + 1, math.floor(LEN / 8) - 1)   -- Hdr Ext Len; rest 0 = Pad1 options (valid)
    local r = num(syscall.setsockopt(sd, IPPROTO_IPV6, IPV6_HOPOPTS, buf, LEN))
    print("[SOCK] IPV6_HOPOPTS(2048) ret=" .. r .. " err=" .. errstr() ..
          "  (EPERM=still gated; 0/EINVAL=priv passed, 2048-zone holder reopens)")
    local r2 = num(syscall.setsockopt(sd, IPPROTO_IPV6, IPV6_RTHDR, buf, 2040))
    print("[SOCK] IPV6_RTHDR(2040) ret=" .. r2 .. " err=" .. errstr() .. "  (control: WebKit got 0)")
    syscall.close(sd)
  else
    print("[SOCK] socket(AF_INET6) fail err=" .. errstr())
  end

  -- virtual_query on a known-mapped VA (eboot_base) -- WebKit got sandbox-attr EINVAL.
  local info = memory.alloc(0x100)
  local vr = num(syscall.virtual_query(eboot_base, 0, info, 0x100))
  print("[VQ] virtual_query(eboot_base) ret=" .. vr .. " err=" .. errstr() ..
        "  (0=reopened phys/offset disclosure; EINVAL=still sandbox-gated)")

  print("[REACH] done")
end

main()
