-- F1 blockpool CPU-mapping combo probe (remote_lua_loader, PS5 Slim 14.00, game process).
--
-- bp_map proved: expand+mmap(0x33)+blockpool_map(prot=3,flags=0) all return 0, but the bound block
-- is NOT CPU-readable (write-copyin EFAULT). Decompile of the bind (sub_80BB9010) shows the CPU-side
-- mapping (sub_80AFDF70) fires ONLY when the FLAGS arg has CPU bits: v79 = (flags & 3) << 24. flags=0
-- installs no CPU PTE -> the fix is flags=3 (CPU R/W). This tests a few (prot,flags) combos in ONE run.
--
-- FAULT-SAFE: readability/writability via write()/read() copyin/copyout only -> EFAULT, never SIGSEGV.
-- Run: python3 send_lua.py 192.168.48.93 9026 bp_cpumap.lua

syscall.resolve({
  getpid = 20, close = 6, ioctl = 0x36, mmap = 0x1dd, write = 4, read = 3,
  socketpair = 135, blockpool_open = 0x28d, blockpool_map = 0x28e,
})

local MAP_SHARED, PROT_MMAP = 1, 0x33
local AF_UNIX, SOCK_STREAM = 1, 1
local BP_EXPAND = 0xc020a801
local N, BLOCK_LEN, GPUVA_HI = 0x200000, 0x10000, 0x5000000000

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function zero(p, n) for i = 0, n - 1, 8 do memory.write_qword(p + i, 0) end end
local function hexq(v) return string.format("0x%x", v) end

local SV = memory.alloc(8); zero(SV, 8)
local function sv0() return num(memory.read_dword(SV)) end
local function sv1() return num(memory.read_dword(SV + 4)) end

-- fault-safe read: copyin from addr via write(); on success return the 8 bytes, else nil. Balanced.
local function safe_read(addr)
  if num(syscall.write(sv0(), addr, 8)) ~= 8 then return nil end
  local rb = memory.alloc(8); zero(rb, 8)
  syscall.read(sv1(), rb, 8)
  return num(memory.read_qword(rb))
end

-- fault-safe write test: copyout to addr via read(); returns true if 8 bytes landed. Balanced.
local function safe_write(addr)
  local src = memory.alloc(8); memory.write_qword(src, 0x4242424242424242)
  syscall.write(sv0(), src, 8)
  return num(syscall.read(sv1(), addr, 8)) == 8
end

local function try(prot, flags)
  local bfd = num(syscall.blockpool_open(0))
  if not (bfd >= 0 and bfd < 0x10000) then return "bp_open_fail" end
  local xp = memory.alloc(0x20); zero(xp, 0x20)
  memory.write_qword(xp + 0x00, N); memory.write_qword(xp + 0x10, GPUVA_HI)
  syscall.ioctl(bfd, BP_EXPAND, xp)
  local base = num(syscall.mmap(0, N, PROT_MMAP, MAP_SHARED, bfd, 0))
  if not (base > 0 and base < 0x800000000000) then syscall.close(bfd); return "mmap_fail" end
  local mr = num(syscall.blockpool_map(base, BLOCK_LEN, prot, flags, 0))
  local r = "map=" .. mr
  if mr == 0 then
    local v = safe_read(base)
    if v then
      r = r .. " READABLE page0=" .. hexq(v) .. " writable=" .. tostring(safe_write(base)) .. " base=" .. hexq(base)
    else
      r = r .. " not-cpu-readable"
    end
  end
  syscall.close(bfd)
  return r
end

function main()
  print("[CM] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
  if num(syscall.socketpair(AF_UNIX, SOCK_STREAM, 0, SV)) ~= 0 then print("[CM] socketpair FAIL"); return end
  local combos = { {3, 3}, {3, 0x33}, {0, 3}, {0xA, 3}, {3, 0x13} }
  for _, c in ipairs(combos) do
    print(string.format("[CM] prot=%d flags=0x%x -> %s", c[1], c[2], try(c[1], c[2])))
  end
  print("[CM] done")
end

main()
