-- F1 blockpool bind + FAULT-SAFE readability (remote_lua_loader, PS5 Slim 14.00, game process).
--
-- Prior run (bp_bringup) proved: expand succeeds (free_blocks=32) and mmap(0x33) returns a canonical
-- base in the game process -- the WebKit ENOMEM/aperture wall is GONE. It then CRASHED because it
-- CPU-read the reservation before a block was bound. Fix: (1) add the missing blockpool_map(0x28e) to
-- bind pool slot 0, (2) probe readability via write() copyin (fault-protected -> EFAULT, NOT SIGSEGV),
-- so NO direct dereference of the mapping ever happens. This CANNOT crash the game.
--
-- Sequence: blockpool_open -> expand -> mmap(0x33) -> blockpool_map(base,0x10000,0x33,0,0)
--           -> write(sockpair, base, 8) to test CPU-readability safely -> read it back for content.
--
-- Run: python3 send_lua.py 192.168.48.93 9026 bp_map.lua   (relaunch game+loader first)

syscall.resolve({
  getpid = 20, close = 6, ioctl = 0x36, mmap = 0x1dd, write = 4, read = 3,
  socketpair = 135, blockpool_open = 0x28d, blockpool_map = 0x28e,
})

local O_RDWR, MAP_SHARED = 2, 1
local PROT_33 = 0x33
local AF_UNIX, SOCK_STREAM = 1, 1
local BP_EXPAND = 0xc020a801
local N, BLOCK_LEN = 0x200000, 0x10000
local GPUVA_HI = 0x5000000000

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function zero(p, n) for i = 0, n - 1, 8 do memory.write_qword(p + i, 0) end end
local function hexq(v) return string.format("0x%x", v) end

function main()
  print("[BPM] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))

  -- fault-safe read channel: write(sv0, addr, n) does a kernel copyin from addr -> EFAULT if bad.
  local sv = memory.alloc(8); zero(sv, 8)
  if num(syscall.socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) ~= 0 then
    print("[BPM] socketpair FAILED err=" .. errstr()); return
  end
  local sv0, sv1 = num(memory.read_dword(sv)), num(memory.read_dword(sv + 4))

  local bfd = num(syscall.blockpool_open(0))
  if not (bfd >= 0 and bfd < 0x10000) then print("[BPM] blockpool_open FAILED err=" .. errstr()); return end

  local xp = memory.alloc(0x20); zero(xp, 0x20)
  memory.write_qword(xp + 0x00, N)
  memory.write_qword(xp + 0x10, GPUVA_HI)
  local er = num(syscall.ioctl(bfd, BP_EXPAND, xp))
  print("[BPM] bp_fd=" .. bfd .. " expand_ret=" .. er .. " err=" .. errstr())

  local base = num(syscall.mmap(0, N, PROT_33, MAP_SHARED, bfd, 0))
  print("[BPM] mmap_base=" .. hexq(base) .. " err=" .. errstr())
  if not (base > 0 and base < 0x800000000000) then print("[BPM] mmap FAILED — stop"); return end

  -- bind pool slot 0 at base. NOTE: blockpool_map prot is NOT 0x33 (that's mmap/fo_mmap's gate);
  -- sys_blockpool_map(0x80bb8de0) validates prot against mask {0,3,0xA} -> must be 3 (CPU R/W). GPU
  -- bits go in the flags arg (masked &0x33). 0x33 here -> EINVAL (decompile-confirmed 2026-12-04).
  local mr = num(syscall.blockpool_map(base, BLOCK_LEN, 3, 0, 0))
  print("[BPM] blockpool_map ret=" .. mr .. " err=" .. errstr())

  -- FAULT-SAFE readability probe: copyin from base via write(). -1 = EFAULT (not CPU-readable), no crash.
  local wret = num(syscall.write(sv0, base, 8))
  print("[BPM] write(copyin base,8) ret=" .. wret .. " err=" .. errstr() ..
        "  (8=CPU-READABLE; -1/EFAULT=mapped-but-not-CPU-readable)")
  if wret == 8 then
    local rb = memory.alloc(8); zero(rb, 8)
    num(syscall.read(sv1, rb, 8))
    print("[BPM] page[0]=" .. hexq(num(memory.read_qword(rb))))
  end

  -- fault-safe WRITABILITY probe: read(sv, into base) copies out TO base -> EFAULT if not writable.
  -- (Only if readable, to keep signal: write a known 8 bytes into the socket, then read() into base.)
  if wret == 8 then
    local src = memory.alloc(8); memory.write_qword(src, 0x4141414141414141)
    num(syscall.write(sv0, src, 8))
    local rr = num(syscall.read(sv1, base, 8))   -- kernel copyout to base; EFAULT if RO
    print("[BPM] read(copyout ->base,8) ret=" .. rr .. " err=" .. errstr() ..
          "  (8=CPU-WRITABLE => F1 substrate live)")
  end

  print("[BPM] done — bp_fd=" .. bfd .. " base=" .. hexq(base) .. " map_ret=" .. mr)
end

main()
