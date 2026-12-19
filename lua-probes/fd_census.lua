-- Census the game's whole fd table: fstat each fd, bucket by vnode type, find ranges.
-- Tells us what the ~13.8k baseline fds are and whether a big block is safely closeable.
-- FreeBSD stat: st_dev@0, st_ino@8, st_nlink@16, st_mode@24 (uint16). S_IFMT=0xF000.
syscall.resolve({ getpid = 20, fstat = 189 })
local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function p(...) print(string.format(...)) end

local S = { [0x1000]="fifo", [0x2000]="chr", [0x4000]="dir", [0x6000]="blk",
            [0x8000]="reg", [0xA000]="lnk", [0xC000]="sock" }

function main()
  p("[FDC] pid=%d", num(syscall.getpid()))
  local sb = memory.alloc(0x100)
  local MAX = 14100
  local counts = {}       -- type -> count
  local firstfd = {}      -- type -> first fd
  local lastfd = {}       -- type -> last fd
  local open, hi = 0, -1
  for fd = 0, MAX do
    memory.write_qword(sb + 24, 0)
    if num(syscall.fstat(fd, sb)) == 0 then
      open = open + 1; hi = fd
      local mode = num(memory.read_dword(sb + 24)) % 0x10000   -- st_mode is low 16 bits
      local ifmt = mode - (mode % 0x1000)   -- clear low 12 bits -> S_IFMT (mode & 0xF000)
      local name = S[ifmt] or ("?0x" .. string.format("%x", ifmt))
      counts[name] = (counts[name] or 0) + 1
      if not firstfd[name] then firstfd[name] = fd end
      lastfd[name] = fd
    end
  end
  p("[FDC] open=%d highest_fd=%d", open, hi)
  for name, c in pairs(counts) do
    p("[FDC] %-8s count=%d range=[%d..%d]", name, c, firstfd[name], lastfd[name])
  end
  p("[FDC] done")
end
main()
