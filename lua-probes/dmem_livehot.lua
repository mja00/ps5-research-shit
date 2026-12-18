-- Liveness diff across all non-empty carve regions found by dense scan.
-- Any region that changes over time = a live deputy buffer (GPU/display ring) consuming it.
syscall.resolve({ getpid=20, open=5, ioctl=54, mmap=0x1dd, munmap=73, set_chicken_switches=0x283, nanosleep=240 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end
local BAD=num(uint64("0xffffffffffffffff"))
local fd, ts
local REGIONS={0x0,0x400000,0x800000,0xc00000,0x1000000,0x10000000,0x10200000,0x10400000,0x10c00000,0x11600000,0x11e00000,0x12600000}
local WATCH=0x20000  -- 128KB per region

local function nsleep_ms(ms)
  memory.write_qword(ts,uint64(0)); memory.write_qword(ts+8,uint64(ms*1000000)); num(syscall.nanosleep(ts,0))
end

function main()
  p("[LH] pid=%d",num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  ts=memory.alloc(0x20)
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  fd=num(syscall.open(pbuf,2))
  p("[LH] fd=%d; watching %d regions x %#x over ~2s",num(fd),#REGIONS,WATCH)
  for _,base in ipairs(REGIONS) do
    local va=uint64(syscall.mmap(0,WATCH,3,num(uint64("0x11000001")),fd,uint64(base)))  -- 128KB, align 17
    if num(va)==BAD or num(va)<=0 then p("[LH] %#x map fail",base)
    else
      local snap=memory.read_buffer(va,WATCH)
      local chg,samples=0,0
      for it=1,20 do
        nsleep_ms(100)
        local cur=memory.read_buffer(va,WATCH)
        samples=samples+1
        if cur~=snap then
          -- count changed qwords & show first
          local i=1; local first=nil
          while i+7<=#cur do
            local d=false
            for k=0,7 do if cur:byte(i+k)~=snap:byte(i+k) then d=true break end end
            if d then chg=chg+1; if not first then first=i-1 end end
            i=i+8
          end
          if first then p("[LH] %#x LIVE: %d qwords changed, first +%#x",base,chg,first) end
          snap=cur
          break
        end
      end
      if chg==0 then p("[LH] %#x static (%d samples)",base,samples) end
      num(syscall.munmap(va,WATCH))
    end
  end
  p("[LH] done")
end
main()
