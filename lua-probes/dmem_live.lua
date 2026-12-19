-- Is the offset-0 GPU PM4 buffer ACTIVELY churned by the GPU/driver (=> injected packets would execute)?
-- Snapshot 0x2000 qwords, delay, snapshot again, report how many changed + a few samples.
syscall.resolve({ getpid=20, open=5, ioctl=54, mmap=0x1dd, nanosleep=240, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function p(...) print(string.format(...)) end
local BAD=num(uint64("0xffffffffffffffff"))
local fd

local function snap(va, n)
  local t={}
  for i=0,n-1 do t[i]=memory.read_qword(va+i*8) end
  return t
end

function main()
  p("[LV] pid=%d", num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  fd=num(syscall.open(pbuf,2))
  local SIZE=0x40000
  local va=uint64(syscall.mmap(0,SIZE,3,0x12000001,fd,uint64(0)))
  if num(va)==BAD or num(va)<=0 then p("[LV] map fail"); return end
  local N=0x2000  -- 64KB window
  local a=snap(va,N)
  -- delay ~200ms via nanosleep
  local ts=memory.alloc(0x10); memory.write_qword(ts,0); memory.write_qword(ts+8,200*1000*1000)
  syscall.nanosleep(ts, 0)
  local b=snap(va,N)
  local changed=0; local samples={}
  for i=0,N-1 do
    if num(a[i])~=num(b[i]) then
      changed=changed+1
      if #samples<8 then samples[#samples+1]=string.format("+%#x:%s->%s", i*8, hex(a[i]), hex(b[i])) end
    end
  end
  p("[LV] changed qwords over ~200ms = %d / %d", changed, N)
  for _,s in ipairs(samples) do p("[LV]   %s", s) end
  p("[LV] verdict: %s", changed>0 and "LIVE (GPU actively using buffer)" or "static (not actively consumed here)")
  p("[LV] done")
end
main()
