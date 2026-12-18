-- Find the LIVE GPU region: coarse-scan aperture, bulk-read a fingerprint per window, delay, re-read;
-- report windows whose content changes = actively used by GPU.
syscall.resolve({ getpid=20, open=5, ioctl=54, mmap=0x1dd, nanosleep=240, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function p(...) print(string.format(...)) end
local BAD=num(uint64("0xffffffffffffffff"))
local SIZE=0x40000
local fd
local function mapP(off) return uint64(syscall.mmap(0,SIZE,3,0x12000001,fd,off)) end
local function valid(a) return num(a)~=BAD and num(a)>0 end

function main()
  p("[LS] pid=%d", num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  fd=num(syscall.open(pbuf,2))
  local step=uint64("0x8000000")  -- 128MB
  local wins={}
  for i=0,47 do
    local off=step*i
    local va=mapP(off)
    if valid(va) then wins[#wins+1]={off=off, va=va, a=memory.read_buffer(va,0x400)} end
  end
  p("[LS] mapped=%d, delay 300ms", #wins)
  local ts=memory.alloc(0x10); memory.write_qword(ts,0); memory.write_qword(ts+8,300*1000*1000)
  syscall.nanosleep(ts,0)
  local live=0
  for _,w in ipairs(wins) do
    local b=memory.read_buffer(w.va,0x400)
    if b~=w.a then live=live+1; p("[LS] LIVE off=%s va=%s", hex(w.off), hex(w.va)) end
  end
  p("[LS] live=%d / %d  %s", live, #wins, live>0 and "(found churning region)" or "(none churned; GPU idle or ring elsewhere)")
  p("[LS] done")
end
main()
