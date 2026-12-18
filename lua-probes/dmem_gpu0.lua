-- Dump the offset-0 GPU control block widely (256KB) to find ring buffers, pointers, GPU VM structures.
-- size 0x40000 -> alignshift 18 -> flags 1|(18<<24)=0x12000001.
syscall.resolve({ getpid=20, open=5, ioctl=54, mmap=0x1dd, munmap=73, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end
local BAD=num(uint64("0xffffffffffffffff"))
local fd

function main()
  p("[G0] pid=%d", num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  fd=num(syscall.open(pbuf,2))
  local SIZE=0x40000
  local va=uint64(syscall.mmap(0,SIZE,3,0x12000001,fd,uint64(0)))
  if num(va)==BAD or num(va)<=0 then p("[G0] map fail %s",errs()); return end
  p("[G0] offset0 mapped %#x bytes at VA=%s", SIZE, hex(va))
  local nz=0
  for off=0,SIZE-8,8 do
    local w=memory.read_qword(va+off)
    if num(w)~=0 then
      nz=nz+1
      -- flag pointer-ish (high bits set) vs value
      local v=num(w)
      local tag=""
      if v>=num(uint64("0xffffffff00000000")) then tag=" <ptr/0xffff..>"
      elseif v>=num(uint64("0x100000000")) and v<num(uint64("0x1000000000")) then tag=" <dmem-off?>" end
      if nz<=48 then p("[G0] +%#06x = %s%s", off, hex(w), tag) end
    end
  end
  p("[G0] nonzero qwords in 256KB = %d", nz)
  p("[G0] done")
end
main()
