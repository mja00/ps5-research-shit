-- Dense scan of the entire mappable DMEM carve (0..5GB) for ANY non-zero content.
-- Maps each 2MB window, reads it fully, uses C-fast string.find to detect content.
-- Reports every non-empty window; deep-scans them for kernel VAs + dense PTE pages.
syscall.resolve({ getpid=20, open=5, ioctl=54, mmap=0x1dd, munmap=73, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end
local BAD=num(uint64("0xffffffffffffffff"))
local fd
local WIN=0x200000
local FLAGS=num(uint64("0x15000001"))
local TOP=num(uint64("0x140000000"))   -- 5GB

local function trymap(off,size,flags)
  local va=uint64(syscall.mmap(0,size,3,flags,fd,uint64(off)))
  if num(va)==BAD or num(va)<=0 then return nil end
  return va
end

local function deep(va,base)
  local kh,pd={},{}
  for pg=0,WIN-1,0x1000 do
    local s=memory.read_buffer(va+pg,0x1000)
    local n=#s; local i=1; local valid=0
    while i+7<=n do
      local b1,b2,b3,b4,b5,b6,b7,b8=s:byte(i,i+7)
      if b8==0xff and b7==0xff and b6==0xff and b5==0xff and b4>=0x80 then
        if #kh<40 then local lo=b1+b2*0x100+b3*0x10000+b4*0x1000000
          kh[#kh+1]=string.format("+%#x: ffffffff%08x",base+pg+i-1,lo) end
      end
      if (b1%2)==1 and b8==0 and (b4~=0 or b5~=0 or b6~=0) then valid=valid+1 end
      i=i+8
    end
    if valid>=200 then pd[#pd+1]=string.format("+%#x pte_valid=%d",base+pg,valid) end
  end
  return kh,pd
end

function main()
  p("[DN] pid=%d",num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  fd=num(syscall.open(pbuf,2))
  p("[DN] fd=%d; dense scan 0..%#x in %#x windows",num(fd),TOP,WIN)
  local ZERO=string.rep("\0",0x40000)
  local hot={}
  local mapped,failed=0,0
  local o=0
  while o<TOP do
    local va=trymap(o,WIN,FLAGS)
    if va then
      mapped=mapped+1
      -- read in 256KB chunks, C-fast non-zero check
      local content=false
      for c=0,WIN-1,0x40000 do
        local s=memory.read_buffer(va+c,0x40000)
        if s~=ZERO then content=true break end
      end
      num(syscall.munmap(va,WIN))
      if content and o~=0 then hot[#hot+1]=o; p("[DN] HOT %#x",o) end
    else failed=failed+1 end
    o=o+WIN
    if (o % 0x10000000)==0 then p("[DN] ..%#x (mapped=%d fail=%d hot=%d)",o,mapped,failed,#hot) end
  end
  p("[DN] done scan: mapped=%d fail=%d hot(excl0)=%d",mapped,failed,#hot)
  for _,ho in ipairs(hot) do
    local va=trymap(ho,WIN,FLAGS)
    if va then local kh,pd=deep(va,ho); num(syscall.munmap(va,WIN))
      p("[DN] deep %#x kVA=%d densePTE=%d",ho,#kh,#pd)
      for _,h in ipairs(kh) do p("     %s",h) end
      for _,d in ipairs(pd) do p("     %s",d) end
    end
  end
  p("[DN] END")
end
main()
