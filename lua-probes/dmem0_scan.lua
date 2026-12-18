-- Test the ownership-gap on /dev/dmem0 (SYSTEM container). READ-ONLY (prot=READ) — system memory, no writes.
-- If mappable, scan for GPU page tables (dense PTE pages), kernel pointers, and content.
syscall.resolve({ getpid=20, open=5, ioctl=54, mmap=0x1dd, munmap=73, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end
local BAD=num(uint64("0xffffffffffffffff"))
local F16R=num(uint64("0x0e000001"))  -- 16KB align, MAP_SHARED
local F2M =num(uint64("0x15000001"))
local fd
-- prot: try READ(1) first
local PROT=1
local function maps(off,size,flags)
  local va=uint64(syscall.mmap(0,size or 0x4000,PROT,flags or F16R,fd,uint64(off)))
  if num(va)==BAD or num(va)<=0 then return nil end
  return va
end

function main()
  p("[D0] pid=%d",num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  local pb=memory.alloc(0x20); memory.write_buffer(pb,"/dev/dmem0\0")
  fd=num(syscall.open(pb,2))
  if fd<0 then p("[D0] open dmem0 FAIL (%s)",errs()); return end
  p("[D0] /dev/dmem0 fd=%d",fd)

  -- probe mappability: try READ then RW at offset 0
  local va=maps(0)
  if not va then PROT=3; va=maps(0); if va then p("[D0] offset0 needs prot=RW") end end
  if not va then p("[D0] offset0 NOT mappable (%s) prot=%d",errs(),PROT); p("[D0] done"); return end
  p("[D0] offset0 MAP ok (prot=%d) sig=%s %s",PROT,hex(uint64(memory.read_qword(va))),hex(uint64(memory.read_qword(va+8))))
  num(syscall.munmap(va,0x4000))

  -- find mappable top (64MB steps)
  local top=0; local o=0
  while o < num(uint64("0x400000000")) do
    local v=maps(o); if v then num(syscall.munmap(v,0x4000)); top=o else break end
    o=o+0x4000000
  end
  p("[D0] mappable top ~%#x (%.2f GB)",top, top/1073741824.0)

  -- dense scan 0..top for kernel ptrs + PTE pages + content
  local ZERO=string.rep("\0",0x40000)
  local hot=0; local totk,totpte=0,0
  o=0
  while o<=top do
    local v=maps(o,0x200000,F2M)
    if v then
      local content=false
      for c=0,0x200000-1,0x40000 do local s=memory.read_buffer(v+c,0x40000); if s~=ZERO then content=true break end end
      if content then
        hot=hot+1
        local kh,pd,firstk=0,0,nil
        for pg=0,0x200000-1,0x1000 do
          local s=memory.read_buffer(v+pg,0x1000); local i=1; local valid=0
          while i+7<=#s do local b1,b2,b3,b4,b5,b6,b7,b8=s:byte(i,i+7)
            if b8==0xff and b7==0xff and b6==0xff and b5==0xff and b4>=0x80 then kh=kh+1
              if not firstk then firstk=string.format("ffffffff%08x",b1+b2*0x100+b3*0x10000+b4*0x1000000) end end
            if (b1%2)==1 and b8==0 and (b4~=0 or b5~=0 or b6~=0) then valid=valid+1 end
            i=i+8 end
          if valid>=200 then pd=pd+1 end
        end
        totk=totk+kh; totpte=totpte+pd
        p("[D0] HOT %#x kVA=%d densePTE=%d firstKVA=%s sig=%s",o,kh,pd,tostring(firstk),hex(uint64(memory.read_qword(v))))
      end
      num(syscall.munmap(v,0x200000))
    end
    o=o+0x200000
    if (o % 0x20000000)==0 then p("[D0] ..%#x (hot=%d kVA=%d PTE=%d)",o,hot,totk,totpte) end
  end
  p("[D0] scan done: hot=%d totalKVA=%d totalPTE=%d",hot,totk,totpte)
  p("[D0] done")
end
main()
