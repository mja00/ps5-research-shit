-- Empirically find the working sys_mmap_dmem(0x274) uap layout using a valid directMemStart from dmem1.
syscall.resolve({ getpid=20, open=5, close=6, ioctl=54, mmap_dmem=0x274, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end
local SIZE=0x4000

local function alloc1()
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  local fd=num(syscall.open(pbuf,2)); if fd<0 then return -1 end
  local a=memory.alloc(0x40); for i=0,7 do memory.write_qword(a+i*8,0) end
  memory.write_qword(a+0x10,SIZE); memory.write_qword(a+0x18,SIZE); memory.write_dword(a+0x20,1)
  if num(syscall.ioctl(fd,0xC0288011,a))~=0 then return -1 end
  return fd, memory.read_qword(a)
end

function main()
  num(syscall.set_chicken_switches(1))
  local fd,P=alloc1(); if fd<0 then p("[MS] alloc fail %s",errs()); return end
  p("[MS] P=%s", hex(P))

  -- Layout A: kernel-struct [0]=start [8]=len [0x10]=name [0x18]=prot [0x20]=flags [0x28]=align
  for _,fl in ipairs({0,0x400,0x10,0x410,0x1}) do
    local u=memory.alloc(0x40); for i=0,7 do memory.write_qword(u+i*8,0) end
    memory.write_qword(u+0,P); memory.write_qword(u+8,SIZE)
    memory.write_dword(u+0x10,0xffffffff); memory.write_dword(u+0x18,3)
    memory.write_dword(u+0x20,fl); memory.write_qword(u+0x28,SIZE)
    local r=num(syscall.mmap_dmem(u))
    p("[MS] A flags=%#x ret=%d err=%s addr[0]=%s", fl, r, r==0 and "OK" or errs(), hex(memory.read_qword(u+0)))
  end

  -- Layout B: wrapper-order [0]=container(1) [8]=addrOut [0x10]=len [0x18]=prot [0x20]=flags|0x400 [0x28]=start [0x30]=align
  for _,ci in ipairs({1,0}) do
    local u=memory.alloc(0x40); for i=0,7 do memory.write_qword(u+i*8,0) end
    memory.write_qword(u+0,ci); memory.write_qword(u+8,0)
    memory.write_qword(u+0x10,SIZE); memory.write_dword(u+0x18,3)
    memory.write_dword(u+0x20,0x400); memory.write_qword(u+0x28,P); memory.write_qword(u+0x30,SIZE)
    local r=num(syscall.mmap_dmem(u))
    p("[MS] B ci=%d ret=%d err=%s addr[8]=%s", ci, r, r==0 and "OK" or errs(), hex(memory.read_qword(u+8)))
  end
  p("[MS] done")
end
main()
