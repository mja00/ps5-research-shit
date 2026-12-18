-- Diagnostic: which /dev/dmemN + which alloc ioctl + which memtype does the sandbox permit?
-- AllocateMainDirectMemory=0xC0288011 args40:[0x10]=size [0x18]=align [0x20]=memtype -> out args[0]
-- AllocateDirectMemory    =0xC0288001 args40:[0]=searchStart [8]=searchEnd [0x10]=len [0x18]=align [0x20]=memtype -> out args[0]
syscall.resolve({ getpid=20, open=5, close=6, ioctl=54, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end

function main()
  p("[SW] pid=%d", num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  local SIZE=0x4000
  for n=0,2 do
    local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf, string.format("/dev/dmem%d\0", n))
    local fd=num(syscall.open(pbuf,2))
    if fd<0 then p("[SW] dmem%d open FAIL err=%s", n, errs())
    else
      p("[SW] dmem%d fd=%d", n, fd)
      for _,mt in ipairs({0,1,3,6,10}) do
        -- Main
        local a=memory.alloc(0x40); for i=0,7 do memory.write_qword(a+i*8,0) end
        memory.write_qword(a+0x10,SIZE); memory.write_qword(a+0x18,SIZE); memory.write_dword(a+0x20,mt)
        local r1=num(syscall.ioctl(fd,0xC0288011,a))
        local out1=memory.read_qword(a)
        -- Regular
        local b=memory.alloc(0x40); for i=0,7 do memory.write_qword(b+i*8,0) end
        memory.write_qword(b+0x00,0); memory.write_qword(b+0x08,uint64("0xFFFFFFFFFF"))
        memory.write_qword(b+0x10,SIZE); memory.write_qword(b+0x18,SIZE); memory.write_dword(b+0x20,mt)
        local r2=num(syscall.ioctl(fd,0xC0288001,b))
        local out2=memory.read_qword(b)
        p("[SW] dmem%d mt=%2d  Main ret=%d(%s) out=%s | Reg ret=%d(%s) out=%s",
          n, mt, r1, r1==0 and "OK" or errs(), hex(out1), r2, r2==0 and "OK" or errs(), hex(out2))
      end
      syscall.close(fd)
    end
  end
  p("[SW] done")
end
main()
