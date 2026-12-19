-- REAL dmem map = regular mmap(0x1DD) on the /dev/dmemN fd, offset=directMemStart.
-- flags = MAP_SHARED(1) | MAP_ALIGNED(alignshift)<<24. For 0x4000 align -> 14<<24|1 = 0x0E000001.
syscall.resolve({ open=5, close=6, ioctl=54, mmap=0x1dd, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end
local SIZE=0x4000

function main()
  num(syscall.set_chicken_switches(1))
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  local fd=num(syscall.open(pbuf,2)); p("[M3] dmem1 fd=%d", fd)
  local a=memory.alloc(0x40); for i=0,7 do memory.write_qword(a+i*8,0) end
  memory.write_qword(a+0x10,SIZE); memory.write_qword(a+0x18,SIZE); memory.write_dword(a+0x20,1)
  if num(syscall.ioctl(fd,0xC0288011,a))~=0 then p("[M3] alloc fail %s",errs()); return end
  local P=memory.read_qword(a); p("[M3] P=%s", hex(P))

  local FLAGS = 0x0E000001
  local addr = num(syscall.mmap(0, SIZE, 3, FLAGS, fd, P))
  p("[M3] mmap(fd,off=P) ret=%s err=%s", hex(uint64(addr)), (num(uint64(addr))==num(uint64("0xffffffffffffffff")) or addr<0) and errs() or "OK")
  local A = uint64(addr)
  if num(A) ~= num(uint64("0xffffffffffffffff")) and num(A)>0 then
    local M=uint64("0x00000000A11CE001")
    memory.write_qword(A,M)
    p("[M3] marker rw A=%s read=%s match=%s", hex(A), hex(memory.read_qword(A)), tostring(num(memory.read_qword(A))==num(M)))
  end
  p("[M3] done")
end
main()
