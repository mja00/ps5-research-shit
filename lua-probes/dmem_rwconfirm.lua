-- Confirm UNPRIVILEGED WRITE to an UNOWNED DMEM offset hits real shared backing (not COW/private).
-- Two independent mmaps of the same unowned offset X; write via A, read via B.
syscall.resolve({ getpid=20, open=5, ioctl=54, mmap=0x1dd, munmap=73, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function p(...) print(string.format(...)) end
local BAD=num(uint64("0xffffffffffffffff"))
local F16=num(uint64("0x0e000001"))
local fd
local function maps(off) local va=uint64(syscall.mmap(0,0x4000,3,F16,fd,uint64(off))); if num(va)==BAD or num(va)<=0 then return nil end return va end

function main()
  p("[RW] pid=%d",num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  fd=num(syscall.open(pbuf,2))
  local X=0x20000000   -- unowned, was zero in dense scan
  local A=maps(X); local B=maps(X)
  if not A or not B then p("[RW] map fail A=%s B=%s",tostring(A),tostring(B)); return end
  p("[RW] offset %#x mapped twice: A=%s B=%s (we allocated NOTHING here)",X,hex(A),hex(B))
  p("[RW] pre:  A[0]=%s B[0]=%s",hex(uint64(memory.read_qword(A))),hex(uint64(memory.read_qword(B))))
  memory.write_qword(A, uint64("0xCAFEBABEDEADBEEF"))
  p("[RW] wrote 0xCAFEBABEDEADBEEF via A; read via B = %s",hex(uint64(memory.read_qword(B))))
  memory.write_qword(A, uint64("0x1122334455667788"))
  p("[RW] rewrote 0x1122334455667788 via A; read via B = %s",hex(uint64(memory.read_qword(B))))
  memory.write_qword(A, uint64(0))  -- restore
  p("[RW] restored 0; B=%s",hex(uint64(memory.read_qword(B))))
  num(syscall.munmap(A,0x4000)); num(syscall.munmap(B,0x4000))
  p("[RW] done")
end
main()
