-- Decisive: does the sandbox pass the /dev/gc submit gate (authid 0x48..0009/..002C + gc state)?
-- Fire ioctl(0xC010810A) with a benign (null IB) arg. ret==1 => gate blocked. A GPU error
-- (0x80.. / 2152464385/389/403) => gate PASSED, submit path reachable (only the IB was bad).
syscall.resolve({ getpid=20, open=5, close=6, ioctl=54 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end

function main()
  local pid=num(syscall.getpid()); p("[GS] pid=%d", pid)
  local b=memory.alloc(0x20); memory.write_buffer(b,"/dev/gc\0")
  local fd=num(syscall.open(b,2)); p("[GS] /dev/gc fd=%d", fd)
  if fd<0 then return end
  -- correct submit cmd = 0xC018810A (0x18/24-byte arg): [0]=pid(dword) [8]=ib size dwords [0x10]=ib gpu va
  local a=memory.alloc(0x40); for i=0,7 do memory.write_qword(a+i*8,0) end
  memory.write_dword(a+0, pid)
  memory.write_dword(a+8, 2)      -- small size
  memory.write_qword(a+0x10, 0)   -- gpu va 0 (benign/bad)
  local r=num(syscall.ioctl(fd, 0xC018810A, a))
  p("[GS] submit ioctl ret=%d (0x%x) err=%s", r, r<0 and (r+0x100000000) or r, errs())
  p("[GS] interpret: ret==1 => GATE BLOCKED (authid/state); big GPU err => GATE PASSED, path open")
  p("[GS] done")
end
main()
