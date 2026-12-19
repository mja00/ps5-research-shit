-- Map with the REAL sys_mmap_dmem layout decoded from sub_2B410:
-- uap[0]=addr_hint [8]=len [0x10]=prot [0x18]=flags|(alignshift<<24)|1 [0x20]=dmem_fd [0x28]=directMemStart
-- alignshift for 0x4000 = 14 (lzcnt(0x4000)^0x3F). addr_hint=0x200000000 (bit33, non-fixed).
syscall.resolve({ open=5, close=6, ioctl=54, mmap_dmem=0x274, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end
local SIZE=0x4000

function main()
  num(syscall.set_chicken_switches(1))
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  local fd=num(syscall.open(pbuf,2)); p("[M2] dmem1 fd=%d", fd)
  local a=memory.alloc(0x40); for i=0,7 do memory.write_qword(a+i*8,0) end
  memory.write_qword(a+0x10,SIZE); memory.write_qword(a+0x18,SIZE); memory.write_dword(a+0x20,1)
  if num(syscall.ioctl(fd,0xC0288011,a))~=0 then p("[M2] alloc fail %s",errs()); return end
  local P=memory.read_qword(a); p("[M2] P=%s", hex(P))

  local FLAGS = 0x0E000001  -- (alignshift=14)<<24 | 1
  for _,hint in ipairs({uint64("0x200000000"), uint64("0x880000000"), uint64(0)}) do
    local u=memory.alloc(0x40); for i=0,7 do memory.write_qword(u+i*8,0) end
    memory.write_qword(u+0x00, hint)
    memory.write_qword(u+0x08, SIZE)
    memory.write_dword(u+0x10, 3)         -- prot
    memory.write_dword(u+0x18, FLAGS)     -- flags'
    memory.write_qword(u+0x20, fd)        -- dmem fd
    memory.write_qword(u+0x28, P)         -- directMemStart
    local r=num(syscall.mmap_dmem(u))
    p("[M2] hint=%s ret=%d err=%s addr[0]=%s", hex(hint), r, r==0 and "OK" or errs(), hex(memory.read_qword(u+0)))
  end
  p("[M2] done")
end
main()
