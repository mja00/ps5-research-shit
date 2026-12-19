-- SAFE: dump the full SceKernelModuleInfo struct for libSceSystemService (via get_info 593).
-- Reads only our own alloc'd struct (syscall-filled) -> cannot fault. Goal: decode segment
-- table (addr/size/prot) to find a READABLE (non-XOM) segment and whether a DYNLIBDATA-style
-- metadata segment is mapped (so we can resolve 14.00 export RVAs by NID without reading .text).
-- Run: python3 ../remote_lua_loader/payloads/send_lua.py 192.168.48.93 9026 modinfo.lua

function main()
  syscall.resolve({ dynlib_get_list = 0x250, dynlib_get_info = 0x251 })
  local handles = memory.alloc(4 * 0x300); local cnt = memory.alloc(8)
  syscall.dynlib_get_list(handles, 0x300, cnt)
  local num = memory.read_qword(cnt):tonumber()
  local target, th
  for i = 0, num - 1 do
    local h = memory.read_dword(handles + i * 4):tonumber()
    local info = memory.alloc(0x200); memory.write_qword(info, 0x160)
    if syscall.dynlib_get_info(h, info):tonumber() == 0
       and memory.read_null_terminated_string(info + 8) == "libSceSystemService.sprx" then
      target = info; th = h; break
    end
  end
  if not target then print("[MI] not found"); return end
  print(string.format("[MI] libSceSystemService handle=0x%x", th))
  -- dump qwords 0..0x1f of the 0x160 struct; name is at +8 (skip-ish), segments near +0x108
  for off = 0x100, 0x160, 8 do
    print(string.format("[MI] +0x%03x = 0x%016x", off, memory.read_qword(target + off):tonumber()))
  end
end
main()
