-- EMPIRICAL resolution test (game process, 14.00). No static assumptions — print what actually works.
-- 1) raw sys_dynlib_dlsym on libkernel -> does it really ESRCH?
-- 2) raw dynlib_get_list/get_info -> module bases (libkernel base)
-- 3) report loader-provided globals (libkernel_base, LIBKERNEL_HANDLE)
-- Run: python3 /home/matta/.t3/projects/ps5-exploration/remote_lua_loader/payloads/send_lua.py 192.168.48.93 9026 dmem_resolve.lua
syscall.resolve({ getpid=20, getuid=24, is_in_sandbox=0x249, dlsym=0x24f, dynlib_get_list=0x250, dynlib_get_info=0x251 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end

function main()
  p("[RES] pid=%d uid=%d sandbox=%d", num(syscall.getpid()), num(syscall.getuid()), num(syscall.is_in_sandbox()))
  p("[RES] loader libkernel_base=%s LIBKERNEL_HANDLE=%s", tostring(libkernel_base and hex(libkernel_base) or "nil"), tostring(LIBKERNEL_HANDLE))

  -- 1) raw dlsym
  local nm = memory.alloc(0x40)
  memory.write_buffer(nm, "sceKernelMapDirectMemory\0")
  local out = memory.alloc(0x8); memory.write_qword(out,0)
  local rd = num(syscall.dlsym(LIBKERNEL_HANDLE or 0x2001, nm, out))
  p("[RES] raw dlsym(sceKernelMapDirectMemory) ret=%d err=%s out=%s", rd, errs(), hex(memory.read_qword(out)))

  -- 2) raw module enum
  local handles = memory.alloc(4*0x300)
  local cnt = memory.alloc(8); memory.write_qword(cnt,0)
  local rl = num(syscall.dynlib_get_list(handles, 0x300, cnt))
  if rl ~= 0 then p("[RES] dynlib_get_list FAILED ret=%d err=%s", rl, errs())
  else
    local n = memory.read_qword(cnt):tonumber()
    p("[RES] dynlib_get_list OK modules=%d", n)
    for i=0,n-1 do
      local h = memory.read_dword(handles+i*4):tonumber()
      local info = memory.alloc(0x200); memory.write_qword(info,0x160)
      local ri = num(syscall.dynlib_get_info(h, info))
      if ri==0 then
        local mnm = memory.read_null_terminated_string(info+8)
        local base = memory.read_qword(info+0x108)
        if mnm:match("libkernel") or mnm:match("Libkernel") then
          p("[RES] h=0x%x base=%s %s", h, hex(base), mnm)
        end
      end
    end
  end
  p("[RES] done")
end
main()
