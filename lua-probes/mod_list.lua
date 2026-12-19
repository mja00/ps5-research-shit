-- SAFE recon (GAME PROCESS): enumerate loaded modules via RAW dynlib syscalls, around dlsym.
-- dlsym (sys_dynlib_dlsym, 591/0x24f) returns ESRCH for our sandboxed authid. But module
-- enumeration uses DIFFERENT syscalls: sys_dynlib_get_list (592/0x250) + sys_dynlib_get_info
-- (593/0x251). These may not be gated like dlsym. If they work we get libSceIpmi's base, then
-- fcall the real client functions at base+RVA (byte-perfect structs, no crash, no dlsym).
-- Pure enumeration: no memory corruption. Worst case = ESRCH, no crash.
-- Run: python3 ../remote_lua_loader/payloads/send_lua.py 192.168.48.93 9026 mod_list.lua

function main()
  print(string.format("[MOD] pid=%d uid=%d sandbox=%d",
    syscall.getpid():tonumber(), syscall.getuid():tonumber(),
    syscall.is_in_sandbox():tonumber()))

  syscall.resolve({ dynlib_get_list = 0x250, dynlib_get_info = 0x251 })

  local handles = memory.alloc(4 * 0x300)
  local cnt = memory.alloc(8)
  local r = syscall.dynlib_get_list(handles, 0x300, cnt):tonumber()
  if r ~= 0 then
    print(string.format("[MOD] dynlib_get_list FAILED r=%d: %s", r, get_error_string()))
    return
  end
  local num = memory.read_qword(cnt):tonumber()
  print(string.format("[MOD] get_list OK modules=%d", num))

  local hot = {}
  for i = 0, num - 1 do
    local h = memory.read_dword(handles + i * 4):tonumber()
    local info = memory.alloc(0x160); memory.write_qword(info, 0x160)
    local ri = syscall.dynlib_get_info(h, info):tonumber()
    if ri == 0 then
      local nm = memory.read_null_terminated_string(info + 8)
      local base = memory.read_qword(info + 0x108)
      print(string.format("[MOD] h=0x%x base=0x%x %s", h, base:tonumber(), nm))
      if nm:match("Ipmi") or nm:match("SystemService") or nm:match("SysCore")
         or nm:match("Lnc") or nm:match("ShellCore") or nm:match("AppInst") then
        hot[#hot + 1] = string.format("%s@base=0x%x", nm, base:tonumber())
      end
    else
      print(string.format("[MOD] h=0x%x get_info FAILED: %s", h, get_error_string()))
    end
  end
  print("[MOD] confused-deputy-relevant: " .. table.concat(hot, "  "))
  print("[MOD] done")
end
main()
