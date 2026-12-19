-- SAFE read-only: verify FW13.00 CsbMgr export RVAs still land on the right functions in the
-- LIVE FW14.00 libSceSystemService. Enumerate modules (raw syscalls 592/593, proven), get the
-- libSceSystemService base, read 32 bytes at base+RVA for each export, compare to the 13.00
-- reference prologue. Byte-exact => same build, RVAs stable, safe to drive. Opcode-ish but
-- different => recompiled, RVAs shifted, must dump. No writes, no calls. Cannot crash.
-- Run: python3 ../remote_lua_loader/payloads/send_lua.py 192.168.48.93 9026 rva_check.lua

local REF = {
  {name="Initialize",              rva=0x1dc10, hex="554889e5b90100000031c0f00fb10d410a03007513e88607000085c0743f31c9"},
  {name="GetCurrentLocalSandboxId",rva=0x1def0, hex="554889e553504885ff74238b056307030083f8027546488d055b0703004889fe"},
  {name="SetLocalSandboxInfo",     rva=0x1e200, hex="554889e553504885ff742b4889f24885f6744b8b054b04030083f802756e488d"},
  {name="SwitchLocalSandbox",      rva=0x1de50, hex="554889e553504885ff74238b050308030083f8027546488d05fb0703004889fe"},
  {name="CreateLocalSandbox",      rva=0x1dd10, hex="554889e553504885ff74238b054309030083f8027546488d053b0903004889fe"},
  {name="AddLocalProcess",         rva=0x5350,  hex="554889e54157415641554154534883ec58488b1d68ae0300c5f857c0488b0348"},
}

function find_base(target)
  syscall.resolve({ dynlib_get_list = 0x250, dynlib_get_info = 0x251 })
  local handles = memory.alloc(4 * 0x300)
  local cnt = memory.alloc(8)
  if syscall.dynlib_get_list(handles, 0x300, cnt):tonumber() ~= 0 then return nil end
  local num = memory.read_qword(cnt):tonumber()
  for i = 0, num - 1 do
    local h = memory.read_dword(handles + i * 4):tonumber()
    local info = memory.alloc(0x160); memory.write_qword(info, 0x160)
    if syscall.dynlib_get_info(h, info):tonumber() == 0 then
      if memory.read_null_terminated_string(info + 8) == target then
        return memory.read_qword(info + 0x108)
      end
    end
  end
  return nil
end

function main()
  local base = find_base("libSceSystemService.sprx")
  if not base then print("[RVA] libSceSystemService not found"); return end
  print(string.format("[RVA] libSceSystemService base=0x%x", base:tonumber()))
  local allmatch = true
  for _, e in ipairs(REF) do
    local buf = memory.read_buffer(base + e.rva, 32)
    local live = ""
    for i = 1, #buf do live = live .. string.format("%02x", buf:byte(i)) end
    local exact = (live == e.hex)
    -- opcode-only check: first 4 bytes (prologue) match?
    local prologue = live:sub(1,8) == e.hex:sub(1,8)
    if not exact then allmatch = false end
    print(string.format("[RVA] %-24s rva=0x%-6x %s", e.name, e.rva,
      exact and "EXACT-MATCH" or (prologue and ("PROLOGUE-OK-BODY-DIFF live="..live) or ("MISMATCH live="..live))))
  end
  print("[RVA] verdict: " .. (allmatch and "ALL EXACT -> RVAs stable, safe to drive 13.00 offsets"
                                       or "DIFFERENCES -> must dump live module for true 14.00 RVAs"))
end
main()
