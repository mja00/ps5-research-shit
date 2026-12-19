-- IPMI reachability gate probe (GAME PROCESS) — can a non-cap-62 game process drive
-- sys_ipmimgr_call (622) and what blocks it? Precursor to the confused-deputy lead
-- (named-IPMI CreateClient->Connect->invoke to SceCsbMgrService/SceLncService).
--
-- Kernel facts (14.22, sys_ipmimgr_call 0x809ed160; cmd-0 handler opt32_6 0x808fd010):
--   * top gate: in_size (uap+32) > 0x40 -> err 0x80028001 BEFORE any handler.
--   * cmd 0 = CREATE (server/endpoint). Gate chain, all BEFORE any allocation:
--       1) sub_808119C0(authid): ==1 only for the WebCore-authid set -> err 78. Game authid
--          is NOT in that set (it passes mmap_dmem) so expected PASS.
--       2) copyinstr(msg[1]=name,<=25); byte[name+24]!=0 -> err 63.
--       3) strncmp(name,"Sce") + cap-62(sub_80811680): non-cap62 + "Sce"-name -> err (v11=2);
--          non-cap62 + non-"Sce" name -> OK (falls through).
--       4) msg[2]==0 -> err 22 (EINVAL). (config copyin + channel/kid ALLOC only AFTER this.)
-- So every call below errors BEFORE allocation => non-destructive, cannot leak/alloc kernel objects.
-- msg layout (24B): [0]=scalar(trace, set 0), [1]=name ptr, [2]=config ptr.
-- syscall args: (cmd, clientKid, &result_u32, msgPtr, in_size, methodId).
--
-- Run: python3 ../remote_lua_loader/payloads/send_lua.py 192.168.48.93 9026 ipmi_gate.lua

syscall.resolve({ getpid = 20, get_authinfo = 587, ipmimgr = 622 })

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end

local function cstr(s)
  local p = memory.alloc(#s + 1)
  for i = 1, #s do memory.write_byte(p + i - 1, string.byte(s, i)) end
  memory.write_byte(p + #s, 0)
  return p
end

-- one cmd-0 probe: build msg24{0, nameptr, cfg}, call, report return + result cell + errno
local function probe(tag, name, cfg, in_size)
  local res = memory.alloc(8); memory.write_qword(res, 0)
  local msg = memory.alloc(24)
  memory.write_qword(msg + 0, 0)                       -- scalar (trace)
  memory.write_qword(msg + 8, name and cstr(name) or 0) -- name ptr
  memory.write_qword(msg + 16, cfg)                    -- config ptr
  local r = num(syscall.ipmimgr(0, 0, res, msg, in_size, 0))
  local cell = num(memory.read_dword(res))
  print(string.format("[IPMI] %-22s ret=%d (0x%x) resultcell=0x%08x err=%s",
    tag, r, (r < 0) and (r + 0x100000000) or r, cell, errstr()))
end

function main()
  print("[IPMI] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))

  -- authid + cap-62 state (confirm foothold: authid NOT in the WebCore-block set, cap-62 unset)
  local ab = memory.alloc(136); for i = 0, 135, 8 do memory.write_qword(ab + i, 0) end
  syscall.get_authinfo(0, ab)
  print(string.format("[IPMI] authid=0x%016x caps60_62=0x%016x",
    num(memory.read_qword(ab)), num(memory.read_qword(ab + 8))))

  -- 1) ABI validation, ZERO handler execution: in_size 0x41 > 0x40 -> top-gate err 0x80028001.
  probe("abi(in_size>0x40)", "x", 0, 0x41)

  -- 2) cap-62/"Sce" gate: "Sce"-prefixed name as non-cap62 -> expect err (~0x80020001), pre-alloc.
  probe("sce-name,nocap62", "SceLncService", 0, 24)

  -- 3) non-"Sce" name passes the prefix gate, then msg[2]==0 -> EINVAL 0x80020016, pre-alloc.
  --    A clean EINVAL here = the game CAN drive cmd-0 past the authid+prefix gates (reachability++).
  probe("nonsce-name,cfg=0", "probe0", 0, 24)

  print("[IPMI] done (all paths pre-allocation; no kernel object created)")
end
main()
