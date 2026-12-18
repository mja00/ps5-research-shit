-- CONFUSED-DEPUTY (GAME PROCESS): hand-rolled libSceIpmi CLIENT to SceCsbMgrService via raw
-- syscall 622 (sys_ipmimgr_call). No module-function calls -> XOM/ASLR/dlsym all irrelevant.
-- Sequence: cmd2 CreateClient -> cmd1024 Connect (server-side ACL hits HERE) -> cmd800 Invoke
-- GetCurrentLocalSandboxId(0x30003). All user-ptr access in the kernel handlers is copyin/
-- copyinstr (faults -> error code, not crash); msg[0] is only telemetry-logged. Config built to
-- pass the 14.22 kernel validation in opt32_7. Run:
--   python3 ../remote_lua_loader/payloads/send_lua.py 192.168.48.93 9026 csb_drive.lua
local SYS_IPMI = 0x26e           -- 622
local MAGIC = uint64("0xDEADBADECAFEBEAF")  -- unused by kernel; match lib

local function hx32(v) return string.format("0x%x", (type(v)=="number" and v or v:tonumber()) % 0x100000000) end

-- raw sys_ipmimgr_call(cmd, kid, &resultU32, msgPtr, inSize, magic)
local function ipmi(cmd, kid, resptr, msgptr, insize)
  return syscall.ipmimgr(cmd, kid, resptr, msgptr, insize, MAGIC)
end

function main()
  syscall.resolve({ ipmimgr = SYS_IPMI })
  print(string.format("[CSB] pid=%d uid=%d  raw syscall-622 CsbMgr client", syscall.getpid():tonumber(), syscall.getuid():tonumber()))

  -- ---- build buffers ----
  local res   = memory.alloc(8)                         -- result cell (u32 copyout)
  local pObj  = memory.alloc(0x200); for i=0,0x3f do memory.write_qword(pObj+i*8,0) end  -- logged only
  local pName = memory.alloc(64);    for i=0,7   do memory.write_qword(pName+i*8,0) end
  -- "SceCsbMgrService"
  local nm = "SceCsbMgrService"
  for i=1,#nm do memory.write_byte(pName+(i-1), nm:byte(i)) end
  local pCfg  = memory.alloc(336);   for i=0,41  do memory.write_qword(pCfg+i*8,0) end
  memory.write_qword(pCfg+0x00, 0x150)   -- v65 size (<=0x150)
  memory.write_dword(pCfg+0x08, 1)       -- v66 count (<0x11)
  memory.write_qword(pCfg+0x10, 0x1000)  -- v67 (<=0x100000)
  memory.write_qword(pCfg+0x18, 0x1000)  -- v68 (<=0xFC00 default)
  memory.write_dword(pCfg+0x20, 1)       -- v69 (<0x11)
  memory.write_qword(pCfg+0x28, 0x1000)  -- v70 (<=0x100000)
  memory.write_qword(pCfg+0x30, 0x1000)  -- v71 (<=0x100000)
  memory.write_dword(pCfg+0x38, 0)       -- v72 entry count (0 -> skip loop)
  memory.write_dword(pCfg+0x140, 0)      -- v73[64] (<0x11)
  memory.write_dword(pCfg+0x144, 0)      -- v74 (<2)

  -- ---- cmd2 CreateClient : msg24 = {pObj, pName, pCfg} ----
  local m2 = memory.alloc(24)
  memory.write_qword(m2+0,  pObj)
  memory.write_qword(m2+8,  pName)
  memory.write_qword(m2+16, pCfg)
  memory.write_dword(res, 0xffffffff)
  print("[CSB] cmd2 CreateClient('SceCsbMgrService') ...")
  local r2 = ipmi(2, 0, res, m2, 24):tonumber()
  local kid = memory.read_dword(res):tonumber()
  print(string.format("[CSB]   syscall_ret=%s result_cell/kid=%s", hx32(r2), hx32(kid)))
  if kid == 0xffffffff or (kid >= 0x80000000) then
    print("[CSB]   CreateClient failed -> stop."); return
  end

  -- ---- cmd1024 Connect : msg32 = {0,0,&o1,&o2} ----
  local o1 = memory.alloc(8); memory.write_qword(o1,0)
  -- o2 = connect timeout in MICROSECONDS (kernel: deadline = now_us + *o2). 0 => infinite wait =>
  -- loader thread blocks holding sx-locks => game watchdog kill. 2e6 = 2s bounded wait.
  local o2 = memory.alloc(8); memory.write_qword(o2,0); memory.write_dword(o2, 1)  -- ~immediate timeout (diag)
  local m3 = memory.alloc(32)
  memory.write_qword(m3+0, 0)
  memory.write_qword(m3+8, 0)
  memory.write_qword(m3+16, o1)
  memory.write_qword(m3+24, o2)
  memory.write_dword(res, 0xffffffff)
  print("[CSB] cmd1024 Connect(kid) ...  (<-- server-side ACL decides here)")
  local r3 = ipmi(1024, kid, res, m3, 32):tonumber()
  print(string.format("[CSB]   Connect syscall_ret=%s result=%s o1=%s o2=%s",
    hx32(r3), hx32(memory.read_dword(res)), hx32(memory.read_dword(o1)), hx32(memory.read_dword(o2))))
  if memory.read_dword(res):tonumber() >= 0x80000000 and r3 ~= 0 then
    print("[CSB]   Connect rejected/failed -> stop (this is the ACL answer)."); return
  end

  -- ---- cmd800 Invoke GetCurrentLocalSandboxId(0x30003) : out37 ----
  local outbuf = memory.alloc(64); for i=0,7 do memory.write_qword(outbuf+i*8,0) end
  local outlist = memory.alloc(16); memory.write_qword(outlist+0, outbuf); memory.write_qword(outlist+8, 37)
  local mres = memory.alloc(8); memory.write_dword(mres, 0xffffffff)
  local m8 = memory.alloc(48); for i=0,5 do memory.write_qword(m8+i*8,0) end
  memory.write_dword(m8+0x00, 0x30003)   -- methodId
  memory.write_dword(m8+0x04, 0)         -- numIn
  memory.write_dword(m8+0x08, 1)         -- numOut
  memory.write_qword(m8+0x10, 0)         -- inList
  memory.write_qword(m8+0x18, outlist)   -- outList
  memory.write_qword(m8+0x20, mres)      -- &method_result
  memory.write_dword(m8+0x28, 1)         -- flag
  memory.write_dword(res, 0xffffffff)
  print("[CSB] cmd800 Invoke GetCurrentLocalSandboxId(0x30003) ...")
  local r8 = ipmi(800, kid, res, m8, 48):tonumber()
  print(string.format("[CSB]   Invoke syscall_ret=%s result_cell=%s method_result=%s",
    hx32(r8), hx32(memory.read_dword(res)), hx32(memory.read_dword(mres))))
  local s, asc = "", ""
  for i=0,36 do local b=memory.read_byte(outbuf+i):tonumber(); s=s..string.format("%02x",b); asc=asc..((b>=32 and b<127) and string.char(b) or ".") end
  print("[CSB]   sandbox-id(37B) hex = " .. s)
  print("[CSB]   sandbox-id ascii    = " .. asc)
  print("[CSB] done")
end
main()
