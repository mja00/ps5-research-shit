-- Wider game-process attack-surface map (remote_lua_loader, PS5 Slim 14.00).
-- (A) enumerate /dev nodes WE can open from the game; (B) enumerate char-device fds the GAME already holds
--     open (inherited fds we can ioctl even if we can't open the node ourselves). Both feed a magazine-
--     independent bug hunt (device-ioctl OOB/overflow). Non-destructive: open+close and fstat only, no ioctls.
-- Run: python3 send_lua.py 192.168.48.93 9026 reach2.lua
syscall.resolve({ getpid = 20, open = 5, close = 6, fstat = 0xbd })
local O_RDWR, O_RDONLY = 2, 0
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function zero(p,n) for i=0,n-1,8 do memory.write_qword(p+i,0) end end
local function cstr(s) local p=memory.alloc(#s+1); for i=1,#s do memory.write_byte(p+i-1,s:byte(i)) end; memory.write_byte(p+#s,0); return p end

local DEVS = {
  "dce","dmem0","dmem1","dmem2","hid","gc","camera","notification0","notification1",
  "ajm","ajmi","av_control","sbl_srv","rng","urandom","null","zero","console",
  "hmd_cmd","hmd_3da","hmd_snsr","hmd_dist","sflash0","nvs","icc_configuration","icc_power",
  "s_sdxc","metadata_dev","aout0","aout1","aout2","ain0","mbus","mbus_av","xpt0","pfsctl",
  "lvdctl","scanin","uart","evlg","vce","venc","bdj","sshot","pup_update","gbase","mp1base",
  "idata","sce_zlib","se","bt","usbctl","cd0","da0","deci_stdout","sc_rsx_power","a53io",
  "shellcore","sys_core","npdrm","sbl_encdec","sbl_pfsmgr","dipsw","gpumon","gpuinfo","gpudbg",
}

function main()
  print("[R2] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
  local st = memory.alloc(0x100)

  -- (A) which device nodes WE can open
  local open_ok = {}
  for _, d in ipairs(DEVS) do
    local fd = num(syscall.open(cstr("/dev/" .. d), O_RDWR, 0))
    if not (fd >= 0 and fd < 0x10000) then fd = num(syscall.open(cstr("/dev/" .. d), O_RDONLY, 0)) end
    if fd >= 0 and fd < 0x10000 then open_ok[#open_ok + 1] = d; syscall.close(fd) end
  end
  print("[R2] openable (" .. #open_ok .. "): " .. table.concat(open_ok, " "))

  -- (B) char-device fds the GAME already holds (st_mode S_IFCHR=0x2000). dump rdev for identification.
  -- FreeBSD stat: st_mode u16 @0x18, st_rdev u64 @0x28 (PS5 stat layout; verify by eye).
  local held = {}
  for fd = 0, 0x140 do
    zero(st, 0x100)
    if num(syscall.fstat(fd, st)) == 0 then
      local mode = num(memory.read_word(st + 0x18))
      if bit32.band(mode, 0xf000) == 0x2000 then   -- S_IFCHR
        local rdev = num(memory.read_dword(st + 0x28))
        held[#held + 1] = string.format("fd%d:rdev=0x%x", fd, rdev)
      end
    end
  end
  print("[R2] game-held char devs (" .. #held .. "): " .. table.concat(held, " "))
  print("[R2] done")
end
main()
