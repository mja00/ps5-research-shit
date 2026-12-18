-- Identify the game's inherited char-device fds by fingerprinting st_dev/ino (q0) against fresh opens.
-- Target signatures from census: fd10 q0=0xa17107fff0, fd14 q0=0x5a7107fff0, plus report fd 7/9/18/19/20/21.
syscall.resolve({ getpid=20, open=5, ioctl=54, fstat=189, close=6 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function p(...) print(string.format(...)) end
local sb
local function q0of_fd(fd) memory.write_buffer(sb,string.rep("\0",0x100)); if num(syscall.fstat(fd,sb))~=0 then return nil end return uint64(memory.read_qword(sb)) end
local function q0of_path(path)
  local pb=memory.alloc(0x20); memory.write_buffer(pb,path.."\0")
  local fd=num(syscall.open(pb,2)); if fd<0 then return nil end
  local q=q0of_fd(fd); num(syscall.close(fd)); return q
end

local DEVS={"gc","dce","dmem0","dmem1","dmem2","null","zero","console","stdout","stdin","stderr",
 "deci_stdout","deci_stderr","deci_tty2","deci_tty3","deci_tty6","deci_ttya0","deci_ttyb0",
 "ajm","ajmidec","bt","usbctl","dipsw","camera","hid","hmd","vdec","vdec2","venc","venc_bs",
 "sbl_srv","scanin","metadbg","mdbg","rng","urandom","random","notification0","notification1",
 "a53ctl","aout0","aout1","aout2","s3da","uart0","icc_configuration","icc_power","icc_nvs","icc_sc_config",
 "shm","sce_cdm","sce_dbgc","evlg","gc_fifo","dmem","npdrm","da9063","cd0","da0","sflash0","da0x0.crypt",
 "xpt0","pass0","sc_err","mbus","hmd_cmd","hmd_3da","hmd_snsr","hmd_dis","hmd_gaze","hmd_imu"}

function main()
  p("[ID] pid=%d",num(syscall.getpid()))
  sb=memory.alloc(0x100)
  local tgt={}
  for _,fd in ipairs({7,9,10,14,18,19,20,21}) do tgt[fd]=q0of_fd(fd); p("[ID] fd=%d q0=%s",fd,tgt[fd] and hex(tgt[fd]) or "nil") end
  p("[ID] --- fingerprint /dev/* fresh opens ---")
  local map={}
  for _,d in ipairs(DEVS) do
    local q=q0of_path("/dev/"..d)
    if q then
      map[hex(q)]=d
      -- report if matches a target
      for fd,tq in pairs(tgt) do if tq and hex(tq)==hex(q) then p("[ID] *** fd %d == /dev/%s (q0=%s)",fd,d,hex(q)) end end
    end
  end
  -- dump the unmatched targets' q0 so we can reason
  p("[ID] --- char-dev q0 high-byte table (for unmatched) ---")
  for fd,tq in pairs(tgt) do
    if tq then p("[ID] fd %d q0=%s matched=%s",fd,hex(tq), map[hex(tq)] or "UNKNOWN") end
  end
  p("[ID] done")
end
main()
