-- DCE reference-close oracle: identify and optionally close inherited /dev/dce fds.
-- dce softc is a per-PID refcounted singleton (open 0x808a1a40 increments; last close frees).
-- The game holds an inherited dce ref, so our own open/close never reaches refcount 0.
-- DRY=true lists matching fds; DRY=false closes them and re-opens a fresh dce fd.
-- Run: python3 send_lua.py 192.168.48.93 9026 dce_refclose.lua
syscall.resolve({ getpid = 20, open = 5, close = 6, fstat = 189 })

local DRY = false
local PATH = "/dev/dce"

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function cstr(s) local p = memory.alloc(#s + 1); for i = 1, #s do memory.write_byte(p + i - 1, s:byte(i)) end; memory.write_byte(p + #s, 0); return p end

local sb = memory.alloc(0x100)
local function q0(p, fd)
  for i = 0, 0xff do memory.write_byte(p + i, 0) end
  if num(syscall.fstat(fd, p)) ~= 0 then return nil end
  return memory.read_qword(p), memory.read_qword(p + 8)
end

function main()
  print("[REF] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION) .. " dry=" .. tostring(DRY))
  local path = cstr(PATH)
  local probe = num(syscall.open(path, 2, 0))
  if probe < 0 then print("[REF] open(/dev/dce) FAILED err=" .. errstr()); return end

  local dev, ino = q0(sb, probe)
  print(string.format("[REF] fresh /dev/dce st_dev=0x%x st_ino=0x%x", num(dev), num(ino)))

  local matches, closed = {}, 0
  for fd = 0, 4096 do
    local d, i = q0(sb, fd)
    if d and i and d == dev and i == ino then

      matches[#matches + 1] = fd
    end
  end
  print("[REF] matching inherited fds: " .. table.concat(matches, ","))

  if DRY then
    print("[REF] dry run only")
    return
  end

  for _, fd in ipairs(matches) do
    syscall.close(fd)
    closed = closed + 1
  end
  local fresh = num(syscall.open(path, 2, 0))
  print("[REF] closed=" .. closed .. " fresh_reopen=" .. fresh .. " err=" .. errstr())
  if fresh >= 0 then syscall.close(fresh) end
  print("[REF] done")
end
main()