-- Relapse R/W step 0: is the aio/evf primitive set reachable from the GAME process (pid 114)?
-- (remote_lua_loader, PS5 Slim 14.00. Run over plain LAN — NO PPPoE needed; aio is a local attack.)
--
-- The known 14.00 kernel-R/W chain (Relapse-class) is: aio_multi_delete double-free -> reclaim the freed
-- aio_entry with a controlled IPV6 pktopts object -> overlap -> arbitrary R/W. evf (event flags) drive the
-- race. This probe ONLY checks reachability + gating: every call uses num=0 / zeroed buffers so NOTHING is
-- submitted, freed, or raced. Classify by return value + errno:
--   ENOSYS(78)          -> syscall absent / wrong number
--   EPERM(1)/EACCES(13) -> present but privilege-gated
--   else (0/EINVAL/EFAULT/...) -> dispatched + UNGATED = reachable (green to build)
-- evf_create should just succeed (returns an id) -> we delete it to clean up. Non-destructive.
-- Run: python3 send_lua.py <console-lan-ip> 9026 rw_aio_reach.lua

syscall.resolve({
  getpid = 20,
  evf_create = 0x21a, evf_delete = 0x21b, evf_set = 0x220, evf_clear = 0x221,
  aio_submit = 0x295, aio_multi_delete = 0x296, aio_multi_wait = 0x297,
  aio_multi_poll = 0x298, aio_multi_cancel = 0x29a,
})

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function zero(p, n) for i = 0, n - 1, 8 do memory.write_qword(p + i, 0) end end

local function report(tag, ret)
  print(string.format("[AIOR] %-18s ret=%-6d err=%s", tag, ret, errstr()))
  return ret
end

function main()
  print("[AIOR] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))

  local name = memory.alloc(0x20); zero(name, 0x20)
  memory.write_byte(name + 0, 0x65); memory.write_byte(name + 1, 0x76); memory.write_byte(name + 2, 0x66) -- "evf"
  local reqs = memory.alloc(0x80); zero(reqs, 0x80)
  local ids = memory.alloc(0x40); zero(ids, 0x40)
  local states = memory.alloc(0x40); zero(states, 0x40)

  -- evf: create should succeed; then exercise + clean up
  local ev = report("evf_create", num(syscall.evf_create(name, 0, 0, 0)))
  if ev >= 0 then
    report("evf_set", num(syscall.evf_set(ev, 1)))
    report("evf_clear", num(syscall.evf_clear(ev, 0)))
    report("evf_delete", num(syscall.evf_delete(ev)))
  end

  -- aio multi_*: num=0 hits the num-in-[1,128] guard -> early EINVAL -> SAFE (no loop, no free, no race).
  -- aio_submit is OMITTED on purpose: it is a nosys stub on 14.22 but LIVE on 14.00, narg=4, and its real
  -- signature/struct layout isn't readable here -> a benign call isn't known; handle it during the build.
  report("aio_multi_delete", num(syscall.aio_multi_delete(ids, 0, states)))
  report("aio_multi_wait", num(syscall.aio_multi_wait(ids, 0, states, 0, 0)))
  report("aio_multi_poll", num(syscall.aio_multi_poll(ids, 0, states)))
  report("aio_multi_cancel", num(syscall.aio_multi_cancel(ids, 0, states)))

  print("[AIOR] DONE -- green iff evf_create returns an id AND the aio_multi_* calls are not ENOSYS/EPERM")
end

main()
