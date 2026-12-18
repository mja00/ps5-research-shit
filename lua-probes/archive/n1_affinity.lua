-- N1 pre-req: can the GAME process (pid 114) pin to an arbitrary CPU?
-- (remote_lua_loader, PS5 Slim 14.00.)
--
-- The pktopts N1 R/W path died in WebKit ONLY because the WebProcess is cpuset-locked to cores 4/5, so
-- cpuset_setaffinity(CPU0) -> EINVAL and the victim-spray CPU could never coincide with the PPPoE-RX
-- netisr CPU -> cross-CPU UMA magazine miss -> hits=0. If the game process can freely pin its thread to
-- any core, we can line the victim-spray CPU up with the RX CPU and the N1 overflow lands adjacently.
--
-- NON-DESTRUCTIVE: read current thread + process affinity masks, then probe setaffinity to each single
-- core 0..15 (recording ret), and RESTORE the original mask. No spray, no overflow, no fire.
--
-- cpuset_getaffinity(level, which, id, setsize, *mask) = SYS 487 (0x1e7)
-- cpuset_setaffinity(level, which, id, setsize,  mask) = SYS 488 (0x1e8)
-- CPU_LEVEL_WHICH=3; CPU_WHICH_TID=1, CPU_WHICH_PID=2; id=-1 => current. cpuset_t = bitset of cores.
-- Run: python3 send_lua.py 192.168.48.93 9026 n1_affinity.lua

syscall.resolve({ getpid = 20, cpuset_getaffinity = 0x1e7, cpuset_setaffinity = 0x1e8 })

local CPU_LEVEL_WHICH = 3
local CPU_WHICH_TID, CPU_WHICH_PID = 1, 2
local NCORE = 16          -- probe 0..15 (PS5 has 8 physical; extra return EINVAL harmlessly)

local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
local function zero(p, n) for i = 0, n - 1, 8 do memory.write_qword(p + i, 0) end end
local function rb(p) return num(memory.read_byte(p)) end

-- render a cpuset_t (first 2 bytes = cores 0..15) as a core list
local function mask_cores(p)
  local out, b0, b1 = {}, rb(p), rb(p + 1)
  for i = 0, 7 do if bit32.band(b0, bit32.lshift(1, i)) ~= 0 then out[#out + 1] = i end end
  for i = 0, 7 do if bit32.band(b1, bit32.lshift(1, i)) ~= 0 then out[#out + 1] = i + 8 end end
  return string.format("0x%02x%02x [%s]", b1, b0, table.concat(out, ","))
end

-- getaffinity trying a few setsize values; returns (setsize, ret)
local function get_aff(which, id, mask, cap)
  for _, ss in ipairs({ 16, 8, 32 }) do
    zero(mask, cap)
    local r = num(syscall.cpuset_getaffinity(CPU_LEVEL_WHICH, which, id, ss, mask))
    if r == 0 then return ss, 0 end
  end
  return 16, -1
end

function main()
  print("[AFF] pid=" .. num(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
  local cap = 64
  local mask = memory.alloc(cap)
  local save = memory.alloc(cap)

  -- current THREAD affinity (-1 = this thread)
  local ss, r = get_aff(CPU_WHICH_TID, -1, mask, cap)
  if r ~= 0 then print("[AFF] thread getaffinity FAILED err=" .. errstr()) else
    print(string.format("[AFF] thread mask (setsize=%d): %s", ss, mask_cores(mask)))
    for i = 0, cap - 1 do memory.write_byte(save + i, rb(mask + i)) end
  end

  -- current PROCESS affinity
  local pmask = memory.alloc(cap)
  local pss, pr = get_aff(CPU_WHICH_PID, num(syscall.getpid()), pmask, cap)
  if pr ~= 0 then print("[AFF] process getaffinity FAILED err=" .. errstr())
  else print(string.format("[AFF] process mask (setsize=%d): %s", pss, mask_cores(pmask))) end

  if r ~= 0 then print("[AFF] no baseline mask -> skip set probes"); return end

  -- probe pinning this thread to each single core
  local okcores = {}
  for c = 0, NCORE - 1 do
    zero(mask, cap)
    memory.write_byte(mask + math.floor(c / 8), bit32.lshift(1, c % 8))
    local sr = num(syscall.cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID, -1, ss, mask))
    if sr == 0 then okcores[#okcores + 1] = c end
  end
  print("[AFF] pinnable single cores: [" .. table.concat(okcores, ",") .. "]  (want a core shared w/ PPPoE-RX netisr)")

  -- restore original thread mask
  for i = 0, cap - 1 do memory.write_byte(mask + i, rb(save + i)) end
  local rr = num(syscall.cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID, -1, ss, mask))
  print("[AFF] restore original mask ret=" .. rr)
  print("[AFF] done -- if pinnable list is wide, N1 cross-CPU wall is DEFEATABLE from the game process")
end

main()
