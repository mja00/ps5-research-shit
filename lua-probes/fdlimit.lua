-- Measure fd headroom: getrlimit(RLIMIT_NOFILE), try raising soft->hard, re-read.
-- FreeBSD: getrlimit=194, setrlimit=195, RLIMIT_NOFILE=8. rlimit = { rlim_cur(8), rlim_max(8) }.
syscall.resolve({ getrlimit = 194, setrlimit = 195, getpid = 20 })
local RLIMIT_NOFILE = 8
local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end

local rl = memory.alloc(16)
memory.write_qword(rl, 0); memory.write_qword(rl + 8, 0)
local r = num(syscall.getrlimit(RLIMIT_NOFILE, rl))
local cur = num(memory.read_qword(rl))
local max = num(memory.read_qword(rl + 8))
print(string.format("[FD] pid=%d getrlimit ret=%d cur=%d max=%d", num(syscall.getpid()), r, cur, max))

-- try to raise soft limit to hard limit
memory.write_qword(rl, max); memory.write_qword(rl + 8, max)
local s = num(syscall.setrlimit(RLIMIT_NOFILE, rl))
print("[FD] setrlimit(cur=max) ret=" .. s .. (s ~= 0 and (" err=" .. errstr()) or ""))

-- try to raise hard limit too (needs priv; expect fail unless allowed)
memory.write_qword(rl, 65536); memory.write_qword(rl + 8, 65536)
local s2 = num(syscall.setrlimit(RLIMIT_NOFILE, rl))
print("[FD] setrlimit(65536) ret=" .. s2 .. (s2 ~= 0 and (" err=" .. errstr()) or ""))

memory.write_qword(rl, 0); memory.write_qword(rl + 8, 0)
syscall.getrlimit(RLIMIT_NOFILE, rl)
print(string.format("[FD] after: cur=%d max=%d", num(memory.read_qword(rl)), num(memory.read_qword(rl + 8))))
