-- signal-path test only: send 3 UDP 'N' packets to 10.64.0.1:9999, report ret/errno.
syscall.resolve({ socket = 97, sendto = 0x85, close = 6 })
local AF_INET, SOCK_DGRAM = 2, 2
local HOST, PORT = { 10, 64, 0, 1 }, 9999
local function num(x) if type(x) == "number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end

local sa = memory.alloc(16)
for i = 0, 15, 8 do memory.write_qword(sa + i, 0) end
memory.write_byte(sa + 0, 16)
memory.write_byte(sa + 1, AF_INET)
memory.write_byte(sa + 2, bit32.band(bit32.rshift(PORT, 8), 0xff))
memory.write_byte(sa + 3, bit32.band(PORT, 0xff))
for i = 1, 4 do memory.write_byte(sa + 3 + i, HOST[i]) end

local us = num(syscall.socket(AF_INET, SOCK_DGRAM, 0))
print("[SIG] socket=" .. us .. " err=" .. errstr())
local buf = memory.alloc(1); memory.write_byte(buf, 0x4e) -- 'N'
for i = 1, 3 do
  local r = num(syscall.sendto(us, buf, 1, 0, sa, 16))
  print("[SIG] sendto#" .. i .. " ret=" .. r .. " err=" .. errstr())
end
syscall.close(us)
print("[SIG] done")
