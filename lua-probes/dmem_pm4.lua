-- Parse the offset-0 GPU PM4 command buffer: histogram opcodes, extract INDIRECT_BUFFER / DMA_DATA /
-- WRITE_DATA targets (GPU addresses) so we can follow the chain to the live ring / hijack a packet.
syscall.resolve({ getpid=20, open=5, ioctl=54, mmap=0x1dd, set_chicken_switches=0x283 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function p(...) print(string.format(...)) end
local BAD=num(uint64("0xffffffffffffffff"))
local fd
local function mapP(off,sz,fl) return uint64(syscall.mmap(0,sz,3,fl,fd,off)) end

function main()
  p("[P4] pid=%d", num(syscall.getpid()))
  num(syscall.set_chicken_switches(1))
  local pbuf=memory.alloc(0x20); memory.write_buffer(pbuf,"/dev/dmem1\0")
  fd=num(syscall.open(pbuf,2))
  local SZ=0x40000
  local va=mapP(uint64(0), SZ, 0x12000001)
  if num(va)==BAD or num(va)<=0 then p("[P4] map fail"); return end
  -- bulk read into a lua string for fast local parsing
  local buf=memory.read_buffer(va, SZ)
  local function dw(i) local o=i*4; return buf:byte(o+1)+buf:byte(o+2)*256+buf:byte(o+3)*0x10000+buf:byte(o+4)*0x1000000 end
  local N=SZ/4
  local hist={}
  local idx=0; local pkts=0; local interesting={}
  while idx < N-1 and pkts < 20000 do
    local h=dw(idx)
    local typ=math.floor(h/0x40000000)%4
    if typ==3 then
      local op=math.floor(h/0x100)%0x100
      local cnt=(math.floor(h/0x10000)%0x4000)+1
      hist[op]=(hist[op] or 0)+1
      if op==0x3f or op==0x50 or op==0x37 then  -- INDIRECT_BUFFER / DMA_DATA / WRITE_DATA
        if #interesting<24 then
          local a=idx
          interesting[#interesting+1]=string.format("op=%#x @dw%d cnt=%d body: %08x %08x %08x %08x",
            op, idx, cnt, dw(a+1), dw(a+2), dw(a+3), dw(a+4))
        end
      end
      idx=idx+1+cnt
    elseif typ==0 then
      local cnt=(math.floor(h/0x10000)%0x4000)+1
      idx=idx+1+cnt
    elseif typ==2 then idx=idx+1
    else idx=idx+1 end
    pkts=pkts+1
  end
  p("[P4] parsed packets=%d", pkts)
  local keys={} for k in pairs(hist) do keys[#keys+1]=k end table.sort(keys)
  for _,k in ipairs(keys) do p("[P4] op %#04x x%d", k, hist[k]) end
  p("[P4] --- IB/DMA/WRITE_DATA packets ---")
  for _,s in ipairs(interesting) do p("[P4]   %s", s) end
  p("[P4] done")
end
main()
