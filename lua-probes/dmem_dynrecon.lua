-- SAFE recon: read only libkernel ELF header + PT_DYNAMIC (mapped LOAD segs near base). Print the
-- symtab/strtab/hash pointer values + whether they look relative(<base) or absolute(>=base). No symtab/
-- strtab reads (those faulted the game when assumed relative). Decide safe reads from the output.
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function p(...) print(string.format(...)) end
local function u8(s,o) return s:byte(o+1) end
local function u16(s,o) return u8(s,o)+u8(s,o+1)*256 end
local function u32(s,o) return u8(s,o)+u8(s,o+1)*256+u8(s,o+2)*0x10000+u8(s,o+3)*0x1000000 end
local function u64(s,o) return uint64.unpack(s:sub(o+1,o+8)) end

function main()
  local base = uint64(libkernel_base)
  p("[DYN] libkernel_base=%s", hex(base))
  local hdr = memory.read_buffer(base, 0x1000)
  p("[DYN] magic=%s", hex(u32(hdr,0)))
  local e_phoff = num(u64(hdr,0x20)); local e_phnum = u16(hdr,0x38)
  p("[DYN] e_phoff=%s e_phnum=%d", hex(e_phoff), e_phnum)
  local dynv, loads = nil, {}
  for i=0,e_phnum-1 do
    local ph=e_phoff+i*0x38
    local t=u32(hdr,ph); local vaddr=u64(hdr,ph+0x10); local filesz=u64(hdr,ph+0x20); local flags=u32(hdr,ph+4)
    if t==1 then loads[#loads+1]={num(vaddr),num(filesz),flags}; p("[DYN] LOAD vaddr=%s filesz=%s flags=%d", hex(vaddr), hex(filesz), flags) end
    if t==2 then dynv=num(vaddr); p("[DYN] PT_DYNAMIC vaddr=%s filesz=%s", hex(vaddr), hex(filesz)) end
  end
  if not dynv then p("[DYN] no PT_DYNAMIC"); return end
  local dynbuf = memory.read_buffer(base + dynv, 0x1000)
  for i=0,255 do
    local t=num(u64(dynbuf,i*16)); local v=u64(dynbuf,i*16+8)
    if t==0 then break end
    if t==4 or t==5 or t==6 or t==10 or t==11 or (t>=0x61000000 and t<=0x61000050) then
      local nv=num(v)
      local kind = (nv>=num(base)) and "ABS" or "rel"
      p("[DYN] tag=%s val=%s (%s)", hex(t), hex(v), kind)
    end
  end
  p("[DYN] done")
end
main()
