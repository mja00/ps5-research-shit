-- Probe GPU submission reachability from the sandbox: open candidate GPU devices.
syscall.resolve({ getpid=20, open=5, close=6 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errs() if get_error_string then return tostring(get_error_string()) end return "?" end
local function p(...) print(string.format(...)) end

function main()
  p("[GC] pid=%d", num(syscall.getpid()))
  for _,path in ipairs({"/dev/gc","/dev/dce","/dev/dmem1","/dev/gc0","/dev/null"}) do
    local b=memory.alloc(0x20); memory.write_buffer(b, path.."\0")
    local fd=num(syscall.open(b,2))
    p("[GC] open(%-12s) fd=%d %s", path, fd, fd<0 and errs() or "OK")
    if fd>=0 then syscall.close(fd) end
  end
  p("[GC] done")
end
main()
