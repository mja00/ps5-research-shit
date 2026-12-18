syscall.resolve({ getpid=20, mmap=477 })
local function num(x) if type(x)=="number" then return x end return x:tonumber() end
local function errstr() if get_error_string then return tostring(get_error_string()) end return "?" end
function main()
  print("pid="..num(syscall.getpid()))
  for _,fl in ipairs({0x1002, 0x1000, 0x2}) do
    local a = syscall.mmap(0, 0x100000, 3, fl, -1, 0)
    print(string.format("mmap flags=0x%x -> 0x%x err=%s", fl, num(a), errstr()))
  end
end
main()
