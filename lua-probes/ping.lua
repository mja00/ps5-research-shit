-- benign liveness check
syscall.resolve({ getpid=20, getuid=24 })
function main()
  print(string.format("[PING] alive pid=%d uid=%d fw=%s", syscall.getpid():tonumber(), syscall.getuid():tonumber(), tostring(FW_VERSION)))
end
main()
