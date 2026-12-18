-- minimal liveness check: does the loader still execute + return output?
syscall.resolve({ getpid = 20 })
print("[HB] alive pid=" .. tostring(syscall.getpid()) .. " fw=" .. tostring(FW_VERSION))
