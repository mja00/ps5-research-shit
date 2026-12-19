-- Did lapse.lua succeed? Check for persisted kernel R/W state WITHOUT re-exploiting.
-- The loader stores exploit state in storage("kernel_rw"); initialize_kernel_rw() restores it.
-- Non-destructive: only restores + reads. If R/W is live, lapse worked and we can dump.
-- Run: python3 send_lua.py 192.168.48.93 9026 rw_check.lua

function main()
  -- restore saved R/W if present (idempotent; reads storage)
  pcall(function() initialize_kernel_rw() end)

  local ok = false
  pcall(function() ok = is_kernel_rw_available() end)
  print("[RWCHK] kernel_rw_available = " .. tostring(ok))

  if kernel and kernel.addr then
    for k, v in pairs(kernel.addr) do
      print("[RWCHK] kernel.addr." .. tostring(k) .. " = " .. tostring(v))
    end
  else
    print("[RWCHK] kernel.addr is nil")
  end

  if ok then
    local p = kernel.addr and kernel.addr.inside_kdata
    if p then
      print("[RWCHK] inside_kdata = " .. tostring(p))
      local okr, dump = pcall(function() return kernel.hex_dump(p, 32) end)
      if okr then print("[RWCHK] " .. tostring(dump)) end
    end
    print("[RWCHK] >>> R/W LIVE: lapse succeeded, ready to dump <<<")
  else
    print("[RWCHK] no R/W: lapse did not persist state (failed, or errored before storage.set)")
  end
end

main()
