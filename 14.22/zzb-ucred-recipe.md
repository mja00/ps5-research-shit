# ZZB verified ucred patch (findings/kernel/verified_offsets_14.22.md) — for FloodWrite Phase 3 root
proc+0x40 = p_ucred.  prison0 static = 0xffffffff82e36fe0 (+SLIDE live).
1. ucred+0x04 = 0  (cr_uid=root)
2. ucred+0x08 = 0  (cr_ruid=root)
3. ucred+0x30 = &prison0  (escape jail; NOTE offset +0x30, not +0x58)
4. ucred+0x58 = 0x4800000000000010  (sceAuthId=system)
5. ucred+0x60 = 0xFFFFFFFFFFFFFFFF  (sceCaps[0]=all)
6. ucred+0x68 = 0xFFFFFFFFFFFFFFFF  (sceCaps[1]=all)
7. ucred+0x80 |= bits24,25  (sceAttr)
8. filedesc+0x10 = rootvnode  (fd_rdir real root; filedesc via proc+p_fd)
Repo clone: /tmp/zzb (ZigZagBoi1/V14.00-v14.23-Research). Their chain = IPMI-H5 (~3%); ours = GPU-DMA FloodWrite (distinct).
