import idapro, idautils, idc
idapro.open_database("/tmp/knw.i64", run_auto_analysis=False)
real=[]
for ea in idautils.Functions():
    n=idc.get_func_name(ea)
    if n and not n.startswith(("sub_","nullsub_","j_sub_","unknown_libname","int3_trap_pad_","loc_","def_","j_nullsub")):
        real.append((ea,n))
print("real-named:",len(real))
# category keywords of interest for OOB-write / cap62 hunt
import re
kw=re.compile(r'copyin|copyout|m_copy|mbuf|soreceive|sosend|syncache|sooptcopy|uiomove|cred|ucred|priv_check|malloc|free|sysctl|ioctl|setsockopt|getsockopt|rthdr|ip6_|in6_|aio|kqueue|knote|evf|pipe|shm|mmap|vm_|uma_|sbuf|copystr|bcopy',re.I)
hits=[(ea,n) for ea,n in real if kw.search(n)]
print("keyword hits:",len(hits))
for ea,n in hits[:120]:
    print(hex(ea),n)
idapro.close_database(save=False)
