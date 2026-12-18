//########## 0xffffffff80939110 fdesc_release_last_ref ##########
__int64 __fastcall fdesc_release_last_ref(unsigned __int64 a1, int a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  char v6; // al
  __int64 (__fastcall *v8)(__int64, __int64, int, int, int, int); // r14
  unsigned int v9; // r14d
  unsigned int v10; // r15d
  unsigned int v11; // eax
  unsigned __int64 v12; // rdi
  int v14; // edx
  __int64 v15; // rcx
  int v16; // r8d
  int v17; // r9d
  __int64 v18; // rcx
  __int64 v19; // r8
  __int64 v20; // r9
  char v21; // [rsp-8h] [rbp-20h]

  v21 = v6;
  if ( *(_DWORD *)(a1 + 40) != 0 )
  {
    dump_write_crash_context_and_walk(a1, a2, a3, a4, a5, a6);
    dump_enter_cpu_save_msr_state_ex((__int64)&loc_FFFFFFFF809391DF, *(unsigned int *)(a1 + 40), v14, v15, v16, v17);
    tailq_bad_link_panic_fmt(12, (__int64)"fdrop: count %d", *(unsigned int *)(a1 + 40), v18, v19, v20, v21);
  }
  v8 = *(__int64 (__fastcall **)(__int64, __int64, int, int, int, int))(*(_QWORD *)(a1 + 8) + 56LL);
  if ( __ROR8__((char *)j_nvme_ns_get_geometry_info - (char *)v8, 3) > 0x3A5u )
    cfi_check_fail_report((__int64)qword_FFFFFFFF824460F0, *(_QWORD *)(*(_QWORD *)(a1 + 8) + 56LL), a3, a4);
  v9 = ((__int64 (__fastcall *)(unsigned __int64))v8)(a1);
  v10 = -1;
  v11 = *(_DWORD *)(a1 + 100) - 5;
  if ( v11 <= 7 )
    v10 = *((_DWORD *)qword_FFFFFFFF815EFA80 + v11);
  _InterlockedSub(&dword_FFFFFFFF83BC1E8C, 1u);
  apic_release_resource_refcount(*(_QWORD *)(a1 + 16));
  free_large_block(*(_QWORD *)(a1 + 56), (__int64)&qword_FFFFFFFF8278EFF0);
  v12 = *(_QWORD *)(a1 + 88);
  if ( v12 != 0 )
  {
    free_large_block(v12, (__int64)&qword_FFFFFFFF82445FE0);
    *(_QWORD *)(a1 + 88) = 0;
  }
  budget_resource_return_validate_and_release(*(unsigned int *)(a1 + 96), v10, 1, 0);
  uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83BC1E90, a1, 0);
  return v9;
}


//########## 0xffffffff80937890 kern_dup ##########
__int64 __fastcall kern_dup(__int64 a1, int a2, int a3, int a4, int a5)
{
  unsigned __int64 v5; // rbx
  __int64 v8; // r14
  unsigned int entry_locked; // eax
  __int64 v10; // r8
  __int64 v11; // r9
  int v12; // ecx
  int *v13; // rcx
  __int64 v14; // r8
  __int64 v15; // r9
  int v16; // eax
  __int64 v17; // rsi
  int v18; // edx
  __int64 v19; // r12
  __int64 result; // rax
  bool v21; // zf
  int v22; // esi
  __int64 v23; // rax
  __int64 v24; // rcx
  __int64 v25; // rdx
  __int64 v26; // r15
  unsigned __int64 v27; // rdi
  __int64 v28; // r12
  char *v29; // rdi
  __int64 v30; // r15
  __int64 v31; // rcx
  __int64 v32; // r8
  __int64 v33; // r9
  __int64 v34; // rax
  unsigned __int64 v35; // r15
  char *v36; // rax
  int v37; // r8d
  int v38; // r9d
  unsigned int v39; // ebx
  char v40; // [rsp+0h] [rbp-70h]
  char v41; // [rsp+0h] [rbp-70h]
  char v42; // [rsp+0h] [rbp-70h]
  __int64 v43; // [rsp+10h] [rbp-60h]
  __int64 v44; // [rsp+20h] [rbp-50h]
  __int64 v46; // [rsp+30h] [rbp-40h]
  int v48; // [rsp+3Ch] [rbp-34h] BYREF
  __int64 v49; // [rsp+40h] [rbp-30h]

  v49 = qword_FFFFFFFF83B5C310;
  v48 = a5;
  if ( a4 < 0 )
  {
    result = 9;
    goto LABEL_34;
  }
  v5 = (unsigned int)a5;
  if ( a5 < 0 )
  {
    v21 = a2 == 1;
  }
  else
  {
    v8 = *(_QWORD *)(*(_QWORD *)(a1 + 8) + 72LL);
    entry_locked = plimit_get_entry_locked(a1, 8);
    v12 = dword_FFFFFFFF83B60428;
    if ( entry_locked < dword_FFFFFFFF83B60428 )
      v12 = entry_locked;
    if ( (int)v5 < v12 )
    {
      sx_xlock(v8 + 64, 0, 0, 0, v10, v11);
      v16 = 9;
      if ( a4 <= *(_DWORD *)(v8 + 40) )
      {
        v13 = *(int **)v8;
        v17 = (unsigned int)a4;
        v18 = a4;
        v19 = 48LL * (unsigned int)a4;
        if ( *(_QWORD *)(*(_QWORD *)v8 + v19 + 8) != 0 )
        {
          if ( (a2 ^ 2 | (unsigned int)v5 ^ v18) == 0 )
          {
            *(_QWORD *)(a1 + 1032) = v17;
            v16 = 0;
            if ( a3 != 0 )
            {
              v13 = *(int **)v8;
              *(_BYTE *)(*(_QWORD *)v8 + v19 + 48) |= 1u;
            }
            goto LABEL_33;
          }
          if ( a2 == 2 )
          {
            if ( (int)v5 >= *v13 )
            {
              v22 = 2 * *v13;
              if ( v22 <= (int)v5 + 1 )
                v22 = v5 + 1;
              filedesc_grow_table((int **)v8, v22);
            }
            v23 = *(_QWORD *)(*(_QWORD *)(v8 + 32) + 8LL * ((unsigned int)v5 >> 6));
            if ( !_bittest64(&v23, v5) )
              fdesc_bitmap_set_bit_update((unsigned int **)v8, v5);
            goto LABEL_26;
          }
          v16 = fdalloc(a1, v5, &v48);
          if ( v16 == 0 )
          {
            LODWORD(v5) = v48;
LABEL_26:
            v46 = *(_QWORD *)v8 + v19 + 8;
            _InterlockedAdd((volatile signed __int32 *)(*(_QWORD *)v46 + 40LL), 1u);
            v24 = 48LL * (int)v5;
            v25 = *(_QWORD *)(*(_QWORD *)v8 + v24 + 8);
            v26 = *(_QWORD *)v8 + v24 + 8;
            v27 = *(_QWORD *)(*(_QWORD *)v8 + v24 + 32);
            v28 = *(_QWORD *)v8 + v24 + 16;
            v43 = v25;
            if ( v27 < (dword_FFFFFFFF83E2EF80 | 0xFFFFFFFFFFFFFE00LL) << 30 )
              free_large_block(v27, (__int64)&qword_FFFFFFFF82445AF0);
            kmem_bzero_small_buf((char *)v28, 0x20u, v25, v24, v14, v15, v40);
            v29 = (char *)v26;
            v44 = v26;
            v30 = v46;
            kmem_memcpy_buf(v29, (char *)v46, 0x2Cu, v31, v32, v33, v41);
            *(_QWORD *)(v28 + 24) = *(_QWORD *)(v46 + 32);
            *(_QWORD *)(v28 + 16) = *(_QWORD *)(v46 + 24);
            v34 = *(_QWORD *)(v46 + 8);
            *(_QWORD *)(v28 + 8) = *(_QWORD *)(v46 + 16);
            *(_QWORD *)v28 = v34;
            if ( *(_QWORD *)(v46 + 24) != 0 )
            {
              v35 = 8LL * *(__int16 *)(v46 + 32);
              v36 = (char *)malloc(v35, (__int64)&qword_FFFFFFFF82445AF0, 2u);
              *(_QWORD *)(v44 + 24) = v36;
              bcopy_overlap_safe(*(char **)(v46 + 24), v36, v35, v46, v37, v38, v42);
              v30 = v46;
            }
            *(_BYTE *)(v44 + 40) = *(_BYTE *)(v30 + 40) & 0xFE | a3;
            v13 = (int *)a1;
            *(_QWORD *)(a1 + 1032) = (int)v5;
            if ( v43 != 0 )
            {
              fdesc_dispatch_with_refcount(v8, v5, v43, a1);
              result = 0;
              goto LABEL_34;
            }
            v16 = 0;
          }
        }
      }
LABEL_33:
      v39 = v16;
      sx_xunlock(v8 + 64, 0, 0, (unsigned __int64)v13, v14, v15);
      result = v39;
      goto LABEL_34;
    }
    v21 = a2 == 1;
  }
  result = 9;
  if ( v21 )
    result = 22;
LABEL_34:
  if ( qword_FFFFFFFF83B5C310 != v49 )
    cpumode_stack_overflow_panic(a1);
  return result;
}


//########## 0xffffffff80939c70 kern_close ##########
__int64 __fastcall kern_close(__int64 a1, unsigned int a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  __int64 v9; // r15
  unsigned __int64 v10; // rcx
  __int64 v11; // r8
  __int64 v12; // r9
  __int64 v13; // r13
  __int64 v14; // rdx
  __int64 v15; // rcx
  __int64 v16; // r8
  __int64 v17; // r9
  __int64 v18; // r12
  unsigned __int64 v19; // rdi
  __int64 v20; // rax
  unsigned int v21; // ecx
  unsigned __int64 v22; // rdx
  unsigned __int64 v23; // rsi
  int v24; // esi
  bool v25; // cf
  unsigned int v26; // edx
  unsigned __int64 v27; // rsi
  char v29; // [rsp+0h] [rbp-50h]
  __int64 v30; // [rsp+18h] [rbp-38h]

  if ( a2 <= 2 )
  {
    if ( j_ctx_desc_type_eq_0x480000000000000f(*(_QWORD *)(a1 + 320))
      || (unsigned int)j_ctx_desc_type_eq_0x4800000000000010(*(_QWORD *)(a1 + 320)) != 0 )
    {
      mdbg_process_suspend_dispatch(a1, 0xA002030A);
      return 22;
    }
    if ( (*(_BYTE *)(*(_QWORD *)(a1 + 8) + 176LL) & 4) == 0
      && !ctx_desc_type_eq_0x4800000000000007(*(_QWORD *)(a1 + 320)) )
    {
      return 1;
    }
  }
  v9 = *(_QWORD *)(*(_QWORD *)(a1 + 8) + 72LL);
  if ( (*(_BYTE *)(a1 + 239) & 1) != 0 )
    audit_sysclose(a1, a2);
  sx_xlock(v9 + 64, 0, 0, 0, a5, a6);
  if ( (a2 & 0x80000000) != 0
    || (signed int)a2 > *(_DWORD *)(v9 + 40)
    || (v10 = a2, v13 = 48LL * a2, *(_QWORD *)(*(_QWORD *)v9 + v13 + 8) == 0) )
  {
    sx_xunlock(v9 + 64, 0, 0, v10, v11, v12);
    return 9;
  }
  v30 = *(_QWORD *)(*(_QWORD *)v9 + v13 + 8);
  if ( (unsigned int)return_zero_stub_first() != 0 )
    int3_trap_pad_2ca0b0();
  v18 = *(_QWORD *)v9 + v13 + 8;
  v19 = *(_QWORD *)(*(_QWORD *)v9 + v13 + 32);
  if ( v19 < (dword_FFFFFFFF83E2EF80 | 0xFFFFFFFFFFFFFE00LL) << 30 )
    free_large_block(v19, (__int64)&qword_FFFFFFFF82445AF0);
  kmem_bzero_small_buf((char *)(v18 + 8), 0x20u, v14, v15, v16, v17, v29);
  *(_QWORD *)v18 = 0;
  *(_QWORD *)(*(_QWORD *)(v9 + 32) + 8LL * (a2 >> 6)) &= __ROL8__(-2, a2);
  if ( (signed int)a2 < *(_DWORD *)(v9 + 44) )
    *(_DWORD *)(v9 + 44) = a2;
  if ( a2 == *(_DWORD *)(v9 + 40) )
  {
    v20 = *(_QWORD *)(v9 + 32);
    v21 = a2 >> 6;
    if ( (a2 & 0x3F) != 0 )
    {
      v22 = *(_QWORD *)(v20 + 8LL * v21) & ~(-1LL << (a2 & 0x3F));
      if ( v22 != 0 )
      {
        _BitScanReverse64(&v23, v22);
        v24 = (a2 & 0x7FFFFFC0) + v23;
LABEL_30:
        *(_DWORD *)(v9 + 40) = v24;
        return fdesc_dispatch_with_refcount(v9, a2, v30, a1);
      }
      v25 = v21-- == 0;
      v24 = -1;
      if ( v25 )
        goto LABEL_30;
    }
    v26 = v21 << 6;
    while ( 1 )
    {
      v27 = *(_QWORD *)(v20 + 8LL * v21);
      if ( v27 != 0 )
        break;
      v26 -= 64;
      if ( (int)v21-- <= 0 )
      {
        v24 = -1;
        goto LABEL_30;
      }
    }
    _BitScanReverse64(&v27, v27);
    v24 = v26 + v27;
    goto LABEL_30;
  }
  return fdesc_dispatch_with_refcount(v9, a2, v30, a1);
}


//########## 0xffffffff8093b670 closef ##########
__int64 __fastcall closef(unsigned __int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  _QWORD *v8; // rax
  __int64 v9; // rcx
  __int64 v10; // rax
  __int64 v11; // r12
  __int64 v12; // r15
  unsigned __int64 v13; // rcx
  __int64 v14; // r8
  __int64 v15; // r9
  __int64 i; // r12
  __int64 v17; // rax
  __int64 v18; // rcx
  __int64 v19; // r8
  __int64 v20; // r9
  __int64 v22; // rcx
  __int64 result; // rax
  __int64 v24; // [rsp+0h] [rbp-80h] BYREF
  __int64 v25; // [rsp+8h] [rbp-78h]
  int v26; // [rsp+14h] [rbp-6Ch]
  char **v27; // [rsp+20h] [rbp-60h] BYREF
  __int64 v28; // [rsp+28h] [rbp-58h]
  __int64 v29; // [rsp+30h] [rbp-50h]
  int v30; // [rsp+38h] [rbp-48h]
  __int64 *v31; // [rsp+40h] [rbp-40h]
  int v32; // [rsp+48h] [rbp-38h]
  __int64 v33; // [rsp+50h] [rbp-30h]

  v33 = qword_FFFFFFFF83B5C310;
  if ( a2 != 0 && *(_WORD *)(a1 + 32) == 1 )
  {
    v8 = *(_QWORD **)(a2 + 8);
    v9 = v8[375];
    if ( (*(_BYTE *)(v9 + 176) & 1) != 0 )
    {
      v10 = *(_QWORD *)(a1 + 24);
      v24 = 0;
      v25 = 0;
      v26 = 2;
      v27 = &off_FFFFFFFF81D1DD48;
      v28 = v10;
      v29 = v9;
      v30 = 2;
      v31 = &v24;
      v32 = 64;
      vfs_fsync_dispatch_by_offset_hook(*(_QWORD **)(v10 + 8), (__int64)&v27, (__int64)&v24, v9);
      v8 = *(_QWORD **)(a2 + 8);
    }
    v11 = v8[10];
    if ( v11 != 0 )
    {
      v12 = v8[9] + 64LL;
      sx_xlock(v12, 0, 0, 0, a5, a6);
      for ( i = *(_QWORD *)(v11 + 32); i != *(_QWORD *)(*(_QWORD *)(a2 + 8) + 80LL); i = *(_QWORD *)(i + 32) )
      {
        if ( (*(_BYTE *)(*(_QWORD *)(i + 16) + 176LL) & 1) != 0 )
        {
          ++*(_DWORD *)(i + 4);
          sx_xunlock(v12, 0, 0, v13, v14, v15);
          v24 = 0;
          v25 = 0;
          v26 = 2;
          v17 = *(_QWORD *)(a1 + 24);
          v18 = *(_QWORD *)(i + 16);
          v27 = &off_FFFFFFFF81D1DD48;
          v28 = v17;
          v29 = v18;
          v30 = 2;
          v31 = &v24;
          v32 = 64;
          vfs_fsync_dispatch_by_offset_hook(*(_QWORD **)(v17 + 8), (__int64)&v27, (__int64)&v24, v18);
          sx_xlock(v12, 0, 0, 0, v19, v20);
          if ( (*(_DWORD *)(i + 4))-- == 1 && *(_DWORD *)(i + 8) != 0 )
          {
            *(_DWORD *)(i + 8) = 0;
            sx_xlock_sig_or_panic(i);
          }
        }
      }
      sx_xunlock(v12, 0, 0, v13, v14, v15);
    }
  }
  v22 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)(a1 + 40), 0xFFFFFFFF);
  result = 0;
  if ( (_DWORD)v22 == 1 )
    result = fdesc_release_last_ref(a1, a2, a3, v22, a5, a6);
  if ( qword_FFFFFFFF83B5C310 != v33 )
    cpumode_stack_overflow_panic(a1);
  return result;
}


//########## 0xffffffff8093a5e0 falloc_noinstall ##########
__int64 __fastcall falloc_noinstall(__int64 a1, char **a2)
{
  int v2; // eax
  unsigned int v5; // r15d
  char *v6; // rax
  char *v7; // r12
  int v8; // edx
  int v9; // ecx
  int v10; // r8d
  int v11; // r9d

  v2 = dword_FFFFFFFF83B60424;
  if ( dword_FFFFFFFF83BC1E8C >= dword_FFFFFFFF83B60424 + dword_FFFFFFFF83B60424 / -20 )
  {
    if ( (unsigned int)gbase_ioctl_dispatch_request_from_dev(a1, 3) != 0 )
      goto LABEL_6;
    v2 = dword_FFFFFFFF83B60424;
  }
  if ( dword_FFFFFFFF83BC1E8C < v2 )
  {
    _InterlockedAdd(&dword_FFFFFFFF83BC1E8C, 1u);
    v5 = 0;
    v6 = umem_magazine_cache_alloc_slow(qword_FFFFFFFF83BC1E90, 0, 258);
    *((_DWORD *)v6 + 10) = 1;
    v7 = v6;
    *((_QWORD *)v6 + 2) = crhold(*(_QWORD *)(a1 + 320));
    *((_QWORD *)v7 + 1) = &off_FFFFFFFF82445EE8;
    *((_DWORD *)v7 + 24) = -1;
    *((_QWORD *)v7 + 10) = 0;
    *a2 = v7;
    return v5;
  }
LABEL_6:
  v5 = 23;
  if ( (unsigned int)ratelimit_check_and_inc(qword_FFFFFFFF83BC1E78, byte_FFFFFFFF83BC1E88, 1) != 0 )
    j_kprintf_va_log_hdmi_entry(
      (unsigned int)"kern.maxfiles limit exceeded by uid %i, please see tuning(7).\n",
      *(_DWORD *)(*(_QWORD *)(a1 + 320) + 8LL),
      v8,
      v9,
      v10,
      v11);
  return v5;
}


//########## 0xffffffff8093a500 fdesc_falloc_install_file ##########
__int64 __fastcall fdesc_falloc_install_file(__int64 a1, char **a2, _DWORD *a3, int a4, __int64 *a5)
{
  __int64 result; // rax
  __int64 v10; // rdi
  char *v11; // r15
  __int64 v12; // rdx
  __int64 v13; // rcx
  __int64 v14; // r8
  __int64 v15; // r9
  __int64 v16; // rcx
  unsigned int v17; // ebx
  int v19; // [rsp+14h] [rbp-3Ch] BYREF
  char *v20; // [rsp+18h] [rbp-38h] BYREF
  __int64 v21; // [rsp+20h] [rbp-30h]

  v21 = qword_FFFFFFFF83B5C310;
  result = falloc_noinstall(a1, &v20);
  if ( (_DWORD)result == 0 )
  {
    v11 = v20;
    result = fdesc_alloc_slot_install(a1, (__int64)v20, &v19, a4, a5);
    if ( (_DWORD)result != 0 )
    {
      v16 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)v11 + 10, 0xFFFFFFFF);
      if ( (_DWORD)v16 == 1 )
      {
        v17 = result;
        fdesc_release_last_ref((unsigned __int64)v11, a1, v12, v16, v14, v15);
        result = v17;
      }
    }
    else
    {
      if ( a2 != nullptr )
      {
        *a2 = v11;
      }
      else if ( _InterlockedExchangeAdd((volatile signed __int32 *)v11 + 10, 0xFFFFFFFF) == 1 )
      {
        fdesc_release_last_ref((unsigned __int64)v11, a1, v12, v13, v14, v15);
      }
      result = 0;
      if ( a3 != nullptr )
        *a3 = v19;
    }
  }
  if ( qword_FFFFFFFF83B5C310 != v21 )
    cpumode_stack_overflow_panic(v10);
  return result;
}


//########## 0xffffffff8093bd50 finit ##########
void __fastcall finit(__int64 a1, int a2, __int16 a3, __int64 a4, __int64 a5)
{
  *(_QWORD *)a1 = a4;
  *(_DWORD *)(a1 + 36) = a2;
  *(_WORD *)(a1 + 32) = a3;
  *(_QWORD *)(a1 + 8) = a5;
}


//########## 0xffffffff8093ab60 filedesc_copy_table ##########
char *__fastcall filedesc_copy_table(__int64 a1, char a2)
{
  char *v4; // rbx
  int v5; // esi
  __int64 v6; // rcx
  __int64 v7; // r8
  __int64 v8; // r9
  __int64 v9; // rdi
  __int64 v10; // rdi
  __int64 v11; // rdi

  v4 = umem_magazine_cache_alloc_slow(qword_FFFFFFFF83BC1EB0, 0, 258);
  camera_sx_init_wrapper((__int64)(v4 + 64), (__int64)"filedesc structure", 0);
  *((_DWORD *)v4 + 13) = 1;
  *((_DWORD *)v4 + 14) = 1;
  *((_WORD *)v4 + 24) = 0;
  *((_QWORD *)v4 + 4) = v4 + 1120;
  *((_DWORD *)v4 + 10) = -1;
  *(_QWORD *)v4 = v4 + 152;
  *((_DWORD *)v4 + 38) = 20;
  if ( a1 != 0 )
  {
    if ( a2 != 0 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      if ( v5 >= 20 )
        filedesc_grow_table((int **)v4, v5 + 1);
    }
    sx_slock(a1 + 64, 0);
    v9 = *(_QWORD *)(a1 + 8);
    *((_QWORD *)v4 + 1) = v9;
    if ( v9 != 0 )
      vnode_ref_acquire(v9);
    v10 = *(_QWORD *)(a1 + 16);
    *((_QWORD *)v4 + 2) = v10;
    if ( v10 != 0 )
      vnode_ref_acquire(v10);
    v11 = *(_QWORD *)(a1 + 24);
    *((_QWORD *)v4 + 3) = v11;
    if ( v11 != 0 )
      vnode_ref_acquire(v11);
    if ( a2 != 0 )
    {
      while ( *(_DWORD *)(a1 + 40) >= **(_DWORD **)v4 )
      {
        sx_sunlock(a1 + 64, 0, 0, *(_QWORD *)v4, v7, v8);
        filedesc_grow_table((int **)v4, *(_DWORD *)(a1 + 40) + 1);
        sx_slock(a1 + 64, 0);
      }
    }
    else
    {
      sx_sunlock(a1 + 64, 0, 0, v6, v7, v8);
    }
    bignum_big_endian_add_and_compare(v4 + 120, qword_FFFFFFFF82445B80, (__int64)qword_FFFFFFFF83BC1E40);
  }
  return v4;
}


//########## 0xffffffff8093a140 fdesc_fget_checked_file ##########
__int64 __fastcall fdesc_fget_checked_file(_QWORD *a1, int *a2)
{
  unsigned __int64 v4; // rdi
  __int64 v5; // r8
  __int64 v6; // r9
  unsigned int v7; // r14d
  __int64 v9; // r15
  __int64 v10; // rdx
  __int64 v11; // r8
  __int64 v12; // r9
  _DWORD **v13; // r12
  _DWORD *v14; // rax
  __int64 v15; // r13
  _DWORD *v16; // r15
  signed __int32 v17; // eax
  __int64 v18; // rcx
  unsigned __int64 v19; // r13
  int v20; // eax
  __int64 v21; // r12
  int v22; // eax
  __int64 v23; // rdx
  __int64 v24; // rcx
  char v25; // [rsp+0h] [rbp-70h]
  int *v26; // [rsp+8h] [rbp-68h]
  char **v27; // [rsp+10h] [rbp-60h] BYREF
  __int64 v28; // [rsp+18h] [rbp-58h]
  int v29; // [rsp+20h] [rbp-50h]
  _QWORD *v30; // [rsp+28h] [rbp-48h]
  __int64 v31; // [rsp+30h] [rbp-40h] BYREF
  __int64 v32; // [rsp+40h] [rbp-30h]

  v32 = qword_FFFFFFFF83B5C310;
  v7 = gbase_ioctl_dispatch_request_from_dev((__int64)a1, 683);
  if ( v7 != 0 )
    goto LABEL_2;
  v26 = a2;
  v9 = *a2;
  hdmi_icc_build_msg_ex(0, &v31, 0x200000000020000LL, 0, v5, v6, v25);
  v7 = 9;
  v13 = *(_DWORD ***)(a1[1] + 72LL);
  v14 = *v13;
  if ( *v13 == nullptr )
    goto LABEL_2;
  if ( (unsigned int)v9 >= *v14 )
    goto LABEL_2;
  v15 = 12 * v9;
  v4 = *(_QWORD *)&v14[12 * v9 + 2];
  if ( v4 == 0 )
    goto LABEL_2;
  do
  {
    while ( 1 )
    {
      v17 = *(_DWORD *)(v4 + 40);
      if ( v17 != 0 )
        break;
      v16 = *v13;
LABEL_9:
      v4 = *(_QWORD *)&v16[v15 + 2];
      if ( v4 == 0 )
        goto LABEL_2;
    }
    v18 = (unsigned int)(v17 + 1);
  }
  while ( v17 != _InterlockedCompareExchange((volatile signed __int32 *)(v4 + 40), v18, v17) );
  v16 = *v13;
  if ( v4 != *(_QWORD *)&(*v13)[v15 + 2] )
  {
    if ( _InterlockedExchangeAdd((volatile signed __int32 *)(v4 + 40), 0xFFFFFFFF) == 1 )
      fdesc_release_last_ref(v4, __readgsqword(0), v10, v18, v11, v12);
    goto LABEL_9;
  }
  if ( *(_UNKNOWN ***)(v4 + 8) == &off_FFFFFFFF82445EE8 )
  {
    v7 = 9;
    if ( _InterlockedExchangeAdd((volatile signed __int32 *)(v4 + 40), 0xFFFFFFFF) == 1 )
      goto LABEL_24;
  }
  else
  {
    v19 = v4;
    gsched_thread_update_iodomain_slot(a1, v4);
    v20 = v26[2];
    if ( v20 == 53 )
    {
      v7 = 0;
      a1[129] = 200112;
      goto LABEL_22;
    }
    v21 = *(_QWORD *)(v19 + 24);
    if ( v21 != 0 )
    {
      vfs_vnode_ops_dispatch(
        *(_QWORD *)(v19 + 24),
        0x200400u,
        (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_descrip.c",
        1613);
      v22 = v26[2];
      v27 = &off_FFFFFFFF81D1DBC8;
      v28 = v21;
      v29 = v22;
      v30 = a1 + 129;
      v7 = vfs_fsync_dispatch_by_offset_alt(
             *(_QWORD **)(v21 + 8),
             (__int64)&v27,
             (__int64)&off_FFFFFFFF81D1DBC8,
             (__int64)(a1 + 129));
      v27 = &off_FFFFFFFF81D1D448;
      v28 = v21;
      v29 = 0;
      evf_dispatch_event_slot34(*(_QWORD **)(v21 + 8), (__int64)&v27, v23, v24);
LABEL_22:
      v4 = v19;
    }
    else
    {
      v18 = *(unsigned __int16 *)(v19 + 32);
      v4 = v19;
      v7 = 45;
      if ( (unsigned int)v18 <= 0x12 )
      {
        v10 = 294924;
        if ( _bittest((const int *)&v10, v18) )
        {
          v7 = 22;
          if ( v20 == 6 )
          {
            v7 = 0;
            a1[129] = 512;
          }
        }
      }
    }
    if ( _InterlockedExchangeAdd((volatile signed __int32 *)(v4 + 40), 0xFFFFFFFF) == 1 )
LABEL_24:
      fdesc_release_last_ref(v4, (int)a1, v10, v18, v11, v12);
  }
LABEL_2:
  if ( qword_FFFFFFFF83B5C310 != v32 )
    cpumode_stack_overflow_panic(v4);
  return v7;
}


//########## 0xffffffff8093bd70 fd_table_lookup_ref_entry ##########
__int64 __fastcall fd_table_lookup_ref_entry(
        _QWORD *a1,
        unsigned int a2,
        unsigned __int64 *a3,
        __int64 a4,
        __int64 a5,
        __int64 a6)
{
  unsigned int **v7; // r13
  __int64 result; // rax
  unsigned int *v9; // rdx
  __int64 v11; // r12
  unsigned __int64 v12; // rdi
  unsigned int *v13; // rbx
  signed __int32 v14; // eax
  __int64 v15; // rcx

  *a3 = 0;
  v7 = *(unsigned int ***)(a1[1] + 72LL);
  result = 9;
  v9 = *v7;
  if ( *v7 == nullptr )
    return result;
  if ( a2 >= *v9 )
    return result;
  v11 = 12LL * (int)a2;
  v12 = *(_QWORD *)&v9[v11 + 2];
  if ( v12 == 0 )
    return result;
  do
  {
    while ( 1 )
    {
      v14 = *(_DWORD *)(v12 + 40);
      if ( v14 != 0 )
        break;
      v13 = *v7;
LABEL_6:
      v12 = *(_QWORD *)&v13[v11 + 2];
      if ( v12 == 0 )
        return 9;
    }
    v15 = (unsigned int)(v14 + 1);
  }
  while ( v14 != _InterlockedCompareExchange((volatile signed __int32 *)(v12 + 40), v15, v14) );
  v13 = *v7;
  if ( v12 != *(_QWORD *)&(*v7)[v11 + 2] )
  {
    if ( _InterlockedExchangeAdd((volatile signed __int32 *)(v12 + 40), 0xFFFFFFFF) == 1 )
      fdesc_release_last_ref(v12, __readgsqword(0), (__int64)v9, v15, a5, a6);
    goto LABEL_6;
  }
  if ( *(_UNKNOWN ***)(v12 + 8) != &off_FFFFFFFF82445EE8 )
  {
    v15 = a4;
    if ( (unsigned int)(a4 - 1) < 2 )
    {
      if ( ((unsigned int)a4 & *(_DWORD *)(v12 + 36)) == 0 )
        goto LABEL_21;
LABEL_20:
      *a3 = v12;
      gsched_thread_update_iodomain_slot(a1, v12);
      return 0;
    }
    if ( (_DWORD)a4 != 0x40000 || (*(_DWORD *)(v12 + 36) & 0x40001) != 0 && (*(_DWORD *)(v12 + 36) & 2) == 0 )
      goto LABEL_20;
  }
LABEL_21:
  if ( _InterlockedExchangeAdd((volatile signed __int32 *)(v12 + 40), 0xFFFFFFFF) == 1 )
    fdesc_release_last_ref(v12, (int)a1, (__int64)v9, v15, a5, a6);
  return 9;
}


