//########## 0xffffffff804b3810 cr_set_ucred_ref ##########
// direct callees w/ cred-ish names:
int __fastcall cr_set_ucred_ref(__int64 a1)
{
  __int64 v1; // r12
  __int64 v2; // rbx
  volatile signed __int32 *v4; // rax
  int result; // eax

  v1 = *(_QWORD *)(a1 + 8);
  v2 = *(_QWORD *)(a1 + 320);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v1 + 328), 0, 0);
  v4 = *(volatile signed __int32 **)(v1 + 64);
  _InterlockedAdd(v4, 1u);
  *(_QWORD *)(a1 + 320) = v4;
  result = mtx_unlock_flags_internal((volatile signed __int64 *)(v1 + 328), 0, 0);
  if ( v2 != 0 )
    return apic_release_resource_refcount(v2);
  return result;
}


//########## 0xffffffff804d08b0 vm_map_entry_try_merge_prev ##########
// direct callees w/ cred-ish names:
void __fastcall vm_map_entry_try_merge_prev(__int64 a1, __int64 a2)
{
  __int64 v2; // r15
  __int64 v3; // rdx
  int v4; // ecx
  int v5; // r13d
  bool v6; // r12
  __int64 v7; // rbx
  __int64 v8; // rdx
  __int64 v9; // rbx
  __int64 v10; // rax
  __int64 v11; // rbx
  __int64 v12; // r15
  _QWORD *v13; // r12
  __int64 *v14; // r14
  __int64 v15; // rax
  __int64 v16; // rcx
  int v17; // edx
  __int64 v18; // r14
  int v19; // eax
  _QWORD *v20; // rsi
  __int64 v21; // rdi
  __int64 v22; // rdi
  unsigned __int64 v23; // rax
  unsigned __int64 v24; // rbx
  int v25; // eax
  int v26; // ecx
  __int64 v27; // r15
  __int64 v28; // r14
  __int64 v29; // rsi
  __int64 v30; // rdi
  __int64 v31; // rdi
  unsigned __int64 v32; // rax
  unsigned __int64 v33; // rbx
  __int64 v34; // [rsp+18h] [rbp-38h]
  __int64 v35; // [rsp+20h] [rbp-30h]
  __int64 v36; // [rsp+20h] [rbp-30h]

  v2 = *(_QWORD *)(a2 + 80);
  v3 = *(_QWORD *)(__readgsqword(0) + 8);
  if ( *(_DWORD *)(v3 + 1492) < 0x2000000u && v2 != 0 && (*(_BYTE *)(v2 + 162) & 1) != 0 )
    return;
  v4 = *(_DWORD *)(a2 + 96);
  if ( (v4 & 0x43102) != 0
    || (v4 & 0x800000) != 0 && (*(_BYTE *)(a1 + 580) & 2) == 0 && *(_DWORD *)(v3 + 1496) < 0x6000000u )
  {
    return;
  }
  v5 = 0;
  v6 = v2 != 0 && *(_BYTE *)(v2 + 157) == 2;
  v7 = *(_QWORD *)a2;
  if ( *(_QWORD *)a2 != a1 )
  {
    v8 = *(_QWORD *)(v7 + 40);
    if ( v8 == *(_QWORD *)(a2 + 32)
      && *(_QWORD *)(v7 + 80) == v2
      && (v2 == 0 || *(_QWORD *)(v7 + 88) + v8 - *(_QWORD *)(v7 + 32) == *(_QWORD *)(a2 + 88))
      && *(_DWORD *)(v7 + 96) == v4
      && *(_WORD *)(v7 + 100) == *(_WORD *)(a2 + 100)
      && *(_WORD *)(v7 + 102) == *(_WORD *)(a2 + 102)
      && *(_BYTE *)(v7 + 104) == *(_BYTE *)(a2 + 104) )
    {
      v17 = *(_DWORD *)(v7 + 108);
      if ( v17 == *(_DWORD *)(a2 + 108)
        && (v17 == 0 || *(_BYTE *)(v7 + 335) == *(_BYTE *)(a2 + 335))
        && *(_BYTE *)(v7 + 332) == *(_BYTE *)(a2 + 332)
        && *(_BYTE *)(v7 + 334) == *(_BYTE *)(a2 + 334)
        && *(_QWORD *)(v7 + 112) == *(_QWORD *)(a2 + 112) )
      {
        v18 = a2;
        v35 = a1;
        if ( *(_QWORD *)(v7 + 296) != *(_QWORD *)(a2 + 296)
          || *(_DWORD *)(v7 + 324) != *(_DWORD *)(a2 + 324)
          || *(_WORD *)(v7 + 328) != *(_WORD *)(a2 + 328)
          || *(_DWORD *)(v7 + 320) != *(_DWORD *)(a2 + 320)
          || *(_DWORD *)(a1 + 576) <= 0x54FFFFFu && *(_QWORD *)(v7 + 304) != *(_QWORD *)(a2 + 304)
          || (v4 & 0x800000) != 0 && *(_QWORD *)(v7 + 312) != *(_QWORD *)(a2 + 312) )
        {
LABEL_54:
          a1 = v35;
          a2 = v18;
          goto LABEL_14;
        }
        v19 = strncmp_bounded_compare(v7 + 336, a2 + 336, 32);
        a2 = v18;
        a1 = v35;
        if ( v19 == 0 )
        {
          v34 = *(_QWORD *)(v18 + 32);
          vm_map_entry_unlink_free(v35, v7);
          v5 = 0;
          if ( v6 )
          {
            vm_map_entry_release_object(v35, (_QWORD *)v18);
            v5 = 1;
          }
          *(_QWORD *)(v18 + 32) = *(_QWORD *)(v7 + 32);
          *(_QWORD *)(v18 + 88) = *(_QWORD *)(v7 + 88);
          v20 = *(_QWORD **)v18;
          if ( *(_QWORD *)v18 != v35 )
            vm_map_entry_update_max_free(v35, v20);
          v21 = *(_QWORD *)(v7 + 80);
          if ( v21 != 0 )
            vm_object_shadow_chain_collapse(v21, (__int64)v20);
          v22 = *(_QWORD *)(v7 + 112);
          if ( v22 != 0 )
            apic_release_resource_refcount(v22);
          vm_map_entry_release(v35, v7);
          if ( (*(_BYTE *)(v18 + 320) & 8) != 0 && (v34 & 0x1FFFFF) != 0 )
          {
            v23 = v34 & 0xFFFFFFFFFFE00000LL;
            if ( *(_QWORD *)(v18 + 32) <= (v34 & 0xFFFFFFFFFFE00000LL) )
            {
              v24 = v23 + 0x200000;
              if ( v23 + 0x200000 <= *(_QWORD *)(v18 + 40) && (*(_BYTE *)(v35 + 580) & 1) != 0 )
              {
                pmap_remove_page_range_locked(*(_QWORD *)(v35 + 472), v34 & 0xFFFFFFFFFFE00000LL, v24);
                pmap_object_init_pt(
                  *(_QWORD *)(v35 + 472),
                  v34 & 0xFFFFFFFFFFE00000LL,
                  v24,
                  *(_QWORD *)(v18 + 80),
                  (v34 & 0xFFFFFFFFFFE00000LL) + *(_QWORD *)(v18 + 88) - *(_QWORD *)(v18 + 32),
                  *(unsigned __int16 *)(v18 + 100),
                  1u);
              }
            }
          }
          goto LABEL_54;
        }
      }
    }
  }
LABEL_14:
  v9 = *(_QWORD *)(a2 + 8);
  if ( v9 != a1 )
  {
    v10 = *(_QWORD *)(a2 + 40);
    if ( v10 == *(_QWORD *)(v9 + 32)
      && *(_QWORD *)(v9 + 80) == v2
      && (v2 == 0 || *(_QWORD *)(a2 + 88) + v10 - *(_QWORD *)(a2 + 32) == *(_QWORD *)(v9 + 88)) )
    {
      v25 = *(_DWORD *)(v9 + 96);
      if ( v25 == *(_DWORD *)(a2 + 96)
        && *(_WORD *)(v9 + 100) == *(_WORD *)(a2 + 100)
        && *(_WORD *)(v9 + 102) == *(_WORD *)(a2 + 102)
        && *(_BYTE *)(v9 + 104) == *(_BYTE *)(a2 + 104) )
      {
        v26 = *(_DWORD *)(v9 + 108);
        if ( v26 == *(_DWORD *)(a2 + 108)
          && (v26 == 0 || *(_BYTE *)(v9 + 335) == *(_BYTE *)(a2 + 335))
          && *(_BYTE *)(v9 + 332) == *(_BYTE *)(a2 + 332)
          && *(_BYTE *)(v9 + 334) == *(_BYTE *)(a2 + 334)
          && *(_QWORD *)(v9 + 112) == *(_QWORD *)(a2 + 112) )
        {
          v27 = a1;
          v28 = a2;
          if ( *(_QWORD *)(v9 + 296) != *(_QWORD *)(a2 + 296)
            || *(_DWORD *)(v9 + 324) != *(_DWORD *)(a2 + 324)
            || *(_WORD *)(v9 + 328) != *(_WORD *)(a2 + 328)
            || *(_DWORD *)(v9 + 320) != *(_DWORD *)(a2 + 320)
            || (v25 & 0x800000) != 0 && *(_QWORD *)(v9 + 312) != *(_QWORD *)(a2 + 312)
            || (unsigned int)strncmp_bounded_compare(v9 + 336, a2 + 336, 32) != 0 )
          {
            goto LABEL_74;
          }
          v36 = *(_QWORD *)(v9 + 32);
          vm_map_entry_unlink_free(v27, v9);
          if ( ((unsigned __int8)v5 | !v6) == 0 )
          {
            vm_map_entry_release_object(v27, (_QWORD *)v28);
            v5 = 1;
          }
          *(_QWORD *)(v28 + 40) = *(_QWORD *)(v9 + 40);
          vm_map_entry_update_max_free(v27, (_QWORD *)v28);
          v30 = *(_QWORD *)(v9 + 80);
          if ( v30 != 0 )
            vm_object_shadow_chain_collapse(v30, v29);
          v31 = *(_QWORD *)(v9 + 112);
          if ( v31 != 0 )
            apic_release_resource_refcount(v31);
          vm_map_entry_release(v27, v9);
          if ( (*(_BYTE *)(v28 + 320) & 8) != 0
            && (v36 & 0x1FFFFF) != 0
            && (v32 = v36 & 0xFFFFFFFFFFE00000LL, *(_QWORD *)(v28 + 32) <= (v36 & 0xFFFFFFFFFFE00000LL))
            && (v33 = v32 + 0x200000, v32 + 0x200000 <= *(_QWORD *)(v28 + 40))
            && (*(_BYTE *)(v27 + 580) & 1) != 0 )
          {
            pmap_remove_page_range_locked(*(_QWORD *)(v27 + 472), v32, v32 + 0x200000);
            pmap_object_init_pt(
              *(_QWORD *)(v27 + 472),
              v36 & 0xFFFFFFFFFFE00000LL,
              v33,
              *(_QWORD *)(v28 + 80),
              (v36 & 0xFFFFFFFFFFE00000LL) + *(_QWORD *)(v28 + 88) - *(_QWORD *)(v28 + 32),
              *(unsigned __int16 *)(v28 + 100),
              1u);
            a1 = v27;
            a2 = v28;
          }
          else
          {
LABEL_74:
            a2 = v28;
            a1 = v27;
          }
        }
      }
    }
  }
  if ( v5 != 0 )
  {
    v11 = *(_QWORD *)(a2 + 80);
    v12 = a1;
    v13 = (_QWORD *)a2;
    v14 = (__int64 *)umem_magazine_cache_alloc_slow(qword_FFFFFFFF82F98C00, 0, 2);
    v14[2] = (__int64)v13[11] >> 14;
    v14[3] = v12;
    v15 = v13[4];
    v14[4] = v15;
    v14[5] = (v13[11] + v13[5] - v15) >> 14;
    rw_wlock_hard((volatile signed __int64 *)(v11 + 24), 0, 0);
    vm_map_entry_splay_lookup(v11, v14);
    rw_wunlock_cookie((volatile signed __int64 *)(v11 + 24), 0, 0, v16);
  }
}


//########## 0xffffffff804d80e0 vm_map_entry_gap_adjust_for_stack ##########
// direct callees w/ cred-ish names:
unsigned __int64 __fastcall vm_map_entry_gap_adjust_for_stack(__int64 a1, unsigned __int64 a2)
{
  unsigned __int64 v2; // rcx
  __int64 *v5; // rdi
  __int64 v6; // rsi
  unsigned __int64 v7; // rdx
  unsigned __int64 v8; // rax
  unsigned __int64 v9; // r8
  unsigned __int64 v10; // rcx
  unsigned __int64 v11; // rdi
  unsigned __int64 v12; // rsi
  unsigned __int64 v13; // rdi
  unsigned __int64 v14; // r9
  unsigned __int64 v15; // r8
  bool v16; // cc
  unsigned __int64 v17; // rdi
  unsigned __int64 v18; // rsi
  int v19; // esi
  int v20; // r15d
  __int64 v21; // r12
  __int64 v22; // r15
  char v23; // r13
  __int64 v24; // rax
  __int64 v25; // rax
  unsigned __int64 v26; // rdx
  bool v27; // cf
  __int64 v28; // rdx
  __int64 v29; // rsi
  int v30; // eax
  __int64 v31; // r13
  __int64 v32; // rcx
  __int64 v33; // r12
  unsigned __int64 v34; // r13
  unsigned __int64 v35; // r12
  bool v36; // al
  unsigned __int64 v37; // r12
  __int64 v38; // rsi
  __int64 v39; // r12
  __int64 v40; // r15
  unsigned __int64 result; // rax
  __int64 v42; // r12
  __int64 v43; // r15
  unsigned __int64 v44; // [rsp+10h] [rbp-30h]

  v2 = *(_QWORD *)(a2 + 32);
  if ( v2 < 0x800000000000LL && *(_WORD *)(a2 + 102) != 0 && (*(_BYTE *)(a2 + 98) & 8) == 0 )
  {
    v5 = *(__int64 **)a2;
    v6 = *(_QWORD *)(a2 + 8);
    v7 = *(_QWORD *)(a2 + 40);
    v8 = v2 & 0x7FFFFFE00000LL;
    while ( v5 != (__int64 *)a1 )
    {
      if ( *((_WORD *)v5 + 51) != 0 )
      {
        v9 = v5[5];
        if ( (*((_BYTE *)v5 + 98) & 8) == 0 )
        {
          if ( v2 < ((v9 + 0x1FFFFF) & 0xFFFFFFFFFFE00000LL) )
            v8 += 0x200000LL;
          break;
        }
        if ( v8 > v9 )
          break;
      }
      else if ( v8 > v5[5] )
      {
        break;
      }
      v5 = (__int64 *)*v5;
    }
    v10 = (v7 + 0x1FFFFF) & 0xFFFFFFFFFFE00000LL;
    while ( v6 != a1 )
    {
      if ( *(_WORD *)(v6 + 102) != 0 )
      {
        v11 = *(_QWORD *)(v6 + 32);
        if ( (*(_BYTE *)(v6 + 98) & 8) == 0 )
        {
          if ( (v11 & 0xFFFFFFFFFFE00000LL) < v7 )
            v10 -= 0x200000LL;
          break;
        }
        if ( v11 >= v10 )
          break;
      }
      else if ( *(_QWORD *)(v6 + 32) >= v10 )
      {
        break;
      }
      v6 = *(_QWORD *)(v6 + 8);
    }
    v12 = 0x10000000000LL;
    v13 = 0x80000000000LL;
    v14 = 0xFF0000000LL;
    if ( v8 > 0x10000000000LL )
      v12 = v8;
    if ( v10 < 0x80000000000LL )
      v13 = v10;
    v15 = (v13 - v12) >> 21;
    v16 = v13 <= v12;
    v17 = 0x7F0000000LL;
    if ( v16 )
      LODWORD(v15) = 0;
    if ( v8 > 0x7F0000000LL )
      v17 = v8;
    if ( v10 < 0xFF0000000LL )
      v14 = v10;
    v18 = (v14 - v17) >> 21;
    if ( v14 <= v17 )
      LODWORD(v18) = 0;
    v19 = v15 + v18;
    v20 = ((v10 - v8) >> 21) - v19;
    if ( v10 <= v8 )
      v20 = 0;
    pmap_pcpu_slot_release_pages(0, v19);
    pmap_pcpu_slot_release_pages(*(char *)(a2 + 333), v20);
  }
  vm_map_entry_unlink_free(a1, a2);
  v21 = *(_QWORD *)(a2 + 40) - *(_QWORD *)(a2 + 32);
  v22 = *(_QWORD *)(a2 + 80);
  *(_QWORD *)(a1 + 440) -= v21;
  v23 = *(_BYTE *)(a2 + 334);
  if ( v23 != -1 && (*(_DWORD *)(a2 + 96) & 0x480000) == 0x400000 )
  {
    *(_DWORD *)(a2 + 96) &= 0xFFB7FFFF;
    if ( v23 >= 0 )
    {
      mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF82F98AB8, 0, 0);
      v24 = dword_FFFFFFFF82F98C10;
      if ( v23 == 2 )
        v24 = 0;
      v25 = v24 << 6;
      v26 = *(__int64 *)((char *)&qword_FFFFFFFF82F98AC0[1] + v25);
      v27 = v26 < v21;
      v28 = v26 - v21;
      if ( v27 )
        v28 = 0;
      *(__int64 *)((char *)&qword_FFFFFFFF82F98AC0[1] + v25) = v28;
      mtx_unlock_flags_internal(&qword_FFFFFFFF82F98AB8, 0, 0);
    }
  }
  v29 = *(_QWORD *)(a2 + 112);
  if ( v29 != 0 )
  {
    swap_release_bytes(v21, v29);
    apic_release_resource_refcount(*(_QWORD *)(a2 + 112));
  }
  if ( v22 == 0 )
  {
    v30 = *(_DWORD *)(a2 + 96);
    if ( (v30 & 2) == 0 )
      goto LABEL_69;
    goto LABEL_68;
  }
  if ( (*(_BYTE *)(v22 + 162) & 3) != 0 || *(_BYTE *)(v22 + 157) == 10 )
    vrn_remove_range_and_account(v22, a1, *(_QWORD *)(a2 + 32), *(_QWORD *)(a2 + 40), *(_QWORD *)(a2 + 88));
  v30 = *(_DWORD *)(a2 + 96);
  if ( (v30 & 2) != 0 )
  {
LABEL_68:
    *(_QWORD *)(a2 + 80) = 0;
    goto LABEL_69;
  }
  if ( *(_BYTE *)(v22 + 157) != 11 )
  {
    v31 = *(_QWORD *)(a2 + 88);
    rw_wlock_hard((volatile signed __int64 *)(v22 + 24), 0, 0);
    if ( *(_DWORD *)(v22 + 148) != 1
      && ((*(_DWORD *)(v22 + 160) & 0x2010) == 0x2000
       || (__int64 *)v22 == qword_FFFFFFFF8375E640
       || (__int64 *)v22 == qword_FFFFFFFF8375E2B0
       || (__int64 *)v22 == qword_FFFFFFFF8375E0E8
       || (__int64 *)v22 == qword_FFFFFFFF8375E478) )
    {
      v33 = v21 >> 14;
      v34 = v31 >> 14;
      vm_object_shadow_list_collapse(v22);
      v44 = v34 + v33;
      vm_object_page_remove(v22, v34, v34 + v33, 2);
      if ( *(_BYTE *)(v22 + 157) == 1 )
        swap_pager_swap_free_thunk(v22, v34, v33);
      v35 = *(_QWORD *)(v22 + 136);
      v36 = v44 < v35;
      v27 = v35 < v34;
      v37 = v35 - v34;
      LOBYTE(v32) = v36 || v27 || v37 == 0;
      if ( (_BYTE)v32 == 0 )
      {
        *(_QWORD *)(v22 + 136) = v34;
        v38 = *(_QWORD *)(v22 + 416);
        if ( v38 != 0 )
        {
          v39 = v37 << 14;
          swap_release_bytes(v39, v38);
          *(_QWORD *)(v22 + 424) -= v39;
        }
      }
    }
    rw_wunlock_cookie((volatile signed __int64 *)(v22 + 24), 0, 0, v32);
    v30 = *(_DWORD *)(a2 + 96);
  }
LABEL_69:
  if ( (*(_BYTE *)(a1 + 580) & 0x10) != 0 )
  {
    if ( (v30 & 2) == 0 )
      vm_object_shadow_chain_collapse(*(_QWORD *)(a2 + 80), v29);
  }
  else
  {
    if ( (v30 & 0x8000u) != 0 )
    {
LABEL_73:
      result = __readgsqword(0);
      *(_QWORD *)(a2 + 8) = *(_QWORD *)(result + 864);
      *(_QWORD *)(result + 864) = a2;
      return result;
    }
    v40 = *(_QWORD *)(a2 + 296);
    if ( v40 != 0 )
    {
      if ( *(_WORD *)(a2 + 102) != 0 )
        goto LABEL_73;
      v42 = *(_QWORD *)(v40 + 16);
      vm_dmem_object_unlock_owner(v42);
      vm_map_entry_set_pending_wakeup(v40);
      vm_map_entry_dec_refcount(v40);
      vm_dmem_object_unlock_wakeup(v42);
      *(_QWORD *)(a2 + 296) = 0;
      v30 = *(_DWORD *)(a2 + 96);
    }
    if ( (v30 & 2) == 0 )
    {
      vm_object_shadow_chain_collapse(*(_QWORD *)(a2 + 80), v29);
      v43 = *(_QWORD *)(a2 + 296);
      if ( v43 != 0 )
      {
        vm_dmem_object_unlock_owner(*(_QWORD *)(v43 + 16));
        vm_map_entry_dec_refcount(v43);
        vm_dmem_object_unlock_wakeup(*(_QWORD *)(v43 + 16));
        *(_QWORD *)(a2 + 296) = 0;
      }
    }
    if ( (*(_BYTE *)(a1 + 580) & 2) == 0 )
    {
      result = *(unsigned int *)(a1 + 652);
      if ( result <= 1 )
      {
        *(_DWORD *)(a1 + 652) = result + 1;
        *(_QWORD *)(a1 + 8 * result + 656) = a2;
        return result;
      }
    }
  }
  return uma_magazine_free_bucket_canary_check(*(_QWORD *)(a2 + 280), a2, 0);
}


//########## 0xffffffff804da5a0 vm_map_entry_lookup_locked ##########
// direct callees w/ cred-ish names:
__int64 __fastcall vm_map_entry_lookup_locked(
        __int64 *a1,
        unsigned __int64 a2,
        char a3,
        _QWORD *a4,
        _QWORD *a5,
        __int64 *a6,
        _WORD *a7,
        _DWORD *a8,
        int a9)
{
  __int64 v9; // rbx
  char v13; // al
  __int64 v14; // rcx
  __int64 v15; // r8
  __int64 v16; // r9
  __int64 v17; // r14
  int v18; // eax
  __int64 v19; // r14
  __int64 v20; // rcx
  int v21; // edi
  __int16 v22; // si
  bool v23; // zf
  __int64 v24; // rcx
  __int64 v25; // r8
  __int64 v26; // r9
  __int64 v27; // rax
  __int64 v28; // rsi
  _QWORD *v29; // r15
  __int64 *v30; // r13
  char *v32; // rax
  __int64 v33; // rcx
  __int64 v34; // r8
  __int64 v35; // r9
  __int64 v36; // rcx
  __int64 v37; // [rsp+0h] [rbp-60h]
  char v40; // [rsp+18h] [rbp-48h]
  unsigned __int16 v41; // [rsp+1Ch] [rbp-44h]
  unsigned __int64 v42; // [rsp+20h] [rbp-40h]
  __int64 v43; // [rsp+28h] [rbp-38h]
  volatile signed __int64 *v44; // [rsp+28h] [rbp-38h]
  __int16 v45; // [rsp+34h] [rbp-2Ch]
  __int16 v46; // [rsp+34h] [rbp-2Ch]

  v9 = *a1;
  v40 = a3;
  v41 = a3 & 8;
  while ( 1 )
  {
    v13 = *(_BYTE *)(v9 + 580);
    if ( (v13 & 0x10) != 0 )
    {
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v9 + 424), 0, 0);
    }
    else
    {
      if ( (v13 & 8) != 0 )
        _InterlockedAdd((volatile signed __int32 *)(__readgsqword(0) + 1448), 1u);
      sx_slock(v9 + 368, 0);
    }
    if ( (unsigned int)vm_map_lookup_entry_cached(v9, a2, a4) == 0 )
      break;
    v17 = *a4;
    v18 = *(_DWORD *)(*a4 + 96LL);
    if ( (v18 & 2) != 0 )
    {
      v19 = *(_QWORD *)(v17 + 80);
      *a1 = v19;
      if ( (*(_BYTE *)(v9 + 580) & 0x10) != 0 )
      {
        mtx_unlock_flags_internal((volatile signed __int64 *)(v9 + 424), 0, 0);
        v9 = v19;
      }
      else
      {
        sx_sunlock(v9 + 368, 0, 0, v14, v15, v16);
        if ( (*(_BYTE *)(v9 + 580) & 8) != 0
          && _InterlockedExchangeAdd((volatile signed __int32 *)(__readgsqword(0) + 1448), 0xFFFFFFFF) == -2147483647 )
        {
          sched_rt_schedule_next_task();
        }
        vm_map_dmem_aod_pool_release_all();
        v9 = v19;
      }
    }
    else
    {
      v20 = *(unsigned __int16 *)(v17 + 102);
      if ( (_WORD)v20 != 0 )
      {
        v21 = *(_DWORD *)(v17 + 100);
        LOBYTE(v22) = v40 & 7;
        if ( (v40 & 7 & ~v21) != 0 )
          goto LABEL_56;
      }
      else if ( *(_QWORD *)(v17 + 296) == 0
             || (v21 = *(_DWORD *)(v17 + 328), LOBYTE(v22) = v40 & 7, (v40 & 7 & ~v21) != 0) )
      {
LABEL_56:
        if ( (*(_BYTE *)(v9 + 580) & 0x10) == 0 )
        {
          sx_sunlock(v9 + 368, 0, 0, v20, v15, v16);
          if ( (*(_BYTE *)(v9 + 580) & 8) != 0 )
          {
LABEL_58:
            if ( _InterlockedExchangeAdd((volatile signed __int32 *)(__readgsqword(0) + 1448), 0xFFFFFFFF) == -2147483647 )
              sched_rt_schedule_next_task();
          }
LABEL_72:
          vm_map_dmem_aod_pool_release_all();
          return 2;
        }
        goto LABEL_73;
      }
      if ( v41 == 0 )
        goto LABEL_23;
      if ( (v20 & 2) == 0 )
      {
        if ( (v18 & 4) == 0 )
        {
          if ( (*(_BYTE *)(v9 + 580) & 0x10) == 0 )
          {
            sx_sunlock(v9 + 368, 0, 0, v20, v15, v16);
            if ( (*(_BYTE *)(v9 + 580) & 8) != 0 )
              goto LABEL_58;
            goto LABEL_72;
          }
          goto LABEL_73;
        }
LABEL_23:
        if ( (_WORD)v20 == 0 && *(_QWORD *)(v17 + 296) != 0 )
        {
          if ( a9 != 0 )
          {
            *a6 = (__int64)(*(_QWORD *)(v17 + 88) + a2 - *(_QWORD *)(v17 + 32)) >> 14;
            *a5 = *(_QWORD *)(v17 + 80);
            *a7 = v21;
            return 11;
          }
          if ( (*(_BYTE *)(v9 + 580) & 0x10) == 0 )
          {
            sx_sunlock(v9 + 368, 0, 0, v20, v15, v16);
            if ( (*(_BYTE *)(v9 + 580) & 8) != 0 )
              goto LABEL_58;
            goto LABEL_72;
          }
LABEL_73:
          mtx_unlock_flags_internal((volatile signed __int64 *)(v9 + 424), 0, 0);
          return 2;
        }
      }
      v23 = *(_DWORD *)(v17 + 108) == 0;
      *a8 = *(_DWORD *)(v17 + 108) != 0;
      if ( !v23 )
        v22 = *(_WORD *)(v17 + 100);
      v40 = v22;
      v42 = *(_QWORD *)(v17 + 40) - *(_QWORD *)(v17 + 32);
      if ( (*(_BYTE *)(v17 + 96) & 8) == 0 )
        goto LABEL_37;
      if ( (v41 | v22 & 2) == 0 )
      {
        LOWORD(v21) = v21 & 0xFFFD;
LABEL_37:
        if ( *(_QWORD *)(v17 + 80) != 0 )
          goto LABEL_47;
        goto LABEL_38;
      }
      if ( (*(_BYTE *)(v17 + 320) & 8) != 0 )
      {
        vm_map_lock_read_wrapper_exit(v9, 0, 0);
        return 10;
      }
      v45 = v21;
      if ( (unsigned int)vm_map_lock_read_upgrade_retry(v9, 0, 0) == 0 )
      {
        if ( *(_QWORD *)(v17 + 112) == 0 )
        {
          v43 = *(_QWORD *)(__readgsqword(0) + 320);
          crhold(v43);
          if ( (unsigned int)swap_reserve_by_cred(v42, v43) == 0 )
          {
            apic_release_resource_refcount(v43);
            vm_map_lock_read_wrapper_exit(v9, 0, 0);
            return 6;
          }
          *(_QWORD *)(v17 + 112) = v43;
        }
        vm_object_shadow_create_from_front(
          (char **)(v17 + 80),
          (_QWORD *)(v17 + 88),
          v42,
          *(char *)(v17 + 332),
          *(_BYTE *)(v17 + 334));
        *(_BYTE *)(v17 + 96) &= ~8u;
        v27 = *(_QWORD *)(v17 + 80);
        v28 = *(_QWORD *)(v17 + 112);
        if ( *(_QWORD *)(v27 + 416) != 0 )
        {
          swap_release_bytes(v42, v28);
          apic_release_resource_refcount(*(_QWORD *)(v17 + 112));
        }
        else
        {
          if ( v28 == 0 )
            goto LABEL_44;
          v37 = *(_QWORD *)(v17 + 80);
          v44 = (volatile signed __int64 *)(v27 + 24);
          rw_wlock_hard((volatile signed __int64 *)(v27 + 24), 0, 0);
          *(_QWORD *)(v37 + 416) = *(_QWORD *)(v17 + 112);
          *(_QWORD *)(v37 + 424) = v42;
          rw_wunlock_cookie(v44, 0, 0, v37);
        }
        *(_QWORD *)(v17 + 112) = 0;
LABEL_44:
        if ( (*(_BYTE *)(v9 + 580) & 0x10) == 0 )
          rw_downgrade_lock_debug_check_and_release(v9 + 368, 0, 0, v24, v25, v26);
        LOWORD(v21) = v45;
        if ( *(_QWORD *)(v17 + 80) != 0 )
        {
LABEL_47:
          v29 = a5;
          v30 = a6;
LABEL_48:
          *v30 = (__int64)(*(_QWORD *)(v17 + 88) + a2 - *(_QWORD *)(v17 + 32)) >> 14;
          *v29 = *(_QWORD *)(v17 + 80);
          *a7 = v21;
          return 0;
        }
LABEL_38:
        if ( (*(_BYTE *)(v9 + 580) & 0x10) != 0 )
          goto LABEL_47;
        v46 = v21;
        if ( (unsigned int)vm_map_lock_read_upgrade_retry(v9, 0, 0) == 0 )
        {
          v32 = vm_object_alloc_type(0, v42 >> 14, *(char *)(v17 + 332), *(_BYTE *)(v17 + 334));
          *(_QWORD *)(v17 + 80) = v32;
          *(_QWORD *)(v17 + 88) = 0;
          if ( *(_QWORD *)(v17 + 112) != 0 )
          {
            rw_wlock_hard((volatile signed __int64 *)v32 + 3, 0, 0);
            v36 = *(_QWORD *)(v17 + 112);
            *(_QWORD *)(*(_QWORD *)(v17 + 80) + 416LL) = v36;
            *(_QWORD *)(*(_QWORD *)(v17 + 80) + 424LL) = v42;
            rw_wunlock_cookie((volatile signed __int64 *)(*(_QWORD *)(v17 + 80) + 24LL), 0, 0, v36);
            *(_QWORD *)(v17 + 112) = 0;
          }
          v29 = a5;
          v30 = a6;
          LOWORD(v21) = v46;
          if ( (*(_BYTE *)(v9 + 580) & 0x10) == 0 )
          {
            rw_downgrade_lock_debug_check_and_release(v9 + 368, 0, 0, v33, v34, v35);
            LOWORD(v21) = v46;
          }
          goto LABEL_48;
        }
      }
    }
  }
  if ( (*(_BYTE *)(v9 + 580) & 0x10) != 0 )
  {
    mtx_unlock_flags_internal((volatile signed __int64 *)(v9 + 424), 0, 0);
  }
  else
  {
    sx_sunlock(v9 + 368, 0, 0, v14, v15, v16);
    if ( (*(_BYTE *)(v9 + 580) & 8) != 0
      && _InterlockedExchangeAdd((volatile signed __int32 *)(__readgsqword(0) + 1448), 0xFFFFFFFF) == -2147483647 )
    {
      sched_rt_schedule_next_task();
    }
    vm_map_dmem_aod_pool_release_all();
  }
  return 1;
}


//########## 0xffffffff804f77b0 lvd_layer_detach_teardown ##########
// direct callees w/ cred-ish names:
__int64 __fastcall lvd_layer_detach_teardown(
        unsigned int *a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6)
{
  bool v7; // r15
  __int64 v8; // rax
  unsigned __int64 v9; // rcx
  __int64 v10; // r8
  __int64 v11; // r9
  __int64 v12; // rdi
  __int64 v13; // r14
  unsigned __int64 v14; // r12
  int v15; // r8d
  int v16; // r9d
  __int64 v17; // r12
  unsigned __int64 v18; // rcx
  __int64 v19; // r15
  unsigned __int64 v20; // r14
  __int64 v21; // r13
  unsigned __int64 v22; // rdi
  __int64 v23; // rax
  __int64 v24; // r15
  int v25; // edx
  int v26; // ecx
  int v27; // esi
  int v28; // r8d
  int v29; // r9d
  unsigned int v30; // eax
  unsigned __int64 v31; // r14
  unsigned int v32; // eax
  int v33; // edx
  int v34; // ecx
  int v35; // esi
  int v36; // r8d
  int v37; // r9d
  unsigned int v38; // eax
  __int64 v39; // rcx
  int v40; // eax
  int v41; // eax
  const char *v42; // r8
  unsigned int v43; // eax
  __int64 v44; // rdi
  unsigned int v45; // r13d
  const char *v46; // rdi
  int v47; // edx
  __int64 v49; // [rsp+8h] [rbp-58h]
  __int64 v50; // [rsp+10h] [rbp-50h]
  unsigned __int64 v51; // [rsp+18h] [rbp-48h]
  unsigned int v52; // [rsp+24h] [rbp-3Ch]
  int v54; // [rsp+34h] [rbp-2Ch]

  v7 = *((_WORD *)a1 + 172) == 12;
  if ( *((_QWORD *)a1 + 35) != 0 )
    byte_FFFFFFFF82FA1A70 = 0;
  v8 = *((_QWORD *)a1 + 27);
  if ( v8 != 0 )
  {
    *(_QWORD *)(v8 + 160) = 0;
    sx_xlock((__int64)qword_FFFFFFFF8373B368, 0, 0, 0, a5, a6);
    g_wither_geom(*((_QWORD *)a1 + 27), 6);
    sx_xunlock((__int64)qword_FFFFFFFF8373B368, 0, 0, v9, v10, v11);
    *((_QWORD *)a1 + 27) = 0;
    *((_QWORD *)a1 + 28) = 0;
  }
  v12 = *((_QWORD *)a1 + 30);
  if ( v12 != 0 )
  {
    devstat_remove_entry(v12);
    *((_QWORD *)a1 + 30) = 0;
  }
  if ( a1[64] != 0 )
  {
    v13 = 0;
    v14 = 0;
    do
    {
      lvd_shutdown_worker(v13 + *((_QWORD *)a1 + 33));
      ++v14;
      v13 += 6352;
    }
    while ( v14 < a1[64] );
  }
  if ( a1[80] != 0 )
  {
    mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)a1 + 10, 0, 0);
    a1[104] = 1;
    do
    {
      sx_xlock_sig_or_panic((__int64)a1);
      sleepq_wait_timeout_sbt(
        (unsigned __int64)a1,
        (__int64)(a1 + 14),
        76,
        (__int64)"lvdsddsp",
        qword_FFFFFFFF83B603D0 * (dword_FFFFFFFF83B60440 / 100),
        0,
        0x100u);
    }
    while ( (*((_BYTE *)a1 + 417) & 1) == 0 );
    mtx_unlock_flags_internal((volatile signed __int64 *)a1 + 10, 0, 0);
  }
  j_camera_sx_init_state_ready(a1 + 106);
  mtx_destroy_lock_object((_QWORD *)a1 + 10);
  mtx_destroy_lock_object((_QWORD *)a1 + 14);
  if ( a1[64] == 0 )
  {
LABEL_44:
    v44 = *((_QWORD *)a1 + 31);
    if ( v44 != 0 )
      apic_release_resource_refcount(v44);
    unr_hdr_free_run_wrapper((_QWORD *)qword_FFFFFFFF82FA1A50, *a1);
    free_large_block(*((_QWORD *)a1 + 33), (__int64)&qword_FFFFFFFF81CD81B0);
    *((_QWORD *)a1 + 33) = 0;
    free_large_block((unsigned __int64)a1, (__int64)&qword_FFFFFFFF81CD81B0);
    return 0;
  }
  v17 = 0;
  v18 = 0;
  v54 = v7;
  v52 = (a1[43] >> 2) & 2 ^ 3;
  while ( 1 )
  {
    v19 = *((_QWORD *)a1 + 33);
    v51 = v18;
    v20 = *(_QWORD *)(v19 + v17 + 6296);
    if ( v20 != 0 )
    {
      v21 = *(_QWORD *)(v19 + v17 + 6304);
      if ( v21 != 0 )
      {
        v22 = *(_QWORD *)(v19 + v17 + 6296);
        v49 = *(_QWORD *)(v19 + v17 + 6280);
        v23 = *(_QWORD *)(v19 + v17 + 6288);
        v24 = *(_QWORD *)(v19 + v17 + 6312);
        v50 = v23;
        if ( (unsigned int)vget_locked(v22, 0x80400u, __readgsqword(0)) != 0 )
        {
          j_kprintf_va_log_hdmi_entry((unsigned int)"failed to lock vnode??", v27, v25, v26, v28, v29);
        }
        else
        {
          lvd_bitmap_unwire_and_unmap(v21, v49, v50 - v49, v24);
          vnode_put_lock_exclusive(v20);
        }
      }
      *(_QWORD *)(*((_QWORD *)a1 + 33) + v17 + 6304) = 0;
      *(_QWORD *)(*((_QWORD *)a1 + 33) + v17 + 6312) = 0;
      v30 = lvd_geom_set_state_locked(*(_QWORD *)(*((_QWORD *)a1 + 33) + v17 + 6296), 1u, *((_QWORD *)a1 + 31), a2, v54);
      if ( v30 != 0 )
      {
        v45 = v30;
        v46 = "%s %d : release_vnode() failed. %x\n";
        v47 = 4373;
        goto LABEL_53;
      }
      *(_QWORD *)(*((_QWORD *)a1 + 33) + v17 + 6296) = 0;
      v19 = *((_QWORD *)a1 + 33);
    }
    v31 = *(_QWORD *)(v19 + v17 + 2136);
    if ( v31 != 0 )
    {
      if ( (a1[43] & 0x10) == 0 )
        break;
LABEL_29:
      v38 = lvd_geom_set_state_locked(v31, 1u, *((_QWORD *)a1 + 31), a2, v54);
      if ( v38 != 0 )
      {
        v45 = v38;
        v46 = "%s %d : release_vnode() failed. %x\n";
        v47 = 4397;
        goto LABEL_53;
      }
      *(_QWORD *)(*((_QWORD *)a1 + 33) + v17 + 2136) = 0;
      v19 = *((_QWORD *)a1 + 33);
    }
    v39 = v51;
    if ( *(_QWORD *)(v19 + v17 + 2104) != 0 )
    {
      if ( *(_WORD *)(v19 + v17) == 2 )
      {
        dev_relthread(*(_QWORD *)(v19 + v17 + 2112), *(unsigned int *)(v19 + v17 + 2128));
        v19 = *((_QWORD *)a1 + 33);
      }
      v40 = *((unsigned __int16 *)a1 + 172);
      if ( (v40 == 4 || v40 == 2) && *(_DWORD *)(v19 + v17 + 4) == 2 )
      {
        v41 = ffs_vnops_ioctl_setlargewrite(*(_QWORD *)(v19 + v17 + 2104), 2u, 1, v39);
        if ( v41 != 0 && v41 != 25 )
        {
          v42 = "Patch";
          if ( *((_WORD *)a1 + 172) == 2 )
            v42 = "Game";
          j_kprintf_va_log_hdmi_entry(
            (unsigned int)"%s: failed to %s block map for '%s' [%s] by %d\n",
            (unsigned int)"sync_block_map_cache",
            (unsigned int)"drop",
            v19 + v17 + 8,
            (_DWORD)v42,
            v41);
        }
      }
      v43 = lvd_geom_set_state_locked(
              *(_QWORD *)(*((_QWORD *)a1 + 33) + v17 + 2104),
              v52,
              *((_QWORD *)a1 + 31),
              a2,
              v54);
      if ( v43 != 0 )
      {
        v45 = v43;
        v46 = "%s %d : release_vnode() failed. %x\n";
        v47 = 4415;
        goto LABEL_53;
      }
      v39 = v51;
      *(_QWORD *)(*((_QWORD *)a1 + 33) + v17 + 2104) = 0;
    }
    v18 = v39 + 1;
    v17 += 6352;
    if ( v18 >= a1[64] )
      goto LABEL_44;
  }
  if ( *(_QWORD *)(v19 + v17 + 2088) == 0 )
  {
    v45 = 22;
    goto LABEL_52;
  }
  v32 = vget_locked(*(_QWORD *)(v19 + v17 + 2136), 0x80400u, __readgsqword(0));
  if ( v32 == 0 )
  {
    lvd_bitmap_unwire_and_unmap(
      *(_QWORD *)(v19 + v17 + 2088),
      *(_QWORD *)(v19 + v17 + 2072),
      *(_QWORD *)(v19 + v17 + 2080) - *(_QWORD *)(v19 + v17 + 2072),
      *(_QWORD *)(v19 + v17 + 2096));
    *(_QWORD *)(v19 + v17 + 2088) = 0;
    *(_QWORD *)(v19 + v17 + 2096) = 0;
    vnode_put_lock_exclusive(v31);
    v31 = *(_QWORD *)(*((_QWORD *)a1 + 33) + v17 + 2136);
    goto LABEL_29;
  }
  v45 = v32;
  j_kprintf_va_log_hdmi_entry((unsigned int)"failed to lock vnode??", v35, v33, v34, v36, v37);
LABEL_52:
  v46 = "%s %d : release_pages_for_vnl() failed. %x\n";
  v47 = 4389;
LABEL_53:
  j_kprintf_va_log_hdmi_entry((_DWORD)v46, (unsigned int)"lvddestroy", v47, v45, v15, v16);
  return v45;
}


//########## 0xffffffff804f9d20 lvd_set_cred ##########
// direct callees w/ cred-ish names:
__int64 __fastcall lvd_set_cred(__int64 a1, __int64 a2)
{
  __int64 v3; // rdi
  __int64 result; // rax

  v3 = *(_QWORD *)(a1 + 248);
  if ( v3 != 0 )
    apic_release_resource_refcount(v3);
  result = crhold(a2);
  *(_QWORD *)(a1 + 248) = result;
  return result;
}


//########## 0xffffffff8051d9a0 kqueue_drain ##########
// direct callees w/ cred-ish names:
__int64 __fastcall kqueue_drain(__int64 a1, __int64 a2)
{
  unsigned __int64 v2; // rbx
  unsigned int v3; // r12d
  int v5; // eax
  __int64 v6; // rcx
  __int64 i; // r15
  __int64 v8; // r12
  int v9; // eax
  __int64 v10; // rdx
  __int64 v11; // rcx
  void (*v12)(); // r13
  unsigned __int64 v13; // rcx
  __int64 v14; // rax
  int v15; // edx
  __int64 v16; // r15
  __int64 v17; // r12
  int v18; // eax
  __int64 v19; // rdx
  __int64 v20; // rcx
  void (*v21)(); // r13
  int v22; // eax
  _QWORD *v23; // rdx
  __int64 v24; // rcx
  __int64 v25; // r8
  __int64 v26; // r9
  __int64 v27; // r12
  __int64 v28; // rdi
  unsigned __int64 v29; // r15
  unsigned __int64 v30; // r13
  __int64 v31; // rax
  _QWORD *v32; // rsi
  _QWORD **v33; // rcx
  _QWORD *v34; // rax
  _QWORD *v35; // rcx
  __int64 v36; // rdi
  unsigned __int64 v37; // rdi
  unsigned __int64 v38; // rdi
  __int64 v39; // rcx
  int v40; // r8d
  int v41; // r9d
  __int64 v43; // r9
  char v44; // [rsp+0h] [rbp-50h]
  int v45; // [rsp+10h] [rbp-40h]
  __int64 v47; // [rsp+20h] [rbp-30h]

  v2 = *(_QWORD *)a1;
  v3 = 9;
  if ( *(_WORD *)(a1 + 32) != 5 || *(_QWORD *)a1 == 0 )
    return v3;
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v2 + 24), 0, 0);
  if ( (*(_BYTE *)(v2 + 176) & 0x10) != 0 )
  {
    mtx_unlock_flags_internal((volatile signed __int64 *)(v2 + 24), 0, 0);
    return v3;
  }
  ++*(_DWORD *)(v2 + 32);
  mtx_unlock_flags_internal((volatile signed __int64 *)(v2 + 24), 0, 0);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v2 + 24), 0, 0);
  *(_BYTE *)(v2 + 176) |= 0x10u;
  if ( *(int *)(v2 + 32) >= 2 )
    sleepq_wait_timeout_sbt(v2 + 32, v2, 88, (__int64)"kqclose", 0, 0, 0x100u);
  v5 = *(_DWORD *)(v2 + 180);
  v47 = a2;
  if ( v5 > 0 )
  {
    v6 = *(_QWORD *)(v2 + 184);
    for ( i = 0; i < v5; ++i )
    {
      v8 = *(_QWORD *)(v6 + 8 * i);
      if ( v8 != 0 )
      {
        do
        {
          v9 = *(_DWORD *)(v8 + 80);
          if ( (v9 & 0x10) != 0 )
          {
            *(_BYTE *)(v2 + 176) |= 4u;
            sleepq_wait_timeout_sbt(v2, v2, 88, (__int64)"kqclo1", 0, 0, 0x100u);
          }
          else
          {
            *(_DWORD *)(v8 + 80) = v9 | 0x10;
            mtx_unlock_flags_internal((volatile signed __int64 *)(v2 + 24), 0, 0);
            if ( (*(_BYTE *)(v8 + 80) & 8) == 0 )
            {
              v12 = *(void (**)())(*(_QWORD *)(v8 + 104) + 16LL);
              if ( __ROR8__((char *)j_stub_noop_ee59d0 - (char *)v12, 3) > 0x8CAu )
                cfi_check_fail_report(
                  (__int64)qword_FFFFFFFF81CD9C80,
                  *(_QWORD *)(*(_QWORD *)(v8 + 104) + 16LL),
                  v10,
                  v11);
              ((void (__fastcall *)(__int64))v12)(v8);
              a2 = v47;
            }
            knote_detach_and_free(v8, a2);
            mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v2 + 24), 0, 0);
          }
          v6 = *(_QWORD *)(v2 + 184);
          v8 = *(_QWORD *)(v6 + 8 * i);
        }
        while ( v8 != 0 );
        v5 = *(_DWORD *)(v2 + 180);
      }
    }
  }
  v13 = *(_QWORD *)(v2 + 192);
  if ( v13 != 0 )
  {
    v14 = *(_QWORD *)(v2 + 200);
    v15 = 0;
    v16 = 0;
    do
    {
      v17 = *(_QWORD *)(v14 + 8 * v16);
      if ( v17 != 0 )
      {
        v45 = v15;
        do
        {
          v18 = *(_DWORD *)(v17 + 80);
          if ( (v18 & 0x10) != 0 )
          {
            *(_BYTE *)(v2 + 176) |= 4u;
            sleepq_wait_timeout_sbt(v2, v2, 88, (__int64)"kqclo2", 0, 0, 0x100u);
          }
          else
          {
            *(_DWORD *)(v17 + 80) = v18 | 0x10;
            mtx_unlock_flags_internal((volatile signed __int64 *)(v2 + 24), 0, 0);
            if ( (*(_BYTE *)(v17 + 80) & 8) == 0 )
            {
              v21 = *(void (**)())(*(_QWORD *)(v17 + 104) + 16LL);
              if ( __ROR8__((char *)j_stub_noop_ee59d0 - (char *)v21, 3) > 0x8CAu )
                cfi_check_fail_report(
                  (__int64)qword_FFFFFFFF81CD9CA0,
                  *(_QWORD *)(*(_QWORD *)(v17 + 104) + 16LL),
                  v19,
                  v20);
              ((void (__fastcall *)(__int64))v21)(v17);
              a2 = v47;
            }
            knote_detach_and_free(v17, a2);
            mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v2 + 24), 0, 0);
          }
          v14 = *(_QWORD *)(v2 + 200);
          v17 = *(_QWORD *)(v14 + 8 * v16);
        }
        while ( v17 != 0 );
        v13 = *(_QWORD *)(v2 + 192);
        v15 = v45;
      }
      v16 = ++v15;
    }
    while ( v13 >= v15 );
  }
  v22 = *(_DWORD *)(v2 + 176);
  if ( (v22 & 0x20) != 0 )
  {
    *(_DWORD *)(v2 + 176) = v22 | 0x40;
    sleepq_wait_timeout_sbt(v2 + 176, v2, 88, (__int64)"kqtqdr", 0, 0, 0x100u);
    v22 = *(_DWORD *)(v2 + 176);
  }
  if ( (v22 & 1) != 0 )
  {
    selrecord_jump_to_selwakeup_alt();
    if ( *(_QWORD *)(v2 + 80) == 0 )
      *(_BYTE *)(v2 + 176) &= ~1u;
  }
  mtx_unlock_flags_internal((volatile signed __int64 *)(v2 + 24), 0, 0);
  bnet_epollinfo_remove_list(v2);
  v27 = *(_QWORD *)(v2 + 168);
  *(_QWORD *)(v2 + 168) = 0;
  v28 = v27 + 64;
  v29 = __readgsqword(0);
  v30 = *(_QWORD *)(v27 + 88) & 0xFFFFFFFFFFFFFFF1LL;
  if ( v30 != v29 )
  {
    sx_xlock(v27 + 64, 0, 0, 0, v25, v26);
    v28 = v27 + 64;
  }
  v31 = *(_QWORD *)(v2 + 40);
  v32 = (_QWORD *)(v2 + 40);
  if ( v31 == 0 )
  {
    v34 = *(_QWORD **)(v2 + 48);
    if ( *v34 == v2 )
    {
      v33 = (_QWORD **)(v2 + 48);
      *(_QWORD *)(v27 + 104) = v34;
      goto LABEL_47;
    }
LABEL_57:
    dump_write_crash_context_and_walk(v28, (int)v32, (int)v23, v24, v25, v26);
    dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF8051DE5A, v2, *(_QWORD *)(v2 + 48), **(_QWORD **)(v2 + 48));
    tailq_bad_link_panic_fmt(
      55,
      (__int64)"Bad link in \"kq_list\", elm != prev->next, elm=%p prev=%p prev->next=%p",
      v2,
      *(_QWORD *)(v2 + 48),
      **(_QWORD **)(v2 + 48),
      v43,
      v44);
  }
  if ( *(_QWORD **)(v31 + 48) != v32 )
  {
    dump_write_crash_context_and_walk(v28, (int)v32, (int)v23, v24, v25, v26);
    dbg_claim_dump_and_store_ctx_arg5(
      (__int64)&loc_FFFFFFFF8051DE94,
      v2,
      *(_QWORD *)(v2 + 40),
      *(_QWORD *)(*(_QWORD *)(v2 + 40) + 48LL),
      v2 + 40);
    tailq_bad_link_panic_fmt(
      51,
      (__int64)"Bad link in \"kq_list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p",
      v2,
      *(_QWORD *)(v2 + 40),
      *(_QWORD *)(*(_QWORD *)(v2 + 40) + 48LL),
      v2 + 40,
      v44);
  }
  v23 = *(_QWORD **)(v2 + 48);
  if ( *v23 != v2 )
    goto LABEL_57;
  v33 = (_QWORD **)(v2 + 48);
  *(_QWORD *)(v31 + 48) = v23;
LABEL_47:
  v35 = *v33;
  *v35 = *v32;
  if ( v30 != v29 )
    sx_xunlock(v28, 0, 0, (unsigned __int64)v35, v25, v26);
  v36 = *(_QWORD *)(v2 + 288);
  if ( v36 != 0 )
  {
    budget_instance_release_ref(v36);
    *(_QWORD *)(v2 + 288) = 0;
  }
  sys_sf_threads_list_drain((unsigned __int64 *)(v2 + 80));
  *(_QWORD *)(v2 + 112) = 0;
  *(_QWORD *)(v2 + 104) = 0;
  *(_QWORD *)(v2 + 136) = 0;
  *(_QWORD *)(v2 + 96) = 0;
  mtx_destroy_lock_object((_QWORD *)(v2 + 24));
  v37 = *(_QWORD *)(v2 + 200);
  if ( v37 != 0 )
    free_large_block(v37, (__int64)&qword_FFFFFFFF81CD94B0);
  v38 = *(_QWORD *)(v2 + 184);
  if ( v38 != 0 )
    free_large_block(v38, (__int64)&qword_FFFFFFFF81CD94B0);
  filedesc_unlink_fdfile_entry((int **)(v2 + 160));
  v3 = 0;
  uidinfo_kqcnt_reserve(*(_QWORD *)(*(_QWORD *)(v2 + 240) + 40LL), 0xFFFFFFFF, 0, v39, v40, v41);
  apic_release_resource_refcount(*(_QWORD *)(v2 + 240));
  free_large_block(v2, (__int64)&qword_FFFFFFFF81CD94B0);
  *(_QWORD *)a1 = 0;
  return v3;
}


//########## 0xffffffff805491d0 syncache_bucket_remove ##########
// direct callees w/ cred-ish names:
__int64 __fastcall syncache_bucket_remove(__int64 *a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  __int64 *v6; // rcx
  __int64 v8; // rax
  __int64 **v9; // rax
  __int64 *v10; // rcx
  unsigned __int64 v11; // r14
  __int64 v12; // rdi
  int v13; // eax
  __int64 v14; // rdi
  void (__fastcall *v16)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD); // r15
  __int64 v17; // r9
  char v18; // [rsp+0h] [rbp-20h]

  v6 = qword_FFFFFFFF83E08F80;
  __addgsqword(qword_FFFFFFFF83C74B68 - (unsigned int)qword_FFFFFFFF83E08F80, 0xFFFFFFFFFFFFFFFFLL);
  v8 = *a1;
  if ( *a1 != 0 )
  {
    if ( *(__int64 **)(v8 + 8) != a1 )
    {
      dump_write_crash_context_and_walk((__int64)a1, a2, a3, (__int64)qword_FFFFFFFF83E08F80, a5, a6);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF80549333,
        (__int64)a1,
        *a1,
        *(_QWORD *)(*a1 + 8),
        (__int64)a1);
      tailq_bad_link_panic_fmt(
        15,
        (__int64)"Bad link in \"sc_hash\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p",
        (__int64)a1,
        *a1,
        *(_QWORD *)(*a1 + 8),
        (__int64)a1,
        v18);
    }
    v6 = (__int64 *)a1[1];
    if ( (__int64 *)*v6 == a1 )
    {
      *(_QWORD *)(v8 + 8) = v6;
      goto LABEL_7;
    }
LABEL_21:
    dump_write_crash_context_and_walk((__int64)a1, a2, a3, (__int64)v6, a5, a6);
    dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF805492F9, (__int64)a1, a1[1], *(_QWORD *)a1[1]);
    tailq_bad_link_panic_fmt(
      19,
      (__int64)"Bad link in \"sc_hash\", elm != prev->next, elm=%p prev=%p prev->next=%p",
      (__int64)a1,
      a1[1],
      *(_QWORD *)a1[1],
      v17,
      v18);
  }
  v9 = (__int64 **)a1[1];
  if ( *v9 != a1 )
    goto LABEL_21;
  *(_QWORD *)(a2 + 40) = v9;
LABEL_7:
  v10 = (__int64 *)a1[1];
  *v10 = *a1;
  --*(_DWORD *)(a2 + 116);
  v11 = a1[11];
  if ( v11 != 0 )
  {
    v12 = qword_FFFFFFFF827A7488;
    if ( qword_FFFFFFFF827A7488 != 0 )
    {
      v16 = (void (__fastcall *)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
      if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
      {
        cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC810, (__int64)off_FFFFFFFF81CDC3E8, a3, (__int64)v10);
        v12 = qword_FFFFFFFF827A7488;
      }
      v16(v12, v11, 0, 0, 0, 0);
    }
    v13 = *(_DWORD *)(v11 + 28);
    if ( (~v13 & 0x20200) == 0 )
    {
      sys_callout_list_drain_and_invoke(v11, nullptr);
      v13 = *(_DWORD *)(v11 + 28);
    }
    if ( (v13 & 0x100) != 0 )
    {
      mb_free_ext((volatile signed __int32 *)v11);
    }
    else if ( (v13 & 0x20000) == 0 )
    {
      uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83735020, v11, 0);
    }
  }
  v14 = a1[17];
  if ( v14 != 0 )
    apic_release_resource_refcount(v14);
  return uma_magazine_free_bucket_canary_check(qword_FFFFFFFF8369EAE8, (unsigned __int64)a1, 0);
}


//########## 0xffffffff80549540 syncache_expand ##########
// direct callees w/ cred-ish names:
__int64 __fastcall syncache_expand(__int64 a1, int *a2, __int64 a3, __int64 *a4, __int64 a5)
{
  __int64 v5; // r12
  unsigned int v6; // eax
  __int64 v7; // rbx
  __int64 v8; // r15
  __int64 v9; // r14
  __int64 v10; // rdx
  __int64 v11; // rcx
  __int64 v12; // r8
  __int64 v13; // r9
  char *v14; // rbx
  __int64 v15; // rdi
  int v16; // esi
  __int64 *v17; // rcx
  char *v18; // rax
  __int64 v19; // r15
  __int64 v20; // rax
  __int64 v21; // rdi
  __int64 v22; // r8
  __int64 v23; // r9
  unsigned __int64 v24; // r14
  const char *v25; // rsi
  unsigned int v26; // r13d
  int v27; // r12d
  int v28; // ecx
  int v29; // r8d
  int v30; // r9d
  __int64 v31; // rax
  unsigned __int8 v32; // si
  char **v33; // rax
  __int64 v34; // rax
  char v35; // al
  int v36; // ecx
  int v37; // ecx
  __int16 v38; // ax
  int v39; // eax
  int v40; // ecx
  __int64 v41; // rdx
  __int64 v42; // rcx
  __int64 v43; // rax
  __int64 v44; // rdx
  __int64 v45; // rcx
  __int64 v46; // r8
  __int64 v47; // r9
  const char *v48; // rsi
  unsigned __int64 v49; // r15
  int v50; // eax
  __int64 v51; // rdi
  __int64 result; // rax
  int v53; // eax
  __int64 v54; // rax
  __int64 v55; // r8
  __int64 v56; // r9
  __int64 v57; // r14
  __int64 v58; // rax
  __int64 v59; // r8
  __int64 v60; // r9
  unsigned __int64 v61; // r14
  __int64 v62; // r14
  __int64 v63; // rax
  __int64 v64; // r15
  __int64 v65; // r12
  char v66; // cl
  char v67; // al
  __int64 v68; // rax
  __int64 v69; // rdx
  __int64 v70; // r8
  __int64 v71; // r9
  unsigned __int64 v72; // r14
  __int64 v73; // rcx
  __int64 v74; // r14
  __int64 v75; // rax
  unsigned int v76; // eax
  __int64 v77; // rdx
  __int64 v78; // r8
  __int64 v79; // r9
  unsigned int v80; // r14d
  __int64 v81; // rax
  __int64 v82; // rdi
  char *v83; // rax
  __int64 v84; // rcx
  __int64 *v85; // rax
  __int64 v86; // rax
  __int64 v87; // rcx
  __int64 v88; // r9
  __int64 v89; // r8
  unsigned __int64 v90; // r14
  __int64 v91; // rcx
  __int64 v92; // rdx
  __int64 v93; // rcx
  __int64 v94; // rsi
  unsigned __int64 v95; // r14
  __int64 v96; // rdi
  int v97; // eax
  __int64 v98; // rdi
  __int64 v99; // rax
  __int64 v100; // rax
  __int64 v101; // rax
  _QWORD *v102; // r12
  __int64 v103; // rax
  unsigned int v104; // eax
  __int64 v105; // rcx
  unsigned int v106; // r14d
  __int64 v107; // rax
  __int64 v108; // rax
  __int64 v109; // rcx
  __int64 v110; // r9
  __int64 v111; // r8
  unsigned __int64 v112; // r14
  int v113; // r13d
  unsigned int v114; // eax
  unsigned int v115; // r14d
  __int64 v116; // rax
  __int64 v117; // r9
  __int64 v118; // r8
  unsigned __int64 v119; // r14
  int v120; // eax
  __int64 v121; // r14
  __int64 v122; // r8
  __int64 v123; // r9
  int v124; // eax
  int v125; // ecx
  __int64 v126; // rdi
  __int64 v127; // rax
  __int64 v128; // rsi
  __int64 v129; // rdx
  void (*v130)(); // r15
  unsigned __int64 v131; // rcx
  __int64 v132; // rcx
  void (*v133)(); // r15
  int v134; // ecx
  int v135; // eax
  __int64 v136; // rax
  int v137; // eax
  __int64 v138; // rcx
  __int64 v139; // rdx
  unsigned int v140; // edx
  int v141; // eax
  void (__fastcall *v142)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD); // r15
  __int64 v143; // r9
  char v144; // [rsp+0h] [rbp-160h]
  char v145; // [rsp+0h] [rbp-160h]
  __int64 v146; // [rsp+8h] [rbp-158h]
  __int64 v151; // [rsp+30h] [rbp-130h]
  volatile signed __int64 *v152; // [rsp+38h] [rbp-128h]
  __int64 v153; // [rsp+38h] [rbp-128h]
  __int64 v155; // [rsp+40h] [rbp-120h]
  void (__fastcall *v156)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD); // [rsp+40h] [rbp-120h]
  char v157[16]; // [rsp+48h] [rbp-118h] BYREF
  char v158[48]; // [rsp+58h] [rbp-108h] BYREF
  __int16 v159; // [rsp+88h] [rbp-D8h]
  int v160; // [rsp+8Ch] [rbp-D4h]
  int v161; // [rsp+90h] [rbp-D0h]
  unsigned __int32 v162; // [rsp+94h] [rbp-CCh]
  int v163; // [rsp+98h] [rbp-C8h]
  unsigned int v164; // [rsp+9Ch] [rbp-C4h]
  __int64 v165; // [rsp+A0h] [rbp-C0h]
  __int16 v166; // [rsp+A8h] [rbp-B8h]
  __int16 v167; // [rsp+AAh] [rbp-B6h]
  char v168; // [rsp+ACh] [rbp-B4h]
  char v169; // [rsp+ADh] [rbp-B3h]
  char v170; // [rsp+AEh] [rbp-B2h]
  __int16 v171; // [rsp+B0h] [rbp-B0h]
  __int64 v172; // [rsp+100h] [rbp-60h] BYREF
  _QWORD v173[2]; // [rsp+108h] [rbp-58h] BYREF
  int v174; // [rsp+118h] [rbp-48h]
  __int64 v175; // [rsp+120h] [rbp-40h]
  __int64 v176; // [rsp+128h] [rbp-38h]
  __int64 v177; // [rsp+130h] [rbp-30h]

  v5 = a1 + 4;
  v177 = qword_FFFFFFFF83B5C310;
  v6 = chacha20_quarterround_block_xor((_DWORD *)(a1 + 4), 5u, dword_FFFFFFFF8369EB04);
  v7 = qword_FFFFFFFF8369EAE0;
  v8 = 136LL * (dword_FFFFFFFF8369EAF4 & v6);
  v9 = qword_FFFFFFFF8369EAE0 + v8;
  v152 = (volatile signed __int64 *)(qword_FFFFFFFF8369EAE0 + v8 + 24);
  mtx_lock_sleep_try_then_sleep(v152, 0, 0);
  v14 = (char *)(v7 + v8 + 32);
  do
  {
    v14 = *(char **)v14;
    if ( v14 == nullptr )
    {
      if ( *(_QWORD *)(v9 + 128) >= qword_FFFFFFFF82B0C340 - 15 )
      {
        v14 = v157;
        kmem_bzero_small_buf(v157, 0xB8u, v10, v11, v12, v13, v144);
        v26 = *(_DWORD *)(a3 + 8) - 1;
        v146 = *a4;
        v27 = *(_DWORD *)(a3 + 4) - 1;
        if ( (v26
            ^ (unsigned int)pcie_ring_hash_update_regs(
                              (char *)a1,
                              v27,
                              (unsigned __int8)(*(_BYTE *)(a3 + 8) - 1) ^ HIBYTE(v26),
                              (__int64 *)(*(_QWORD *)(v9 + 120)
                                        + 16 * (((unsigned __int8)(*(_BYTE *)(a3 + 8) - 1) ^ HIBYTE(v26)) & 1u)
                                        + 52LL),
                              v9)) <= 0xFF )
        {
          v171 = 0;
          bcopy_overlap_safe((char *)a1, v158, 0x2Cu, v28, v29, v30, v144);
          v165 = 0;
          v163 = v27;
          v164 = v26;
          v31 = *(_QWORD *)(v146 + 24);
          if ( (*(_BYTE *)a1 & 1) != 0 )
          {
            v32 = v26 ^ HIBYTE(v26);
            if ( *(char *)(v31 + 110) < 0 )
              v162 = _byteswap_ulong(v26) & 0xFFFF0F00;
          }
          else
          {
            v32 = v26 ^ HIBYTE(v26);
            v168 = *(_BYTE *)(v31 + 117);
            v169 = *(_BYTE *)(*(_QWORD *)(v146 + 24) + 256LL);
          }
          v166 = *((_WORD *)qword_FFFFFFFF815EFA40 + 2 * (v32 >> 5));
          if ( (unsigned __int64)qword_FFFFFFFF827927E8 < 0x10000 )
          {
            v35 = 0;
          }
          else
          {
            v35 = 16;
            if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x1FFFF )
            {
              v35 = 32;
              if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x3FFFD )
              {
                v35 = 48;
                if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x7FFF9 )
                {
                  v35 = 64;
                  if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0xFFFF1 )
                  {
                    v35 = 80;
                    if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x1FFFE1 )
                    {
                      v35 = 96;
                      if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x3FFFC1 )
                      {
                        v35 = 112;
                        if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x7FFF81 )
                        {
                          v35 = 0x80;
                          if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0xFFFF01 )
                          {
                            v35 = -112;
                            if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x1FFFE01 )
                            {
                              v35 = -96;
                              if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x3FFFC01 )
                              {
                                v35 = -80;
                                if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x7FFF801 )
                                {
                                  v35 = -64;
                                  if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0xFFFF001 )
                                    v35 = 16 * ((unsigned __int64)qword_FFFFFFFF827927E8 >= 0x1FFFE001) - 48;
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
          if ( ((v32 >> 2) & 7) != 0 )
          {
            v170 = v35 | *((_BYTE *)&qword_FFFFFFFF815EF820 + 4 * ((v32 >> 2) & 7)) & 0xF;
            LOBYTE(v171) = v171 | 2;
          }
          if ( (*(_BYTE *)(v146 + 377) & 0x10) != 0 )
          {
            v38 = 0;
          }
          else
          {
            v36 = *(_DWORD *)(v146 + 356) - *(_DWORD *)(v146 + 344);
            if ( *(_DWORD *)(v146 + 340) - *(_DWORD *)(v146 + 336) < v36 )
              v36 = *(_DWORD *)(v146 + 340) - *(_DWORD *)(v146 + 336);
            v37 = v36 & ~(v36 >> 31);
            v38 = -1;
            if ( v37 < 0xFFFF )
              v38 = v37;
          }
          v167 = v38;
          if ( (v32 & 2) != 0 )
            LOBYTE(v171) = v171 | 0x80;
          v19 = a3;
          v39 = *a2;
          if ( (*a2 & 0x10) != 0 )
          {
            LOBYTE(v171) = v171 | 4;
            v160 = a2[1];
            v161 = tcp_hash_pcb_key_compute((_BYTE *)a1);
            v39 = *a2;
          }
          if ( (v39 & 0x40) != 0 )
            LOBYTE(v171) = v171 | 0x20;
          v159 = 0;
          __addgsqword(qword_FFFFFFFF83C74E20 - (_QWORD)qword_FFFFFFFF83E08F80, 1u);
          goto LABEL_56;
        }
        mtx_unlock_flags_internal(v152, 0, 0);
        v34 = stub_return_zero_cee4d0();
        if ( v34 == 0 )
          goto LABEL_78;
        v24 = v34;
        v25 = "%s; %s: Segment failed SYNCOOKIE authentication, segment rejected (probably spoofed)\n";
      }
      else
      {
        mtx_unlock_flags_internal(v152, 0, 0);
        v20 = stub_return_zero_cee4d0();
        if ( v20 == 0 )
          goto LABEL_78;
        v24 = v20;
        v25 = "%s; %s: Spurious ACK, segment rejected (no syncache entry)\n";
      }
      sce_deci_log_printf_vargs(7, (__int64)v25, v24, (__int64)"syncache_expand", v22, v23, v144);
LABEL_77:
      free_large_block(v24, (__int64)&qword_FFFFFFFF82ACA430);
      goto LABEL_78;
    }
  }
  while ( (unsigned int)bcmp(v5, v14 + 20, 40) != 0 );
  if ( (v14[104] & 4) != 0 && (*(_BYTE *)a2 & 0x10) != 0 && a2[1] - *((_DWORD *)v14 + 17) < 0 )
  {
    mtx_unlock_flags_internal(v152, 0, 0);
    v57 = stub_return_zero_cee4d0();
    result = 0xFFFFFFFFLL;
    if ( v57 != 0 )
    {
      sce_deci_log_printf_vargs(
        7,
        (__int64)"%s; %s: SEG.TSval %u < TS.Recent %u, segment dropped\n",
        v57,
        (__int64)"syncache_expand",
        (unsigned int)a2[1],
        *((unsigned int *)v14 + 17),
        v144);
      free_large_block(v57, (__int64)&qword_FFFFFFFF82ACA430);
      result = 0xFFFFFFFFLL;
    }
    goto LABEL_79;
  }
  v17 = qword_FFFFFFFF83E08F80;
  __addgsqword(qword_FFFFFFFF83C74B68 - (unsigned int)qword_FFFFFFFF83E08F80, 0xFFFFFFFFFFFFFFFFLL);
  v18 = *(char **)v14;
  v19 = a3;
  if ( *(_QWORD *)v14 != 0 )
  {
    if ( *((char **)v18 + 1) != v14 )
    {
      dump_write_crash_context_and_walk(v15, v16, v10, (__int64)qword_FFFFFFFF83E08F80, v12, v13);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF8054A675,
        (__int64)v14,
        *(_QWORD *)v14,
        *(_QWORD *)(*(_QWORD *)v14 + 8LL),
        (__int64)v14);
      tailq_bad_link_panic_fmt(
        23,
        (__int64)"Bad link in \"sc_hash\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p",
        (__int64)v14,
        *(_QWORD *)v14,
        *(_QWORD *)(*(_QWORD *)v14 + 8LL),
        (__int64)v14,
        v144);
    }
    v17 = *((__int64 **)v14 + 1);
    if ( (char *)*v17 == v14 )
    {
      *((_QWORD *)v18 + 1) = v17;
      goto LABEL_20;
    }
LABEL_188:
    dump_write_crash_context_and_walk(v15, v16, v10, (__int64)v17, v12, v13);
    dbg_claim_dump_and_store_ctx_arg4(
      (__int64)&loc_FFFFFFFF8054A63B,
      (__int64)v14,
      *((_QWORD *)v14 + 1),
      **((_QWORD **)v14 + 1));
    tailq_bad_link_panic_fmt(
      27,
      (__int64)"Bad link in \"sc_hash\", elm != prev->next, elm=%p prev=%p prev->next=%p",
      (__int64)v14,
      *((_QWORD *)v14 + 1),
      **((_QWORD **)v14 + 1),
      v143,
      v144);
  }
  v33 = *((char ***)v14 + 1);
  if ( *v33 != v14 )
    goto LABEL_188;
  *(_QWORD *)(v9 + 40) = v33;
LABEL_20:
  **((_QWORD **)v14 + 1) = *(_QWORD *)v14;
  --*(_DWORD *)(v9 + 116);
LABEL_56:
  mtx_unlock_flags_internal(v152, 0, 0);
  if ( *(_DWORD *)(v19 + 8) != *((_DWORD *)v14 + 21) + 1 )
  {
    v24 = 0;
    v43 = stub_return_zero_cee4d0();
    if ( v43 != 0 )
    {
      v46 = *(unsigned int *)(v19 + 8);
      v47 = *((unsigned int *)v14 + 21);
      v48 = "%s; %s: ACK %u != ISS+1 %u, segment rejected\n";
LABEL_63:
      v24 = v43;
      sce_deci_log_printf_vargs(7, (__int64)v48, v43, (__int64)"syncache_expand", v46, v47, v144);
    }
LABEL_64:
    if ( v14 != v157 )
    {
      v49 = *((_QWORD *)v14 + 11);
      if ( v49 != 0 )
      {
        if ( qword_FFFFFFFF827A7488 != 0 )
        {
          if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
          {
            v156 = (void (__fastcall *)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
            cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC810, (__int64)off_FFFFFFFF81CDC3E8, v44, v45);
            v156(qword_FFFFFFFF827A7488, v49, 0, 0, 0, 0);
          }
          else
          {
            ((void (__fastcall *)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8)(
              qword_FFFFFFFF827A7488,
              v49,
              0,
              0,
              0,
              0);
          }
        }
        v50 = *(_DWORD *)(v49 + 28);
        if ( (~v50 & 0x20200) == 0 )
        {
          sys_callout_list_drain_and_invoke(v49, nullptr);
          v50 = *(_DWORD *)(v49 + 28);
        }
        if ( (v50 & 0x100) != 0 )
        {
          mb_free_ext((volatile signed __int32 *)v49);
        }
        else if ( (v50 & 0x20000) == 0 )
        {
          uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83735020, v49, 0);
        }
      }
      v51 = *((_QWORD *)v14 + 17);
      if ( v51 != 0 )
        apic_release_resource_refcount(v51);
      uma_magazine_free_bucket_canary_check(qword_FFFFFFFF8369EAE8, (unsigned __int64)v14, 0);
    }
    if ( v24 != 0 )
      goto LABEL_77;
LABEL_78:
    *a4 = 0;
    result = 0;
    goto LABEL_79;
  }
  v40 = *((_DWORD *)v14 + 20);
  if ( *(_DWORD *)(v19 + 4) - v40 <= 0
    || (v41 = *((unsigned __int16 *)v14 + 49), v42 = (unsigned int)(v41 + v40), *(_DWORD *)(v19 + 4) - (int)v42 > 0) )
  {
    v24 = 0;
    v43 = stub_return_zero_cee4d0();
    if ( v43 != 0 )
    {
      v46 = *(unsigned int *)(v19 + 4);
      v47 = *((unsigned int *)v14 + 20);
      v48 = "%s; %s: SEQ %u != IRS+1 %u, segment rejected\n";
      goto LABEL_63;
    }
    goto LABEL_64;
  }
  v53 = *a2;
  if ( (v14[104] & 4) != 0 )
  {
    if ( (v53 & 0x10) == 0 )
    {
      v58 = stub_return_zero_cee4d0();
      if ( v58 != 0 )
      {
        v61 = v58;
        sce_deci_log_printf_vargs(
          7,
          (__int64)"%s; %s: Timestamp missing, no action\n",
          v58,
          (__int64)"syncache_expand",
          v59,
          v60,
          v144);
        free_large_block(v61, (__int64)&qword_FFFFFFFF82ACA430);
      }
    }
  }
  else if ( (v53 & 0x10) != 0 )
  {
    v24 = 0;
    v54 = stub_return_zero_cee4d0();
    if ( v54 != 0 )
    {
      v24 = v54;
      sce_deci_log_printf_vargs(
        7,
        (__int64)"%s; %s: Timestamp not expected, segment rejected\n",
        v54,
        (__int64)"syncache_expand",
        v55,
        v56,
        v144);
    }
    goto LABEL_64;
  }
  v62 = *a4;
  v63 = sonewconn(*a4, 0, v41, v42);
  if ( v63 == 0 )
  {
    __addgsqword(qword_FFFFFFFF83C74DA0 - (_QWORD)qword_FFFFFFFF83E08F80, 1u);
    v68 = stub_return_zero_cee4d0();
    if ( v68 != 0 )
    {
      v72 = v68;
      sce_deci_log_printf_vargs(
        7,
        (__int64)"%s; %s: Socket create failed due to limits or memory shortage\n",
        v68,
        (__int64)"syncache_socket",
        v70,
        v71,
        v144);
      free_large_block(v72, (__int64)&qword_FFFFFFFF82ACA430);
    }
    goto LABEL_123;
  }
  v64 = *(_QWORD *)(v63 + 24);
  v65 = v63;
  v153 = v62;
  *(_WORD *)(v64 + 194) = *(_WORD *)(v63 + 872);
  rw_wlock_hard((volatile signed __int64 *)(v64 + 384), 0, 0);
  rw_wlock_hard(qword_FFFFFFFF83C74F90, 0, 0);
  v66 = v14[16];
  *(_BYTE *)(v64 + 192) = v66;
  v67 = *(_BYTE *)(v64 + 116) & 0xFC;
  if ( (v66 & 1) != 0 )
  {
    *(_BYTE *)(v64 + 116) = v67 | 2;
    v73 = *((_QWORD *)v14 + 6);
    *(_QWORD *)(v64 + 216) = *((_QWORD *)v14 + 5);
    *(_QWORD *)(v64 + 224) = v73;
  }
  else
  {
    *(_BYTE *)(v64 + 116) = v67 | 1;
    *(_DWORD *)(v64 + 228) = *((_DWORD *)v14 + 13);
  }
  if ( a5 != 0 )
  {
    if ( *(_BYTE *)(a5 + 67) != 0 )
    {
      *(_DWORD *)(v64 + 120) = *(_DWORD *)(a5 + 52);
      *(_DWORD *)(v64 + 168) = *(unsigned __int8 *)(a5 + 67);
    }
    if ( devpfs_a53_is_hw_queue_ready() )
    {
      v74 = *(_QWORD *)(a5 + 32);
      if ( (unsigned int)int3_trap_pad_40a0d0() == 0 && v74 != 0 && (*(_BYTE *)(v74 + 123) & 2) != 0 )
      {
        if ( !dce_flip_is_enabled() )
          *(_BYTE *)(v65 + 11) |= 0xCu;
        v75 = *(_QWORD *)(v64 + 88);
        if ( v75 != 0 && (*(_BYTE *)(v75 + 11) & 0x20) != 0 )
          *(_BYTE *)(v65 + 11) |= 8u;
      }
    }
  }
  else
  {
    devpfs_a53_is_hw_queue_ready();
  }
  v155 = v65;
  *(_WORD *)(v64 + 198) = *((_WORD *)v14 + 11);
  v76 = inp_hash_insert(v64);
  if ( v76 != 0 )
  {
    v80 = v76;
    if ( (v14[16] & 1) != 0 )
    {
      *(_QWORD *)(v64 + 224) = 0;
      *(_QWORD *)(v64 + 216) = 0;
    }
    else
    {
      *(_DWORD *)(v64 + 228) = 0;
    }
    *(_WORD *)(v64 + 198) = 0;
    v86 = stub_return_zero_cee4d0();
    if ( v86 != 0 )
    {
      v89 = v80;
      v90 = v86;
      sce_deci_log_printf_vargs(
        7,
        (__int64)"%s; %s: in_pcbinshash failed with error %i\n",
        v86,
        (__int64)"syncache_socket",
        v89,
        v88,
        v144);
      free_large_block(v90, (__int64)&qword_FFFFFFFF82ACA430);
    }
    goto LABEL_121;
  }
  if ( (*(_BYTE *)(v64 + 116) & 4) != 0 )
  {
    v81 = *(_QWORD *)(v153 + 24);
    *(_DWORD *)(v64 + 108) |= *(_DWORD *)(v81 + 108) & 0xC0FF4487;
    v82 = *(_QWORD *)(v81 + 288);
    if ( v82 != 0 )
      *(_QWORD *)(v64 + 288) = ip6_pktopts_alloc_copy(v82, 1u);
  }
  if ( (v14[16] & 1) != 0 )
  {
    LOWORD(v172) = 7196;
    v99 = *((_QWORD *)v14 + 3);
    v173[1] = *((_QWORD *)v14 + 4);
    v173[0] = v99;
    WORD1(v172) = *((_WORD *)v14 + 10);
    v174 = 0;
    HIDWORD(v172) = 0;
    v100 = *(_QWORD *)(a5 + 32);
    if ( v100 != 0 )
      v174 = *(unsigned __int16 *)(v100 + 92);
    v101 = *(_QWORD *)(v64 + 216);
    v102 = (_QWORD *)(v64 + 216);
    v176 = *(_QWORD *)(v64 + 224);
    v175 = v101;
    if ( *(_DWORD *)(v64 + 216) == 0
      && *(_DWORD *)(v64 + 220) == 0
      && *(_DWORD *)(v64 + 224) == 0
      && *(_DWORD *)(v64 + 228) == 0 )
    {
      v103 = *((_QWORD *)v14 + 5);
      *(_QWORD *)(v64 + 224) = *((_QWORD *)v14 + 6);
      *v102 = v103;
    }
    v104 = bt_hci_acl_setup_connection_state(v64, (__int64)&v172, qword_FFFFFFFF837C89C0, a5, v78, v79);
    if ( v104 != 0 )
    {
      v106 = v104;
      v107 = v175;
      *(_QWORD *)(v64 + 224) = v176;
      *v102 = v107;
      v108 = stub_return_zero_cee4d0();
      if ( v108 != 0 )
      {
        v111 = v106;
        v112 = v108;
        sce_deci_log_printf_vargs(
          7,
          (__int64)"%s; %s: in6_pcbconnect failed with error %i\n",
          v108,
          (__int64)"syncache_socket",
          v111,
          v110,
          v144);
        free_large_block(v112, (__int64)&qword_FFFFFFFF82ACA430);
      }
      rw_wunlock_cookie(qword_FFFFFFFF83C74F90, 0, 0, v109);
      v65 = v155;
      goto LABEL_122;
    }
    v120 = *(_DWORD *)(v64 + 104) & 0xF0FF;
    v65 = v155;
    *(_DWORD *)(v64 + 104) = v120;
    *(_DWORD *)(v64 + 104) = *((_DWORD *)v14 + 19) | v120;
LABEL_156:
    rw_wunlock_cookie(qword_FFFFFFFF83C74F90, 0, 0, v105);
    v121 = *(_QWORD *)(v64 + 48);
    tcp_set_state_and_stats(v121, 3);
    v124 = *((_DWORD *)v14 + 21);
    *(_DWORD *)(v121 + 96) = v124;
    v125 = *((_DWORD *)v14 + 20);
    *(_DWORD *)(v121 + 100) = v125++;
    *(_DWORD *)(v121 + 104) = v125;
    *(_DWORD *)(v121 + 108) = v125;
    *(_DWORD *)(v121 + 168) = v124;
    *(_DWORD *)(v121 + 84) = v124;
    *(_DWORD *)(v121 + 76) = v124;
    *(_DWORD *)(v121 + 80) = v124;
    *(_DWORD *)(v121 + 72) = v124;
    v126 = *(_QWORD *)(*(_QWORD *)(*(_QWORD *)(v153 + 24) + 48LL) + 576LL);
    if ( v126 != *(_QWORD *)(v121 + 576) )
    {
      v127 = ifnet_ref_if_match(v126);
      v129 = *(_QWORD *)(v121 + 576);
      v130 = *(void (**)())(v129 + 64);
      if ( v130 != nullptr )
      {
        v151 = v127;
        v131 = __ROR8__((char *)j_stub_noop_ee59d0 - (char *)v130, 3);
        if ( v131 > 0x8CA )
          cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC7D0, (__int64)v130, v129, v131);
        ((void (__fastcall *)(__int64))v130)(v121);
        v129 = *(_QWORD *)(v121 + 576);
        v127 = v151;
      }
      v132 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)(v129 + 112), 0xFFFFFFFF);
      *(_QWORD *)(v121 + 576) = v127;
      v133 = *(void (**)())(v127 + 56);
      if ( v133 != nullptr )
      {
        if ( __ROR8__((char *)j_stub_noop_ee59d0 - (char *)v133, 3) > 0x8CAu )
          cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC7F0, (__int64)v133, v129, v132);
        ((void (__fastcall *)(__int64, __int64, __int64, __int64))v133)(v121, v128, v129, v132);
      }
    }
    *(_DWORD *)(v121 + 88) = *((_DWORD *)v14 + 20);
    v134 = *(_DWORD *)(v121 + 104);
    v135 = *(_DWORD *)(v121 + 96) + 1;
    *(_DWORD *)(v121 + 76) = v135;
    *(_DWORD *)(v121 + 80) = v135;
    *(_DWORD *)(v121 + 120) = *((_DWORD *)v14 + 20) + 1;
    v136 = *((unsigned __int16 *)v14 + 49);
    *(_QWORD *)(v121 + 112) = v136;
    *(_DWORD *)(v121 + 108) += v136;
    *(_DWORD *)(v121 + 272) = v134;
    v137 = *(_DWORD *)(*(_QWORD *)(*(_QWORD *)(v153 + 24) + 48LL) + 60LL) & 0x1004;
    *(_DWORD *)(v121 + 60) = v137;
    *(_DWORD *)(v121 + 540) = *(_DWORD *)(*(_QWORD *)(*(_QWORD *)(v153 + 24) + 48LL) + 540LL);
    *(_WORD *)(v121 + 664) = *(_WORD *)(*(_QWORD *)(*(_QWORD *)(v153 + 24) + 48LL) + 664LL);
    *(_WORD *)(v121 + 666) = *((_WORD *)v14 + 84);
    v138 = *((unsigned __int16 *)v14 + 52);
    v139 = (unsigned __int16)v138;
    if ( (v138 & 1) != 0 )
    {
      v141 = v137 | 8;
      goto LABEL_180;
    }
    if ( (v138 & 2) != 0 )
    {
      v137 |= 0x60u;
      *(_DWORD *)(v121 + 60) = v137;
      *(_BYTE *)(v121 + 254) = v14[102] & 0xF;
      *(_BYTE *)(v121 + 256) = (unsigned __int8)v14[102] >> 4;
      v138 = *((unsigned __int16 *)v14 + 52);
      if ( (v138 & 4) == 0 )
      {
LABEL_168:
        if ( (v138 & 0x80u) == 0LL )
          goto LABEL_169;
LABEL_179:
        v141 = *(_DWORD *)(v121 + 60) | 0x200;
LABEL_180:
        *(_DWORD *)(v121 + 60) = v141;
        v138 = *((unsigned __int16 *)v14 + 52);
        if ( (v138 & 0x100) == 0 )
          goto LABEL_171;
        goto LABEL_170;
      }
    }
    else if ( (v138 & 4) == 0 )
    {
      goto LABEL_168;
    }
    *(_DWORD *)(v121 + 60) = v137 | 0x180;
    *(_DWORD *)(v121 + 260) = *((_DWORD *)v14 + 17);
    timecounter_get_microuptime(&v172);
    v139 = 1000 * (_DWORD)v172 + (unsigned int)(v173[0] / 1000LL);
    *(_DWORD *)(v121 + 264) = v139;
    *(_DWORD *)(v121 + 268) = *((_DWORD *)v14 + 18);
    v138 = *((unsigned __int16 *)v14 + 52);
    if ( (v138 & 0x80u) == 0LL )
    {
LABEL_169:
      if ( (v138 & 0x100) == 0 )
      {
LABEL_171:
        tcp_mss(v121, *((unsigned __int16 *)v14 + 48), v139, v138, v122, v123);
        if ( *((_WORD *)v14 + 32) >= 2u )
          *(_QWORD *)(v121 + 136) = 1;
        v140 = *(_DWORD *)(*(_QWORD *)(*(_QWORD *)(v153 + 24) + 48LL) + 512LL);
        *(_DWORD *)(v121 + 512) = v140;
        *(_DWORD *)(v121 + 516) = *(_DWORD *)(*(_QWORD *)(*(_QWORD *)(v153 + 24) + 48LL) + 516LL);
        *(_DWORD *)(v121 + 520) = *(_DWORD *)(*(_QWORD *)(*(_QWORD *)(v153 + 24) + 48LL) + 520LL);
        *(_DWORD *)(v121 + 524) = *(_DWORD *)(*(_QWORD *)(*(_QWORD *)(v153 + 24) + 48LL) + 524LL);
        if ( v140 == 0 )
          v140 = dword_FFFFFFFF83698CDC;
        tcp_timer_activate(v121, 8u, v140);
        __addgsqword(qword_FFFFFFFF83C74BB8 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
        *a4 = v65;
        __addgsqword(qword_FFFFFFFF83C74DD0 - (_QWORD)qword_FFFFFFFF83E08F80, 1u);
        goto LABEL_124;
      }
LABEL_170:
      *(_BYTE *)(v121 + 63) |= 4u;
      goto LABEL_171;
    }
    goto LABEL_179;
  }
  if ( a5 != 0 )
  {
    v83 = ip_options_build_record_route_option(a5);
    *(_QWORD *)(v64 + 264) = v83;
    if ( v83 == nullptr )
    {
      v85 = (__int64 *)(v64 + 264);
      goto LABEL_148;
    }
  }
  else
  {
    v85 = (__int64 *)(v64 + 264);
    *(_QWORD *)(v64 + 264) = 0;
LABEL_148:
    v84 = *((_QWORD *)v14 + 11);
    *v85 = v84;
    *((_QWORD *)v14 + 11) = 0;
  }
  LOWORD(v172) = 528;
  HIDWORD(v172) = *((_DWORD *)v14 + 9);
  WORD1(v172) = *((_WORD *)v14 + 10);
  kmem_bzero_small_buf((char *)v173, 8u, v77, v84, v78, v79, v144);
  v113 = *(_DWORD *)(v64 + 228);
  if ( v113 == 0 )
    *(_DWORD *)(v64 + 228) = *((_DWORD *)v14 + 13);
  v114 = inpcb_bind_ports(v64, (int)&v172, qword_FFFFFFFF837C89C0);
  if ( v114 == 0 )
    goto LABEL_156;
  v115 = v114;
  *(_DWORD *)(v64 + 228) = v113;
  v116 = stub_return_zero_cee4d0();
  if ( v116 != 0 )
  {
    v118 = v115;
    v119 = v116;
    sce_deci_log_printf_vargs(
      7,
      (__int64)"%s; %s: in_pcbconnect failed with error %i\n",
      v116,
      (__int64)"syncache_socket",
      v118,
      v117,
      v145);
    free_large_block(v119, (__int64)&qword_FFFFFFFF82ACA430);
  }
LABEL_121:
  rw_wunlock_cookie(qword_FFFFFFFF83C74F90, 0, 0, v87);
LABEL_122:
  rw_wunlock_cookie((volatile signed __int64 *)(v64 + 384), 0, 0, v91);
  so_detach_and_destroy(v65, v94, v92, v93);
LABEL_123:
  *a4 = 0;
  __addgsqword(qword_FFFFFFFF83C74DF8 - (_QWORD)qword_FFFFFFFF83E08F80, 1u);
LABEL_124:
  result = 1;
  if ( v14 != v157 )
  {
    v95 = *((_QWORD *)v14 + 11);
    if ( v95 != 0 )
    {
      v96 = qword_FFFFFFFF827A7488;
      if ( qword_FFFFFFFF827A7488 != 0 )
      {
        v142 = (void (__fastcall *)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
        if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
        {
          cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC810, (__int64)off_FFFFFFFF81CDC3E8, v69, (__int64)v157);
          v96 = qword_FFFFFFFF827A7488;
        }
        v142(v96, v95, 0, 0, 0, 0);
      }
      v97 = *(_DWORD *)(v95 + 28);
      if ( (~v97 & 0x20200) == 0 )
      {
        sys_callout_list_drain_and_invoke(v95, nullptr);
        v97 = *(_DWORD *)(v95 + 28);
      }
      if ( (v97 & 0x100) != 0 )
      {
        mb_free_ext((volatile signed __int32 *)v95);
      }
      else if ( (v97 & 0x20000) == 0 )
      {
        uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83735020, v95, 0);
      }
    }
    v98 = *((_QWORD *)v14 + 17);
    if ( v98 != 0 )
      apic_release_resource_refcount(v98);
    uma_magazine_free_bucket_canary_check(qword_FFFFFFFF8369EAE8, (unsigned __int64)v14, 0);
    result = 1;
  }
LABEL_79:
  if ( qword_FFFFFFFF83B5C310 != v177 )
    cpumode_stack_overflow_panic(v21);
  return result;
}


//########## 0xffffffff8054a720 syncache_add ##########
// direct callees w/ cred-ish names:
__int64 __fastcall syncache_add(
        char *a1,
        int *a2,
        __int64 a3,
        volatile signed __int64 *a4,
        __int64 *a5,
        _QWORD *a6,
        int a7,
        int a8,
        unsigned __int16 a9)
{
  __int64 v12; // r15
  __int64 v13; // r12
  bool v14; // al
  int v15; // ecx
  int v16; // eax
  __int16 v17; // cx
  char *v18; // r15
  unsigned int v19; // eax
  __int64 v20; // r14
  __int64 v21; // r12
  __int64 *v22; // r12
  __int64 v23; // r14
  __int64 v24; // rdx
  __int64 v25; // rcx
  char *v26; // r12
  bool v27; // zf
  int *v28; // r15
  unsigned __int64 v29; // rbx
  int v30; // eax
  char *v31; // rax
  __int64 v32; // rdx
  __int64 v33; // r8
  __int64 v34; // r9
  char *v35; // r14
  __int64 *v36; // rdi
  char *v37; // rax
  __int64 v38; // rdx
  __int64 v39; // rcx
  __int16 v40; // ax
  __int64 v41; // rdi
  __int64 v42; // rax
  __int64 v43; // r8
  __int64 v44; // r9
  unsigned __int64 v45; // rbx
  int v46; // eax
  __int64 v47; // rdi
  __int64 v48; // rbx
  int v49; // eax
  unsigned int v50; // esi
  char v51; // al
  int v52; // edi
  bool v53; // cf
  __int64 v54; // r8
  __int16 v55; // dx
  char v56; // al
  unsigned int v57; // r8d
  int v58; // edi
  __int64 v59; // r9
  char v60; // dl
  __int64 v61; // rax
  int v62; // ecx
  unsigned __int8 v63; // dl
  int v64; // ebx
  unsigned int updated; // eax
  unsigned int v66; // eax
  __int64 v67; // rdx
  __int64 v68; // rcx
  __int64 v69; // rdi
  __int64 v70; // rdx
  __int64 v71; // rcx
  unsigned __int64 v72; // rbx
  __int64 v73; // rdi
  int v74; // eax
  __int64 v75; // rdx
  __int64 v76; // rcx
  __int64 v77; // r9
  __int64 v78; // r8
  __int64 *v79; // rdi
  __int64 v80; // rax
  __int64 v81; // rdi
  int v82; // eax
  __int64 v83; // rcx
  int v84; // eax
  unsigned int v85; // edx
  int v86; // eax
  void (__fastcall *v88)(__int64, _QWORD, _QWORD, _QWORD *, _QWORD, __int64); // rbx
  void (__fastcall *v89)(__int64, _QWORD, _QWORD, _QWORD *, _QWORD, __int64); // rbx
  void (__fastcall *v90)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD); // r15
  char v91; // [rsp+0h] [rbp-160h]
  __int64 v93; // [rsp+18h] [rbp-148h]
  __int64 v94; // [rsp+20h] [rbp-140h]
  unsigned int v95; // [rsp+30h] [rbp-130h]
  int v96; // [rsp+34h] [rbp-12Ch]
  bool v98; // [rsp+40h] [rbp-120h]
  void (__fastcall *v99)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD); // [rsp+40h] [rbp-120h]
  volatile signed __int64 *v100; // [rsp+48h] [rbp-118h]
  __int16 v101; // [rsp+54h] [rbp-10Ch]
  __int64 v103; // [rsp+60h] [rbp-100h]
  __int16 v104; // [rsp+72h] [rbp-EEh]
  __int16 v105; // [rsp+74h] [rbp-ECh]
  __int16 v106; // [rsp+76h] [rbp-EAh]
  char v107[184]; // [rsp+78h] [rbp-E8h] BYREF
  __int64 v108; // [rsp+130h] [rbp-30h]

  v108 = qword_FFFFFFFF83B5C310;
  v12 = *a5;
  v13 = *(_QWORD *)(*(_QWORD *)(*a5 + 24) + 48LL);
  v94 = crhold(*(_QWORD *)(*a5 + 792));
  v14 = true;
  if ( (*a1 & 1) != 0 )
    v14 = *((_BYTE *)a4 + 110) >= 0;
  v98 = v14;
  if ( (*(_BYTE *)(v12 + 377) & 0x10) != 0 )
  {
    v101 = 0;
  }
  else
  {
    v15 = *(_DWORD *)(v12 + 356) - *(_DWORD *)(v12 + 344);
    if ( *(_DWORD *)(v12 + 340) - *(_DWORD *)(v12 + 336) < v15 )
      v15 = *(_DWORD *)(v12 + 340) - *(_DWORD *)(v12 + 336);
    v16 = v15 & ~(v15 >> 31);
    v17 = -1;
    if ( v16 < 0xFFFF )
      v17 = v16;
    v101 = v17;
  }
  v18 = nullptr;
  LOBYTE(v106) = *((_BYTE *)a4 + 117);
  HIBYTE(v106) = *((_BYTE *)a4 + 256);
  v104 = *(_WORD *)(v13 + 668);
  v96 = *(_DWORD *)(v13 + 540);
  v105 = *(_WORD *)(v13 + 664);
  v93 = *(_QWORD *)(v13 + 48);
  v95 = *(_DWORD *)(v13 + 60);
  rw_wunlock_cookie(a4 + 48, 0, 0, v95);
  if ( a6 != nullptr && (*a1 & 1) == 0 )
    v18 = ip_options_build_record_route_option((__int64)a6);
  v19 = chacha20_quarterround_block_xor((_DWORD *)a1 + 1, 5u, dword_FFFFFFFF8369EB04);
  v20 = qword_FFFFFFFF8369EAE0;
  v21 = 136LL * (dword_FFFFFFFF8369EAF4 & v19);
  v103 = qword_FFFFFFFF8369EAE0 + v21;
  v100 = (volatile signed __int64 *)(qword_FFFFFFFF8369EAE0 + v21 + 24);
  mtx_lock_sleep_try_then_sleep(v100, 0, 0);
  v22 = (__int64 *)(v20 + v21 + 32);
  v23 = (__int64)v22;
  while ( 1 )
  {
    v23 = *(_QWORD *)v23;
    if ( v23 == 0 )
      break;
    if ( (unsigned int)bcmp(a1 + 4, v23 + 20, 40) == 0 )
    {
      v26 = v18;
      __addgsqword(qword_FFFFFFFF83C74DC0 - (_QWORD)qword_FFFFFFFF83E08F80, 1u);
      v27 = v18 == nullptr;
      v28 = a2;
      if ( !v27 )
      {
        v29 = *(_QWORD *)(v23 + 88);
        if ( v29 != 0 )
        {
          if ( qword_FFFFFFFF827A7488 != 0 )
          {
            if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
            {
              v99 = (void (__fastcall *)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
              cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC810, (__int64)off_FFFFFFFF81CDC3E8, v24, v25);
              v99(qword_FFFFFFFF827A7488, v29, 0, 0, 0, 0);
            }
            else
            {
              ((void (__fastcall *)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8)(
                qword_FFFFFFFF827A7488,
                v29,
                0,
                0,
                0,
                0);
            }
          }
          v30 = *(_DWORD *)(v29 + 28);
          v25 = (unsigned int)~v30;
          if ( (v25 & 0x20200) == 0 )
          {
            sys_callout_list_drain_and_invoke(v29, nullptr);
            v30 = *(_DWORD *)(v29 + 28);
          }
          v28 = a2;
          if ( (v30 & 0x100) != 0 )
          {
            mb_free_ext((volatile signed __int32 *)v29);
          }
          else if ( (v30 & 0x20000) == 0 )
          {
            uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83735020, v29, 0);
          }
        }
        *(_QWORD *)(v23 + 88) = v26;
      }
      v40 = *(_WORD *)(v23 + 104);
      if ( (v40 & 4) != 0 && (*(_BYTE *)v28 & 0x10) != 0 )
        *(_DWORD *)(v23 + 68) = v28[1];
      else
        *(_WORD *)(v23 + 104) = v40 & 0xFFFB;
      v41 = qword_FFFFFFFF8278A3B8[0];
      if ( qword_FFFFFFFF8278A3B8[0] != 0 )
      {
        v89 = (void (__fastcall *)(__int64, _QWORD, _QWORD, _QWORD *, _QWORD, __int64))off_FFFFFFFF81CDC3E8;
        if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
        {
          cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC790, (__int64)off_FFFFFFFF81CDC3E8, v24, v25);
          v41 = qword_FFFFFFFF8278A3B8[0];
        }
        v89(v41, 0, 0, a6, 0, a3);
      }
      v42 = stub_return_zero_cee4d0();
      if ( v42 != 0 )
      {
        v45 = v42;
        sce_deci_log_printf_vargs(
          7,
          (__int64)"%s; %s: Received duplicate SYN, resetting timer and retransmitting SYN|ACK\n",
          v42,
          (__int64)"syncache_add",
          v43,
          v44,
          v91);
        free_large_block(v45, (__int64)&qword_FFFFFFFF82ACA430);
      }
      if ( (unsigned int)syncache_respond_syn(v23, (__int64)a6) == 0 )
      {
        *(_WORD *)(v23 + 64) = 0;
        v46 = dword_FFFFFFFF83B60440 + dword_FFFFFFFF840332B8;
        *(_DWORD *)(v23 + 60) = dword_FFFFFFFF83B60440 + dword_FFFFFFFF840332B8;
        *(_WORD *)(v23 + 64) = 1;
        if ( v46 - *(_DWORD *)(v103 + 112) < 0 )
        {
          *(_DWORD *)(v103 + 112) = v46;
          callout_reset_on_cpu(
            v103 + 48,
            qword_FFFFFFFF83B603D0 * (v46 - dword_FFFFFFFF840332B8),
            0,
            (__int64 *)j_syncache_timer,
            v103,
            0xFFFFFFFFLL,
            0x100u);
        }
        __addgsqword(qword_FFFFFFFF83C74C60 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
        __addgsqword(qword_FFFFFFFF83C74C30 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
      }
      mtx_unlock_flags_internal(v100, 0, 0);
      v48 = v94;
      if ( a6 == nullptr )
        goto LABEL_120;
LABEL_119:
      *a5 = 0;
      mbuf_chain_free_list(a6);
      goto LABEL_120;
    }
  }
  v31 = umem_magazine_cache_alloc_slow(qword_FFFFFFFF8369EAE8, 0, 257);
  if ( v31 != nullptr )
  {
    v35 = v31;
  }
  else
  {
    __addgsqword(qword_FFFFFFFF83C74E10 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
    v36 = **(__int64 ***)(*(_QWORD *)(v103 + 40) + 8LL);
    if ( v36 != nullptr )
    {
      *(_QWORD *)(v103 + 128) = qword_FFFFFFFF82B0C340;
      syncache_bucket_remove(v36, v103, v32, (__int64)qword_FFFFFFFF83E08F80, v33, v34);
    }
    v37 = umem_magazine_cache_alloc_slow(qword_FFFFFFFF8369EAE8, 0, 257);
    if ( v37 != nullptr )
    {
      v35 = v37;
    }
    else
    {
      v35 = v107;
      kmem_bzero_small_buf(v107, 0xB8u, v38, v39, v33, v34, v91);
    }
  }
  *((_QWORD *)v35 + 17) = v94;
  *((_DWORD *)v35 + 40) = v96;
  *((_WORD *)v35 + 83) = v105;
  *((_QWORD *)v35 + 19) = v93;
  *((_WORD *)v35 + 82) = v104;
  *((_WORD *)v35 + 84) = a9;
  *((_QWORD *)v35 + 11) = v18;
  bcopy_overlap_safe(a1, v35 + 16, 0x2Cu, a9, v33, v34, v91);
  if ( (*a1 & 1) == 0 )
    *((_WORD *)v35 + 50) = v106;
  *((_DWORD *)v35 + 20) = *(_DWORD *)(a3 + 4);
  *((_DWORD *)v35 + 21) = ahci_arc4_stream_get_byte();
  *((_WORD *)v35 + 52) = 0;
  *((_DWORD *)v35 + 19) = 0;
  *((_WORD *)v35 + 49) = v101;
  v49 = *a2;
  if ( (*a2 & 0x10) != 0 )
  {
    *((_DWORD *)v35 + 17) = a2[1];
    *((_WORD *)v35 + 52) = 4;
    *((_DWORD *)v35 + 18) = tcp_hash_pcb_key_compute(a1);
    v49 = *a2;
    if ( (*a2 & 2) == 0 )
    {
LABEL_50:
      if ( (v49 & 4) == 0 )
        goto LABEL_51;
      goto LABEL_98;
    }
  }
  else if ( (v49 & 2) == 0 )
  {
    goto LABEL_50;
  }
  if ( (unsigned __int64)qword_FFFFFFFF827927E8 < 0x10000 )
  {
    v56 = 0;
  }
  else
  {
    v56 = 16;
    if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x1FFFF )
    {
      v56 = 32;
      if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x3FFFD )
      {
        v56 = 48;
        if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x7FFF9 )
        {
          v56 = 64;
          if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0xFFFF1 )
          {
            v56 = 80;
            if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x1FFFE1 )
            {
              v56 = 96;
              if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x3FFFC1 )
              {
                v56 = 112;
                if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x7FFF81 )
                {
                  v56 = 0x80;
                  if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0xFFFF01 )
                  {
                    v56 = -112;
                    if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x1FFFE01 )
                    {
                      v56 = -96;
                      if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x3FFFC01 )
                      {
                        v56 = -80;
                        if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0x7FFF801 )
                        {
                          v56 = -64;
                          if ( (unsigned __int64)qword_FFFFFFFF827927E8 >= 0xFFFF001 )
                            v56 = 16 * ((unsigned __int64)qword_FFFFFFFF827927E8 >= 0x1FFFE001) - 48;
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  v35[102] = v56 | v35[102] & 0xF;
  v35[102] = v56 | *((_BYTE *)a2 + 42) & 0xF;
  v35[104] |= 2u;
  v49 = *a2;
  if ( (*a2 & 4) == 0 )
  {
LABEL_51:
    if ( (v49 & 1) == 0 )
      goto LABEL_52;
    goto LABEL_99;
  }
LABEL_98:
  v35[104] |= 0x80u;
  if ( (*a2 & 1) == 0 )
  {
LABEL_52:
    if ( (v95 & 8) == 0 )
      goto LABEL_54;
    goto LABEL_53;
  }
LABEL_99:
  *((_WORD *)v35 + 48) = *((_WORD *)a2 + 20);
  if ( (v95 & 8) != 0 )
LABEL_53:
    v35[104] |= 1u;
LABEL_54:
  if ( *(_BYTE *)(a3 + 13) >= 0x40u )
    v35[105] |= 1u;
  v50 = 7;
  v51 = 32;
  v52 = 7;
  do
  {
    v51 -= 32;
    v53 = v52-- != 0;
    if ( !v53 )
      break;
    v54 = v50;
    v50 = v52;
  }
  while ( *((_DWORD *)qword_FFFFFFFF815EFA40 + v54) > (int)*((unsigned __int16 *)v35 + 48) );
  v55 = *((_WORD *)v35 + 52);
  if ( (v55 & 2) != 0 )
  {
    v57 = 7;
    v58 = 7;
    do
    {
      v51 -= 4;
      v53 = v58-- != 0;
      if ( !v53 )
        break;
      v59 = v57;
      v57 = v58;
    }
    while ( *((_DWORD *)&qword_FFFFFFFF815EF820 + v59) > (v35[102] & 0xFu) );
  }
  else
  {
    v51 -= 32;
  }
  v60 = (v51 | ((unsigned __int8)v55 >> 6)) & 0xFE;
  v61 = *(_QWORD *)(v103 + 120);
  v62 = *(_DWORD *)(v61 + 48) & 1;
  v63 = v62 | v60;
  v64 = v63;
  updated = pcie_ring_hash_update_regs(
              v35 + 16,
              *((_DWORD *)v35 + 20),
              v63,
              (__int64 *)(v61 + (unsigned int)(16 * v62) + 52),
              v103);
  v66 = updated & 0xFFFFFF00 | v64 ^ HIBYTE(updated);
  __addgsqword(qword_FFFFFFFF83C74E18 - (_QWORD)qword_FFFFFFFF83E08F80, 1u);
  *((_DWORD *)v35 + 21) = v66;
  if ( !v98 )
    *((_DWORD *)v35 + 19) = _byteswap_ulong(v66) & 0xFFFF0F00;
  mtx_unlock_flags_internal(v100, 0, 0);
  v69 = qword_FFFFFFFF8278A3B8[0];
  if ( qword_FFFFFFFF8278A3B8[0] != 0 )
  {
    v88 = (void (__fastcall *)(__int64, _QWORD, _QWORD, _QWORD *, _QWORD, __int64))off_FFFFFFFF81CDC3E8;
    if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
    {
      cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC7B0, (__int64)off_FFFFFFFF81CDC3E8, v67, v68);
      v69 = qword_FFFFFFFF8278A3B8[0];
    }
    v88(v69, 0, 0, a6, 0, a3);
  }
  if ( (unsigned int)syncache_respond_syn((__int64)v35, (__int64)a6) != 0 )
  {
    if ( v35 != v107 )
    {
      v72 = *((_QWORD *)v35 + 11);
      if ( v72 != 0 )
      {
        v73 = qword_FFFFFFFF827A7488;
        if ( qword_FFFFFFFF827A7488 != 0 )
        {
          v90 = (void (__fastcall *)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
          if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
          {
            cfi_check_fail_report((__int64)qword_FFFFFFFF81CDC810, (__int64)off_FFFFFFFF81CDC3E8, v70, v71);
            v73 = qword_FFFFFFFF827A7488;
          }
          v90(v73, v72, 0, 0, 0, 0);
        }
        v74 = *(_DWORD *)(v72 + 28);
        if ( (~v74 & 0x20200) == 0 )
        {
          sys_callout_list_drain_and_invoke(v72, nullptr);
          v74 = *(_DWORD *)(v72 + 28);
        }
        if ( (v74 & 0x100) != 0 )
        {
          mb_free_ext((volatile signed __int32 *)v72);
        }
        else if ( (v74 & 0x20000) == 0 )
        {
          uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83735020, v72, 0);
        }
      }
      v81 = *((_QWORD *)v35 + 17);
      if ( v81 != 0 )
        apic_release_resource_refcount(v81);
      uma_magazine_free_bucket_canary_check(qword_FFFFFFFF8369EAE8, (unsigned __int64)v35, 0);
    }
    __addgsqword(qword_FFFFFFFF83C74DC8 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
  }
  else
  {
    if ( v35 != v107 )
    {
      mtx_lock_sleep_try_then_sleep(v100, 0, 0);
      v78 = v103;
      if ( *(_DWORD *)(v103 + 116) >= (unsigned int)dword_FFFFFFFF8369EAF8 )
      {
        v79 = **(__int64 ***)(*(_QWORD *)(v103 + 40) + 8LL);
        *(_QWORD *)(v103 + 128) = qword_FFFFFFFF82B0C340;
        syncache_bucket_remove(v79, v103, v75, v76, v103, v77);
        v78 = v103;
        __addgsqword(qword_FFFFFFFF83C74DD8 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
      }
      v80 = *v22;
      *(_QWORD *)v35 = *v22;
      if ( v80 != 0 )
        *(_QWORD *)(v80 + 8) = v35;
      else
        *(_QWORD *)(v78 + 40) = v35;
      *(_QWORD *)(v78 + 32) = v35;
      *((_QWORD *)v35 + 1) = v22;
      v82 = *(_DWORD *)(v78 + 116);
      *(_DWORD *)(v78 + 116) = v82 + 1;
      if ( v82 == 0 )
        *(_DWORD *)(v78 + 112) = dword_FFFFFFFF840332B8 + 0x7FFFFFFF;
      v83 = *((unsigned __int16 *)v35 + 32);
      v84 = dword_FFFFFFFF83B60440;
      if ( *((_WORD *)v35 + 32) != 0 )
      {
        v85 = dword_FFFFFFFF83698CE8 + dword_FFFFFFFF83B60440 * *((_DWORD *)qword_FFFFFFFF81CDA430 + v83);
        if ( v85 <= dword_FFFFFFFF83698CE4 )
          v85 = dword_FFFFFFFF83698CE4;
        v84 = dword_FFFFFFFF83B60440 << 6;
        if ( v85 < dword_FFFFFFFF83B60440 << 6 )
          v84 = v85;
      }
      v86 = dword_FFFFFFFF840332B8 + v84;
      *((_DWORD *)v35 + 15) = v86;
      *((_WORD *)v35 + 32) = v83 + 1;
      if ( v86 - *(_DWORD *)(v78 + 112) < 0 )
      {
        *(_DWORD *)(v78 + 112) = v86;
        callout_reset_on_cpu(
          v78 + 48,
          qword_FFFFFFFF83B603D0 * (v86 - dword_FFFFFFFF840332B8),
          0,
          (__int64 *)j_syncache_timer,
          v78,
          0xFFFFFFFFLL,
          0x100u);
      }
      mtx_unlock_flags_internal(v100, 0, 0);
      __addgsqword(qword_FFFFFFFF83C74B68 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
      __addgsqword(qword_FFFFFFFF83C74DB0 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
    }
    __addgsqword(qword_FFFFFFFF83C74C60 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
    __addgsqword(qword_FFFFFFFF83C74C30 - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
  }
  v48 = 0;
  if ( a6 != nullptr )
    goto LABEL_119;
LABEL_120:
  if ( v48 != 0 )
    apic_release_resource_refcount(v48);
  if ( qword_FFFFFFFF83B5C310 != v108 )
    cpumode_stack_overflow_panic(v47);
  return 0;
}


//########## 0xffffffff80584e50 in_pcbfree ##########
// direct callees w/ cred-ish names:
int __fastcall in_pcbfree(unsigned __int64 a1)
{
  __int64 v1; // r15
  __int64 v3; // rax
  __int64 v4; // rcx
  __int64 v5; // rdx
  __int64 v6; // rcx
  __int64 v7; // rdi
  unsigned __int64 v8; // r14
  __int64 v9; // rdi
  int v10; // eax
  __int64 v11; // rdi
  __int64 v12; // rdi
  __int64 v13; // rdi
  int v14; // eax
  __int64 v15; // rdi
  __int64 v16; // rdx
  __int64 v17; // rcx
  __int64 v18; // rdi
  int v19; // eax
  void (*v20)(void); // r14
  signed __int32 v21; // r14d
  __int64 v22; // rcx
  int result; // eax
  void (__fastcall *v24)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD); // r15

  v1 = *(_QWORD *)(a1 + 56);
  rw_wlock_hard((volatile signed __int64 *)(v1 + 216), 0, 0);
  v3 = *(_QWORD *)(v1 + 48) + 1LL;
  *(_QWORD *)(v1 + 48) = v3;
  *(_QWORD *)(a1 + 344) = v3;
  inp_pcb_list_unlink_locked((_QWORD *)a1);
  rw_wunlock_cookie((volatile signed __int64 *)(v1 + 216), 0, 0, v4);
  if ( (*(_BYTE *)(a1 + 116) & 4) != 0 )
  {
    ip6_pktopts_destroy(*(_QWORD *)(a1 + 288));
    v7 = *(_QWORD *)(a1 + 296);
    if ( v7 != 0 )
      tcp_reass_reset_all_queues(v7);
  }
  v8 = *(_QWORD *)(a1 + 264);
  if ( v8 != 0 )
  {
    v9 = qword_FFFFFFFF827A7488;
    if ( qword_FFFFFFFF827A7488 != 0 )
    {
      v24 = (void (__fastcall *)(__int64, unsigned __int64, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
      if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
      {
        cfi_check_fail_report((__int64)qword_FFFFFFFF81CDD860, (__int64)off_FFFFFFFF81CDC3E8, v5, v6);
        v9 = qword_FFFFFFFF827A7488;
      }
      v24(v9, v8, 0, 0, 0, 0);
    }
    v10 = *(_DWORD *)(v8 + 28);
    if ( (~v10 & 0x20200) == 0 )
    {
      sys_callout_list_drain_and_invoke(v8, nullptr);
      v10 = *(_DWORD *)(v8 + 28);
    }
    if ( (v10 & 0x100) != 0 )
    {
      mb_free_ext((volatile signed __int32 *)v8);
    }
    else if ( (v10 & 0x20000) == 0 )
    {
      uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83735020, v8, 0);
    }
  }
  v11 = *(_QWORD *)(a1 + 272);
  if ( v11 != 0 )
    net_iface_register_list_tail(v11);
  v12 = *(_QWORD *)(a1 + 400);
  if ( v12 != 0 )
  {
    mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v12 + 192), 0, 0);
    v13 = *(_QWORD *)(a1 + 400);
    v14 = *(_DWORD *)(v13 + 124);
    if ( v14 > 1 )
    {
      *(_DWORD *)(v13 + 124) = v14 - 1;
      mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(a1 + 400) + 192LL), 0, 0);
    }
    else
    {
      rtfree(v13);
    }
    *(_QWORD *)(a1 + 400) = 0;
  }
  v15 = *(_QWORD *)(a1 + 408);
  if ( v15 != 0 )
  {
    rw_wlock_hard((volatile signed __int64 *)(v15 + 272), 0, 0);
    v18 = *(_QWORD *)(a1 + 408);
    v19 = *(_DWORD *)(v18 + 152);
    if ( v19 == 1 )
    {
      v20 = *(void (**)(void))(v18 + 80);
      if ( __ROR8__((char *)j_stub_noop_ee59d0 - (char *)v20, 3) > 0x8CAu )
        cfi_check_fail_report((__int64)qword_FFFFFFFF81CDD7D0, (__int64)v20, v16, v17);
      v20();
    }
    else
    {
      *(_DWORD *)(v18 + 152) = v19 - 1;
      rw_wunlock_cookie((volatile signed __int64 *)(*(_QWORD *)(a1 + 408) + 272LL), 0, 0, v17);
    }
    *(_QWORD *)(a1 + 408) = 0;
  }
  *(_BYTE *)(a1 + 116) = 0;
  *(_BYTE *)(a1 + 112) |= 0x10u;
  apic_release_resource_refcount(*(_QWORD *)(a1 + 96));
  v21 = _InterlockedExchangeAdd((volatile signed __int32 *)(a1 + 124), 0xFFFFFFFF);
  result = rw_wunlock_cookie((volatile signed __int64 *)(a1 + 384), 0, 0, v22);
  if ( v21 == 1 )
    return uma_magazine_free_bucket_canary_check(*(_QWORD *)(*(_QWORD *)(a1 + 56) + 64LL), a1, 0);
  return result;
}


//########## 0xffffffff80588540 umtx_shm_reg_cleanup_list ##########
// direct callees w/ cred-ish names:
__int64 umtx_shm_reg_cleanup_list()
{
  __int64 *v0; // rax
  int v1; // edx
  __int64 v2; // rcx
  __int64 v3; // rdi
  int v4; // esi
  __int64 v5; // r8
  __int64 v6; // r9
  __int64 *v7; // rbx
  __int64 result; // rax
  __int64 *v9; // rcx
  __int64 v10; // r15
  __int64 **v11; // rax
  __int64 v12; // r9
  __int64 *v13; // [rsp+0h] [rbp-30h] BYREF
  __int64 *v14; // [rsp+8h] [rbp-28h]
  __int64 v15; // [rsp+10h] [rbp-20h]

  v15 = qword_FFFFFFFF83B5C310;
  v13 = nullptr;
  v14 = (__int64 *)&v13;
  mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF836A0CB8, 0, 0);
  if ( qword_FFFFFFFF81CDDC30 != 0 )
  {
    *v14 = qword_FFFFFFFF81CDDC30;
    *(_QWORD *)(qword_FFFFFFFF81CDDC30 + 8) = v14;
    v0 = off_FFFFFFFF81CDDC38;
    qword_FFFFFFFF81CDDC30 = 0;
    off_FFFFFFFF81CDDC38 = &qword_FFFFFFFF81CDDC30;
    v14 = v0;
  }
  mtx_unlock_flags_internal(&qword_FFFFFFFF836A0CB8, 0, 0);
  v7 = v13;
  if ( v13 != nullptr )
  {
    do
    {
      v10 = *v7;
      if ( *v7 != 0 )
      {
        if ( *(__int64 **)(v10 + 8) != v7 )
        {
          dump_write_crash_context_and_walk(v3, v4, v1, v2, v5, v6);
          dbg_claim_dump_and_store_ctx_arg5(
            (__int64)&loc_FFFFFFFF805886B9,
            (__int64)v7,
            *v7,
            *(_QWORD *)(*v7 + 8),
            (__int64)v7);
          tailq_bad_link_panic_fmt(
            87,
            (__int64)"Bad link in \"ushm_reg_link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p",
            (__int64)v7,
            *v7,
            *(_QWORD *)(*v7 + 8),
            (__int64)v7,
            (char)v13);
        }
        v11 = (__int64 **)v7[1];
        if ( *v11 != v7 )
        {
LABEL_13:
          dump_write_crash_context_and_walk(v3, v4, v1, v2, v5, v6);
          dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF8058867F, (__int64)v7, v7[1], *(_QWORD *)v7[1]);
          tailq_bad_link_panic_fmt(
            91,
            (__int64)"Bad link in \"ushm_reg_link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
            (__int64)v7,
            v7[1],
            *(_QWORD *)v7[1],
            v12,
            (char)v13);
        }
        *(_QWORD *)(v10 + 8) = v11;
      }
      else
      {
        if ( *(__int64 **)v7[1] != v7 )
          goto LABEL_13;
        v14 = (__int64 *)v7[1];
      }
      v9 = (__int64 *)v7[1];
      *v9 = *v7;
      uidinfo_umtxcnt_reserve(*(_QWORD *)(v7[8] + 40), 0xFFFFFFFF, 0, (__int64)v9, v5, v6);
      apic_release_resource_refcount(v7[8]);
      shm_range_lock_release(v7[9]);
      uma_magazine_free_bucket_canary_check(qword_FFFFFFFF836DCCD0, (unsigned __int64)v7, 0);
      v7 = (__int64 *)v10;
    }
    while ( v10 != 0 );
  }
  result = qword_FFFFFFFF83B5C310;
  if ( qword_FFFFFFFF83B5C310 != v15 )
    cpumode_stack_overflow_panic(v3);
  return result;
}


//########## 0xffffffff805bd3c0 aio_obj_cancel_split_entries ##########
// direct callees w/ cred-ish names:
void __fastcall aio_obj_cancel_split_entries(unsigned __int64 a1, int a2, __int64 a3, __int64 a4, int a5, int a6)
{
  __int64 v6; // rcx
  unsigned __int64 v7; // rbx
  __int64 v8; // r14
  __int64 v9; // r15
  int v10; // esi
  __int64 v11; // r13
  unsigned int *v12; // r12
  unsigned int v13; // eax
  unsigned int v14; // r13d
  __int64 v15; // r14
  int v16; // ebx
  int v17; // esi
  __int64 v18; // rdi
  __int64 v19; // rax
  __int64 v20; // rbx
  int v21; // r14d
  int v22; // r12d
  unsigned __int64 v23; // rdi
  __int64 v24; // r14
  _QWORD *v25; // r12
  unsigned int *v26; // r15
  unsigned __int64 v27; // rdi
  __int16 v28; // ax
  __int64 v29; // rdx
  int v30; // ecx
  int v31; // r8d
  int v32; // r9d
  __int64 v33; // rax
  __int64 v34; // rcx
  unsigned int v35; // eax
  unsigned int v36; // r15d
  __int64 v37; // rcx
  unsigned __int64 v38; // r13
  __int64 v39; // rax
  __int64 v40; // rcx
  __int64 v41; // rax
  __int64 v42; // rcx
  unsigned int v43; // eax
  unsigned int v44; // r13d
  __int64 v45; // r9
  __int64 v47; // [rsp+10h] [rbp-40h]
  __int64 v48; // [rsp+18h] [rbp-38h]
  unsigned __int64 v49; // [rsp+18h] [rbp-38h]
  int v50; // [rsp+20h] [rbp-30h]
  unsigned int *v51; // [rsp+20h] [rbp-30h]
  int v52; // [rsp+20h] [rbp-30h]
  unsigned int *v53; // [rsp+20h] [rbp-30h]

  if ( a2 != 352 )
    return;
  v6 = *(__int16 *)(a1 + 8);
  v7 = a1;
  v48 = v6;
  if ( v6 <= 0 )
    return;
  v8 = *(_QWORD *)(a1 + 32);
  v9 = 0;
  v47 = v8;
  do
  {
    v11 = *(_QWORD *)(*(_QWORD *)(v7 + 48) + 8 * v9);
    if ( v11 != 0 )
    {
      if ( (_WORD)v48 == 1 )
      {
        v12 = *(unsigned int **)(v11 + 32);
        v13 = *v12;
        if ( *v12 != 0 )
        {
          v14 = 0;
          v51 = v12;
          do
          {
            v6 = *(_QWORD *)(v7 + 48);
            a3 = (int)v14;
            v18 = *(_QWORD *)(v6 + 8LL * (int)v14);
            if ( v18 != 0 )
            {
              v17 = *(_DWORD *)(v7 + 12);
              a3 = *(unsigned int *)(v18 + 56);
              if ( (_DWORD)a3 != 1 )
              {
                if ( (_DWORD)a3 != 2 )
                  goto LABEL_13;
                v19 = *(_QWORD *)(v18 + 40);
                if ( v19 != 0 )
                {
                  if ( *(_BYTE *)(v19 + 72) != 0 )
                  {
                    *(_BYTE *)(v19 + 72) = 0;
                  }
                  else
                  {
                    v20 = *(_QWORD *)(v6 + 8LL * (int)v14);
                    v21 = v17;
                    free_large_block(*(_QWORD *)(v18 + 40), (__int64)&qword_FFFFFFFF81CF5F40);
                    LODWORD(a3) = 2;
                    v17 = v21;
                    v18 = v20;
                    v12 = v51;
                    v8 = v47;
                    v7 = a1;
                  }
                  *(_QWORD *)(v18 + 40) = 0;
                }
                else
                {
                  v15 = *(_QWORD *)(v6 + 8LL * (int)v14);
                  v16 = *(_DWORD *)(v7 + 12);
                  j_kprintf_va_log_hdmi_entry(
                    (unsigned int)"[0]%s() line=%d Warning !! Not splitted entry found !!\n",
                    (unsigned int)"aior_cancel_entry",
                    5512,
                    v6,
                    a5,
                    a6);
                  LODWORD(a3) = 2;
                  v17 = v16;
                  v18 = v15;
                  v12 = v51;
                  v7 = a1;
                  v8 = v47;
                }
              }
              nlist_remove_entry_locked(v18, v17, a3, v8);
              v13 = *v12;
            }
LABEL_13:
            ++v14;
          }
          while ( v14 < v13 );
        }
      }
      else
      {
        v10 = *(_DWORD *)(v7 + 12);
        v22 = *(_DWORD *)(v11 + 56);
        if ( v22 == 1 )
          goto LABEL_5;
        if ( v22 == 2 )
        {
          v23 = *(_QWORD *)(v11 + 40);
          if ( v23 != 0 )
          {
            if ( *(_BYTE *)(v23 + 72) != 0 )
            {
              *(_BYTE *)(v23 + 72) = 0;
            }
            else
            {
              v52 = *(_DWORD *)(v7 + 12);
              free_large_block(v23, (__int64)&qword_FFFFFFFF81CF5F40);
              v10 = v52;
            }
            *(_QWORD *)(v11 + 40) = 0;
          }
          else
          {
            v50 = *(_DWORD *)(v7 + 12);
            j_kprintf_va_log_hdmi_entry(
              (unsigned int)"[0]%s() line=%d Warning !! Not splitted entry found !!\n",
              (unsigned int)"aior_cancel_entry",
              5512,
              v6,
              a5,
              a6);
            v10 = v50;
          }
LABEL_5:
          nlist_remove_entry_locked(v11, v10, v22, v8);
        }
      }
    }
    ++v9;
  }
  while ( v9 != v48 );
  v24 = 0;
  while ( 1 )
  {
    v25 = *(_QWORD **)(*(_QWORD *)(v7 + 48) + 8 * v24);
    if ( v25 != nullptr )
      break;
LABEL_32:
    if ( v48 == ++v24 )
      return;
  }
  v26 = (unsigned int *)v25[4];
  v27 = v25[5];
  if ( v27 != 0 )
  {
    if ( *(_BYTE *)(v27 + 72) != 0 )
      *(_BYTE *)(v27 + 72) = 0;
    else
      free_large_block(v27, (__int64)&qword_FFFFFFFF81CF5F40);
    v25[5] = 0;
  }
  v28 = *(_WORD *)(v7 + 10);
  if ( v28 != 1 )
  {
    *(_WORD *)(v7 + 10) = v28 - 1;
    dce_md_wrap_object_release((__int64)(v26 + 8));
    if ( v25[5] != 0 )
      j_kprintf_va_log_hdmi_entry(
        (unsigned int)"[0]%s() line=%d Warning !! split info is here\n",
        (unsigned int)"free_queue_entry",
        2872,
        v30,
        v31,
        v32);
    v33 = v25[8];
    if ( v33 != 0 )
    {
      v34 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)(v33 + 40), 0xFFFFFFFF);
      if ( (_DWORD)v34 == 1 )
        fdesc_release_last_ref(v25[8], __readgsqword(0), v29, v34);
      v25[8] = 0;
    }
    free_large_block((unsigned __int64)v25, (__int64)&qword_FFFFFFFF81CF5DF0);
    *(_QWORD *)(*(_QWORD *)(v7 + 48) + 8 * v24) = 0;
    goto LABEL_32;
  }
  v53 = v26;
  v49 = v25[3];
  if ( *(_WORD *)(v7 + 8) == 1 )
  {
    v35 = *v26;
    if ( *v26 != 0 )
    {
      v36 = 0;
      do
      {
        v37 = *(_QWORD *)(v7 + 48);
        v38 = *(_QWORD *)(v37 + 8LL * (int)v36);
        if ( v38 != 0 )
        {
          if ( *(_QWORD *)(v38 + 40) != 0 )
            j_kprintf_va_log_hdmi_entry(
              (unsigned int)"[0]%s() line=%d Warning !! split info is here\n",
              (unsigned int)"free_queue_entry",
              2872,
              v37,
              a5,
              a6);
          v39 = *(_QWORD *)(v38 + 64);
          if ( v39 != 0 )
          {
            v40 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)(v39 + 40), 0xFFFFFFFF);
            if ( (_DWORD)v40 == 1 )
              fdesc_release_last_ref(*(_QWORD *)(v38 + 64), __readgsqword(0), a3, v40);
            *(_QWORD *)(v38 + 64) = 0;
          }
          free_large_block(v38, (__int64)&qword_FFFFFFFF81CF5DF0);
          *(_QWORD *)(*(_QWORD *)(v7 + 48) + 8LL * (int)v36) = 0;
          v35 = *v53;
        }
        ++v36;
      }
      while ( v36 < v35 );
    }
  }
  else
  {
    v41 = v25[8];
    if ( v41 != 0 )
    {
      v42 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)(v41 + 40), 0xFFFFFFFF);
      if ( (_DWORD)v42 == 1 )
        fdesc_release_last_ref(v25[8], __readgsqword(0), a3, v42);
      v25[8] = 0;
    }
    free_large_block((unsigned __int64)v25, (__int64)&qword_FFFFFFFF81CF5DF0);
  }
  apic_release_resource_refcount(*(_QWORD *)(v49 + 16));
  free_large_block(v49, (__int64)&qword_FFFFFFFF81CF5ED0);
  *(_QWORD *)(*(_QWORD *)(v7 + 48) + 8 * v24) = 0;
  v43 = *v53;
  if ( *v53 >= 2 )
  {
    v44 = 0;
    do
    {
      v45 = *(_QWORD *)(*(_QWORD *)(v7 + 48) + 8LL * (int)v44);
      if ( v45 != 0 )
      {
        j_kprintf_va_log_hdmi_entry(
          (unsigned int)"[0]%s() line=%d [%d] aio_obj->queue_ent[%d]=%p\n",
          (unsigned int)"aioobj_free_req",
          5619,
          v44,
          v44,
          v45);
        v43 = *v53;
      }
      ++v44;
    }
    while ( v44 < v43 );
  }
  dce_md_wrap_object_release((__int64)(v53 + 8));
  free_large_block(*(_QWORD *)(v7 + 24), (__int64)&qword_FFFFFFFF81CF5E60);
  free_large_block(*(_QWORD *)(v7 + 40), (__int64)&qword_FFFFFFFF81CF5D80);
  free_large_block(*(_QWORD *)(v7 + 48), (__int64)&qword_FFFFFFFF81CF5F40);
  free_large_block(v7, (__int64)&qword_FFFFFFFF81CF5F40);
}


//########## 0xffffffff806670e0 sce_kernel_delete_flip_queue ##########
// direct callees w/ cred-ish names:
int __fastcall sce_kernel_delete_flip_queue(_QWORD *a1, _DWORD *a2)
{
  __int64 v3; // rdi
  __int64 v5; // rdi
  __int64 v6; // rcx
  int v7; // eax

  v3 = a1[26];
  if ( v3 != 0 )
  {
    apic_release_resource_refcount(v3);
    a1[26] = 0;
  }
  v5 = a1[27];
  if ( v5 != 0 )
  {
    apic_release_resource_refcount(v5);
    a1[27] = 0;
  }
  _lockmgr_args((_DWORD)a1 + 112, 0x100000, 0, 0, 0, 0, 0, 0);
  mtx_lock_sleep_try_then_sleep(qword_FFFFFFFF8375B858, 0, 0);
  v6 = qword_FFFFFFFF8375B808;
  a1[28] = qword_FFFFFFFF8375B808;
  if ( v6 != 0 )
    *(_QWORD *)(v6 + 232) = a1 + 28;
  else
    qword_FFFFFFFF8375B810 = (__int64)(a1 + 28);
  qword_FFFFFFFF8375B808 = (__int64)a1;
  a1[29] = &qword_FFFFFFFF8375B808;
  if ( dword_FFFFFFFF8375B880 != 0 )
  {
    dword_FFFFFFFF8375B880 = 0;
    sx_xlock_sig_or_panic((__int64)&dword_FFFFFFFF8375B880);
  }
  if ( a2 != nullptr )
  {
    v7 = (*a2)++;
    if ( v7 == 0 )
      sx_xlock_sig_or_panic((__int64)a2);
  }
  return mtx_unlock_flags_internal(qword_FFFFFFFF8375B858, 0, 0);
}


//########## 0xffffffff8066b990 vm_object_bd_list_remove ##########
// direct callees w/ cred-ish names:
__int64 __fastcall vm_object_bd_list_remove(unsigned __int64 a1)
{
  _QWORD *v2; // rdx
  __int64 v3; // rcx
  __int64 v4; // rdi
  int v5; // esi
  __int64 v6; // r8
  __int64 v7; // r9
  __int64 v8; // rax
  _QWORD *v9; // r14
  _QWORD **v10; // rcx
  int v11; // edx
  _QWORD *v12; // rcx
  __int64 v13; // rdi
  int v14; // esi
  __int64 v15; // r8
  __int64 v16; // r9
  __int64 v17; // rax
  __int64 v18; // rcx
  _QWORD *v19; // rax
  __int64 v20; // rsi
  __int64 v22; // r9
  __int64 *v23; // rcx
  const char *v24; // rsi
  int v25; // edi
  __int64 v26; // rcx
  const char *v27; // rsi
  int v28; // edi
  __int64 v29; // r8
  char v30; // [rsp+0h] [rbp-10h]

  if ( *(_BYTE *)(a1 + 337) != 0 )
  {
    if ( *(_BYTE *)(a1 + 336) != 0 )
      goto LABEL_18;
    goto LABEL_11;
  }
  mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF8375E090, 0, 0);
  v8 = *(_QWORD *)(a1 + 48);
  v9 = (_QWORD *)(a1 + 48);
  if ( v8 != 0 )
  {
    if ( *(_QWORD **)(v8 + 56) != v9 )
    {
      dump_write_crash_context_and_walk(v4, v5, (int)v2, v3, v6, v7);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF8066BB4C,
        a1,
        *(_QWORD *)(a1 + 48),
        *(_QWORD *)(*(_QWORD *)(a1 + 48) + 56LL),
        a1 + 48);
      v26 = *(_QWORD *)(a1 + 48);
      v27 = "Bad link in \"bd_object_list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p";
      v28 = 51;
      v29 = *(_QWORD *)(v26 + 56);
      goto LABEL_26;
    }
    v2 = *(_QWORD **)(a1 + 56);
    if ( *v2 == a1 )
    {
      v10 = (_QWORD **)(a1 + 56);
      *(_QWORD *)(v8 + 56) = v2;
      goto LABEL_10;
    }
LABEL_21:
    dump_write_crash_context_and_walk(v4, v5, (int)v2, v3, v6, v7);
    dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF8066BAE5, a1, *(_QWORD *)(a1 + 56), **(_QWORD **)(a1 + 56));
    v23 = *(__int64 **)(a1 + 56);
    v24 = "Bad link in \"bd_object_list\", elm != prev->next, elm=%p prev=%p prev->next=%p";
    v25 = 55;
    goto LABEL_23;
  }
  if ( **(_QWORD **)(a1 + 56) != a1 )
    goto LABEL_21;
  v10 = (_QWORD **)(a1 + 56);
  qword_FFFFFFFF8375E070 = *(_QWORD *)(a1 + 56);
LABEL_10:
  **v10 = *v9;
  mtx_unlock_flags_internal(&qword_FFFFFFFF8375E090, 0, 0);
  if ( *(_BYTE *)(a1 + 336) != 0 )
    goto LABEL_18;
LABEL_11:
  mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF8375E0B8, 0, 0);
  v17 = *(_QWORD *)(a1 + 64);
  if ( v17 == 0 )
  {
    v19 = *(_QWORD **)(a1 + 72);
    if ( *v19 == a1 )
    {
      v18 = 0;
      goto LABEL_17;
    }
    goto LABEL_22;
  }
  v9 = (_QWORD *)(a1 + 64);
  if ( *(_QWORD *)(v17 + 72) != a1 + 64 )
  {
    dump_write_crash_context_and_walk(v13, v14, v11, (__int64)v12, v15, v16);
    dbg_claim_dump_and_store_ctx_arg5(
      (__int64)&loc_FFFFFFFF8066BB81,
      a1,
      *(_QWORD *)(a1 + 64),
      *(_QWORD *)(*(_QWORD *)(a1 + 64) + 72LL),
      a1 + 64);
    v26 = *(_QWORD *)(a1 + 64);
    v27 = "Bad link in \"cnt0_object_list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p";
    v28 = 59;
    v29 = *(_QWORD *)(v26 + 72);
LABEL_26:
    tailq_bad_link_panic_fmt(v28, (__int64)v27, a1, v26, v29, (__int64)v9, v30);
  }
  v12 = *(_QWORD **)(a1 + 72);
  if ( *v12 != a1 )
  {
LABEL_22:
    dump_write_crash_context_and_walk(v13, v14, v11, (__int64)v12, v15, v16);
    dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF8066BB12, a1, *(_QWORD *)(a1 + 72), **(_QWORD **)(a1 + 72));
    v23 = *(__int64 **)(a1 + 72);
    v24 = "Bad link in \"cnt0_object_list\", elm != prev->next, elm=%p elm->prev=%p *elm->prev=%p";
    v25 = 63;
LABEL_23:
    tailq_bad_link_panic_fmt(v25, (__int64)v24, a1, (__int64)v23, *v23, v22, v30);
  }
  *(_QWORD *)(v17 + 72) = v12;
  v18 = *(_QWORD *)(a1 + 64);
  v19 = *(_QWORD **)(a1 + 72);
LABEL_17:
  *v19 = v18;
  mtx_unlock_flags_internal(&qword_FFFFFFFF8375E0B8, 0, 0);
LABEL_18:
  v20 = *(_QWORD *)(a1 + 416);
  if ( v20 != 0 )
  {
    swap_release_bytes(*(_QWORD *)(a1 + 424), v20);
    *(_QWORD *)(a1 + 424) = 0;
    apic_release_resource_refcount(*(_QWORD *)(a1 + 416));
    *(_QWORD *)(a1 + 416) = 0;
  }
  return uma_magazine_free_bucket_canary_check(qword_FFFFFFFF8375E0C0, a1, 0);
}


//########## 0xffffffff807105f0 so_release_sockbuf_resources ##########
// direct callees w/ cred-ish names:
__int64 __fastcall so_release_sockbuf_resources(unsigned __int64 a1)
{
  __int64 v2; // rdi
  __int64 result; // rax
  _QWORD v4[4]; // [rsp+8h] [rbp-48h] BYREF
  __int64 v5; // [rsp+28h] [rbp-28h]

  v5 = qword_FFFFFFFF83B5C310;
  mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF837B0AF0, 0, 0);
  *(_QWORD *)(a1 + 816) = ++qword_FFFFFFFF837B0AC8;
  --dword_FFFFFFFF837B0AD4;
  mtx_unlock_flags_internal(&qword_FFFFFFFF837B0AF0, 0, 0);
  if ( *(_DWORD *)(a1 + 340) != 0 )
    chgsbsize(*(_QWORD *)(*(_QWORD *)(a1 + 792) + 32LL), a1 + 340, 0, 0x7FFFFFFFFFFFFFFFLL);
  if ( *(_DWORD *)(a1 + 668) != 0 )
    chgsbsize(*(_QWORD *)(*(_QWORD *)(a1 + 792) + 32LL), a1 + 668, 0, 0x7FFFFFFFFFFFFFFFLL);
  if ( *(_QWORD *)(a1 + 832) != 0 )
    ucred_ipc_or_kthread_reset_ioctl(a1, nullptr);
  v4[0] = a1;
  memset(&v4[1], 0, 24);
  if ( qword_FFFFFFFF837B0AC0 != 0 && *(int *)(qword_FFFFFFFF837B0AC0 + 100) > 0 )
    hhook_call_chain_dispatch(qword_FFFFFFFF837B0AC0, (__int64)v4, a1 + 840);
  apic_release_resource_refcount(*(_QWORD *)(a1 + 792));
  osd_method_destroy_all(a1 + 840);
  j_camera_sx_init_state_ready(a1 + 576);
  j_camera_sx_init_state_ready(a1 + 248);
  mtx_destroy_lock_object((_QWORD *)(a1 + 568));
  mtx_destroy_lock_object((_QWORD *)(a1 + 240));
  uma_magazine_free_bucket_canary_check(qword_FFFFFFFF837B0AF8, a1, 0);
  result = qword_FFFFFFFF83B5C310;
  if ( qword_FFFFFFFF83B5C310 != v5 )
    cpumode_stack_overflow_panic(v2);
  return result;
}


//########## 0xffffffff80740360 create_init ##########
// direct callees w/ cred-ish names:
__int64 __fastcall create_init(__int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  __int64 v6; // rdx
  __int64 v7; // rcx
  __int64 v8; // r8
  __int64 v9; // r9
  unsigned int child; // eax
  int v11; // edx
  __int64 v12; // rcx
  __int64 v13; // rdi
  int v14; // esi
  __int64 v15; // r8
  __int64 v16; // r9
  __int64 v17; // r14
  __int64 v18; // r8
  __int64 v19; // r9
  __int64 v20; // rdx
  int v21; // r8d
  int v22; // r9d
  __int64 v23; // rax
  __int64 v24; // rcx
  __int64 v25; // r15
  __int64 v26; // r14
  unsigned __int64 v27; // rcx
  __int64 v28; // r8
  __int64 v29; // r9
  __int64 v30; // rdi
  __int64 result; // rax
  unsigned int v32; // ebx
  int v33; // edx
  __int64 v34; // rcx
  int v35; // r8d
  int v36; // r9d
  __int64 v37; // rcx
  __int64 v38; // r8
  __int64 v39; // r9
  char v40; // [rsp+0h] [rbp-60h]
  char v41; // [rsp+0h] [rbp-60h]
  char v42[16]; // [rsp+8h] [rbp-58h] BYREF
  __int64 *v43; // [rsp+18h] [rbp-48h]
  __int64 v44; // [rsp+38h] [rbp-28h]

  v44 = qword_FFFFFFFF83B5C310;
  kmem_bzero_small_buf(v42, 0x30u, a3, a4, a5, a6, v40);
  *(_DWORD *)v42 = 131092;
  v43 = &qword_FFFFFFFF837C8750;
  child = proc_fork_create_child((__int64)&qword_FFFFFFFF837C8880, (__int64)v42, v6, v7, v8, v9);
  if ( child != 0 )
  {
    v32 = child;
    dump_write_crash_context_and_walk(v13, v14, v11, v12, v15, v16);
    dump_enter_cpu_save_msr_state_ex((__int64)&loc_FFFFFFFF8074053F, (int)v32, v33, v34, v35, v36);
    tailq_bad_link_panic_fmt(25, (__int64)"cannot fork init: %d\n", v32, v37, v38, v39, v41);
  }
  v17 = apic_alloc_resource_table();
  sx_xlock((__int64)qword_FFFFFFFF837C9E60, 0, 0, 0, v18, v19);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(qword_FFFFFFFF837C8750 + 328), 0, 0);
  *(_DWORD *)(qword_FFFFFFFF837C8750 + 176) |= 0x10000200u;
  *(_DWORD *)(qword_FFFFFFFF837C8750 + 968) |= 4u;
  v23 = qword_FFFFFFFF837C8750;
  v24 = *(_QWORD *)(qword_FFFFFFFF837C8750 + 264);
  qword_FFFFFFFF837C9028 = v24;
  if ( v24 != 0 )
  {
    *(_QWORD *)(v24 + 280) = &qword_FFFFFFFF837C9028;
    v23 = qword_FFFFFFFF837C8750;
  }
  *(_QWORD *)(v23 + 264) = &qword_FFFFFFFF837C8F18;
  qword_FFFFFFFF837C9030 = qword_FFFFFFFF837C8750 + 264;
  v25 = *(_QWORD *)(qword_FFFFFFFF837C8750 + 64);
  cr_copy_from_bsd_cred(v17, v25, v20, qword_FFFFFFFF837C8750 + 264, v21, v22);
  sdma_reset_descriptor_block_alt(v17);
  proc_set_cred(qword_FFFFFFFF837C8750, v17);
  v26 = *(_QWORD *)(qword_FFFFFFFF837C8750 + 16);
  apic_release_resource_refcount(*(_QWORD *)(v26 + 320));
  *(_QWORD *)(v26 + 320) = crhold(*(_QWORD *)(qword_FFFFFFFF837C8750 + 64));
  mtx_unlock_flags_internal((volatile signed __int64 *)(qword_FFFFFFFF837C8750 + 328), 0, 0);
  sx_xunlock((__int64)qword_FFFFFFFF837C9E60, 0, 0, v27, v28, v29);
  apic_release_resource_refcount(v25);
  cpu_fork_kthread_handler(*(_QWORD *)(qword_FFFFFFFF837C8750 + 16), j_init_main_shutdown_setup, 0);
  mtx_init_lock_object(&qword_FFFFFFFF837C8838, (__int64)"ready_initp_mtx", 0, 0);
  cv_init(qword_FFFFFFFF837C8840, "ready_initp_cv");
  byte_FFFFFFFF837C8850 = 0;
  result = qword_FFFFFFFF83B5C310;
  if ( qword_FFFFFFFF83B5C310 != v44 )
    cpumode_stack_overflow_panic(v30);
  return result;
}


//########## 0xffffffff80743c10 vm_map_kstack_alloc_remove_on_fail ##########
// direct callees w/ cred-ish names:
__int64 __fastcall vm_map_kstack_alloc_remove_on_fail(
        __int64 a1,
        unsigned __int64 a2,
        int a3,
        __int64 a4,
        __int64 a5,
        __int64 a6)
{
  unsigned __int64 v6; // rbx
  unsigned int v7; // r13d
  __int64 v9; // r14
  volatile signed __int64 *v10; // r12
  int v11; // eax
  __int64 v12; // rbx
  __int64 v13; // rcx
  unsigned __int64 i; // rbx
  unsigned __int8 v15; // cl
  bool v16; // dl
  int v19; // edx
  __int64 v20; // rcx
  int v21; // r8d
  int v22; // r9d
  __int64 v23; // rcx
  __int64 v24; // r8
  __int64 v25; // r9
  char v26; // [rsp+0h] [rbp-50h]
  unsigned __int64 v27; // [rsp+18h] [rbp-38h]
  unsigned __int64 v28; // [rsp+18h] [rbp-38h]
  __int64 v29; // [rsp+20h] [rbp-30h]

  v27 = a2 + 0x3FFF;
  v6 = (a2 + 0x3FFF) & 0xFFFFFFFFFFFFC000LL;
  if ( v6 < a2 )
  {
    dump_write_crash_context_and_walk(a1, a2, a3, a4, a5, a6);
    dump_enter_cpu_save_msr_state_ex((__int64)&loc_FFFFFFFF80743E31, a2, v19, v20, v21, v22);
    tailq_bad_link_panic_fmt(19, (__int64)"invalid size %#lx", a2, v23, v24, v25, v26);
  }
  v7 = *(_DWORD *)(a1 + 1472);
  if ( (unsigned int)vm_resource_reserve(v7, 1, v6) != 0 )
    return 0;
  v10 = (volatile signed __int64 *)(a1 + 328);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 328), 0, 0);
  v11 = *(_DWORD *)(a1 + 176);
  if ( (v11 & 0x2000) != 0 )
  {
    v9 = 0;
    mtx_unlock_flags_internal((volatile signed __int64 *)(a1 + 328), 0, 0);
    vm_resource_release(v7, 1, v6);
  }
  else
  {
    ++*(_DWORD *)(a1 + 856);
    v29 = v6;
    if ( (v11 & 0x10000000) == 0 )
      vm_proc_faultin_check(a1);
    v12 = crhold(*(_QWORD *)(a1 + 64));
    mtx_unlock_flags_internal((volatile signed __int64 *)(a1 + 328), 0, 0);
    v9 = bdev_strategy_dispatch_sw_ext(1, 0, v29, 3, 0, v12, v7, *(_DWORD *)(a1 + 1488));
    apic_release_resource_refcount(v12);
    if ( v9 != 0 )
    {
      rw_wlock_hard((volatile signed __int64 *)(v9 + 24), 0, 0);
      v28 = v27 >> 14;
      if ( v28 != 0 )
      {
        for ( i = 0; i != v28; ++i )
        {
          while ( vm_page_alloc_container_pindex(v9, i, (((_DWORD)v29 - (_DWORD)i) << 16) | 0x260u) == 0 )
          {
            rw_wunlock_cookie((volatile signed __int64 *)(v9 + 24), 0, 0, v13);
            vm_wait_domain_alloc_wait(v7);
            rw_wlock_hard((volatile signed __int64 *)(v9 + 24), 0, 0);
          }
        }
      }
      rw_wunlock_cookie((volatile signed __int64 *)(v9 + 24), 0, 0, v13);
      v10 = (volatile signed __int64 *)(a1 + 328);
    }
    else
    {
      vm_resource_release(v7, 1, v29);
    }
    mtx_lock_sleep_try_then_sleep(v10, 0, 0);
    v15 = *(_BYTE *)(a1 + 177) >> 5;
    v16 = (*(_DWORD *)(a1 + 856))-- == 1;
    if ( (v15 & v16) == 1 )
      sx_xlock_sig_or_panic(a1 + 856);
    mtx_unlock_flags_internal(v10, 0, 0);
  }
  return v9;
}


//########## 0xffffffff807e7670 vfs_mount_destroy ##########
// direct callees w/ cred-ish names:
__int64 __fastcall vfs_mount_destroy(unsigned __int64 a1)
{
  char v1; // al
  volatile signed __int64 *v2; // r14
  int v4; // edx
  __int64 v5; // rdi
  int v6; // esi
  __int64 v7; // r8
  __int64 v8; // r9
  __int64 v9; // rcx
  int v10; // eax
  __int64 v11; // r15
  _QWORD **v12; // r14
  int v14; // edx
  __int64 v15; // rcx
  int v16; // esi
  int v17; // r8d
  int v18; // r9d
  __int64 v19; // rdx
  __int64 v20; // rcx
  __int64 v21; // r8
  __int64 v22; // r9
  const char *v23; // rsi
  int v24; // edi
  int v25; // edx
  __int64 v26; // rcx
  int v27; // esi
  int v28; // r8d
  int v29; // r9d
  int v30; // edx
  __int64 v31; // rdi
  int v32; // esi
  int v33; // edx
  __int64 v34; // rcx
  int v35; // esi
  int v36; // r8d
  int v37; // r9d
  int v38; // edx
  __int64 v39; // rcx
  int v40; // esi
  int v41; // r8d
  int v42; // r9d
  int v43; // edx
  __int64 v44; // rcx
  int v45; // esi
  int v46; // r8d
  int v47; // r9d
  int v48; // edx
  __int64 v49; // rcx
  int v50; // esi
  int v51; // r8d
  int v52; // r9d
  char v53; // [rsp+0h] [rbp-20h]

  v53 = v1;
  v2 = (volatile signed __int64 *)(a1 + 24);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 24), 0, 0);
  v9 = *(unsigned int *)(a1 + 144);
  v10 = *(_DWORD *)(a1 + 144) | 0x20;
  *(_DWORD *)(a1 + 144) = v10;
  if ( (v9 & 0x2000000) != 0 )
  {
    *(_DWORD *)(a1 + 144) = v10 & 0xFDFFFFFF;
    sx_xlock_sig_or_panic(a1);
  }
  while ( *(_DWORD *)(a1 + 88) != 0 )
    sleepq_wait_timeout_sbt(a1, a1, 80, (__int64)"mntref", 0, 0, 0x100u);
  if ( *(_DWORD *)(a1 + 140) != 0 )
  {
    dump_write_crash_context_and_walk(v5, v6, v4, v9, v7, v8);
    dump_enter_cpu_save_msr_state((__int64)&loc_FFFFFFFF807E77B8, v16, v14, v15, v17, v18);
    v23 = "vfs_mount_destroy: nonzero writeopcount";
    v24 = 11;
    goto LABEL_23;
  }
  if ( *(_DWORD *)(a1 + 712) != 0 )
  {
    dump_write_crash_context_and_walk(v5, v6, v4, v9, v7, v8);
    dump_enter_cpu_save_msr_state((__int64)&loc_FFFFFFFF807E77DA, v27, v25, v26, v28, v29);
    v23 = "vfs_mount_destroy: nonzero secondary_writes";
    v24 = 15;
    goto LABEL_23;
  }
  _InterlockedSub((volatile signed __int32 *)(*(_QWORD *)(a1 + 64) + 36LL), 1u);
  v11 = *(_QWORD *)(a1 + 96);
  if ( v11 != 0 )
  {
    do
    {
      vnode_debug_print((char *)v11, (__int64)"%s\n", (__int64)&dword_FFFFFFFF814E7C14, v9, v7, v8, v53);
      v11 = *(_QWORD *)(v11 + 32);
    }
    while ( v11 != 0 );
    dump_write_crash_context_and_walk(v31, v32, v30, v9, v7, v8);
    dump_enter_cpu_save_msr_state((__int64)&loc_FFFFFFFF807E7829, v35, v33, v34, v36, v37);
    v23 = "unmount: dangling vnode";
    v24 = 19;
LABEL_23:
    tailq_bad_link_panic_fmt(v24, (__int64)v23, v19, v20, v21, v22, v53);
  }
  if ( *(_DWORD *)(a1 + 112) != 0 )
  {
    dump_write_crash_context_and_walk(v5, v6, v4, v9, v7, v8);
    dump_enter_cpu_save_msr_state((__int64)&loc_FFFFFFFF807E7848, v40, v38, v39, v41, v42);
    v23 = "vfs_mount_destroy: nonzero nvnodelistsize";
    v24 = 23;
    goto LABEL_23;
  }
  if ( *(_DWORD *)(a1 + 136) != 0 )
  {
    dump_write_crash_context_and_walk(v5, v6, v4, v9, v7, v8);
    dump_enter_cpu_save_msr_state((__int64)&loc_FFFFFFFF807E7867, v45, v43, v44, v46, v47);
    v23 = "vfs_mount_destroy: nonzero activevnodelistsize";
    v24 = 27;
    goto LABEL_23;
  }
  if ( *(_DWORD *)(a1 + 708) != 0 )
  {
    dump_write_crash_context_and_walk(v5, v6, v4, v9, v7, v8);
    dump_enter_cpu_save_msr_state((__int64)&loc_FFFFFFFF807E7886, v50, v48, v49, v51, v52);
    v23 = "vfs_mount_destroy: nonzero lock refcount";
    v24 = 31;
    goto LABEL_23;
  }
  mtx_unlock_flags_internal(v2, 0, 0);
  v12 = *(_QWORD ***)(a1 + 160);
  if ( v12 != nullptr )
  {
    while ( *v12 != nullptr )
      tailq_remove_link_checked((__int64)v12, *v12);
    free_large_block((unsigned __int64)v12, (__int64)&qword_FFFFFFFF81D28F50);
  }
  apic_release_resource_refcount(*(_QWORD *)(a1 + 656));
  return uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83906A00, a1, 0);
}


//########## 0xffffffff807f64b0 md_destroy_dev ##########
// direct callees w/ cred-ish names:
__int64 __fastcall md_destroy_dev(unsigned int *a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  __int64 v8; // rax
  unsigned __int64 v9; // rcx
  __int64 v10; // r8
  __int64 v11; // r9
  __int64 v12; // rdi
  int v13; // edx
  unsigned int **v14; // rcx
  __int64 v15; // rsi
  __int64 v16; // r8
  __int64 v17; // r9
  __int64 v18; // rdi
  __int64 v19; // rax
  __int64 v20; // rdx
  __int64 v21; // rdi
  __int64 v22; // rdi
  __int64 v23; // rsi
  __int64 v24; // rdi
  __int64 v25; // rax
  unsigned int *v26; // rcx
  unsigned int **v27; // rax
  __int64 v28; // rdi
  __int64 result; // rax
  __int64 v30; // r9
  char v31; // [rsp+0h] [rbp-50h]
  _QWORD v32[2]; // [rsp+8h] [rbp-48h] BYREF
  int v33; // [rsp+18h] [rbp-38h]
  __int64 v34; // [rsp+20h] [rbp-30h]

  v34 = qword_FFFFFFFF83B5C310;
  v8 = *((_QWORD *)a1 + 24);
  if ( v8 != 0 )
  {
    *(_QWORD *)(v8 + 160) = 0;
    sx_xlock((__int64)qword_FFFFFFFF8373B368, 0, 0, 0, a5, a6);
    g_wither_geom(*((_QWORD *)a1 + 24), 6);
    sx_xunlock((__int64)qword_FFFFFFFF8373B368, 0, 0, v9, v10, v11);
    *((_QWORD *)a1 + 24) = 0;
    *((_QWORD *)a1 + 25) = 0;
  }
  v12 = *((_QWORD *)a1 + 27);
  if ( v12 != 0 )
  {
    devstat_remove_entry(v12);
    *((_QWORD *)a1 + 27) = 0;
  }
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)a1 + 10, 0, 0);
  *((_BYTE *)a1 + 162) |= 1u;
  sx_xlock_sig_or_panic((__int64)a1);
  while ( (*((_BYTE *)a1 + 162) & 2) == 0 )
    sleepq_wait_timeout_sbt(
      *((_QWORD *)a1 + 23),
      (__int64)(a1 + 14),
      76,
      (__int64)"mddestroy",
      qword_FFFFFFFF83B603D0 * (dword_FFFFFFFF83B60440 / 10),
      0,
      0x100u);
  mtx_unlock_flags_internal((volatile signed __int64 *)a1 + 10, 0, 0);
  mtx_destroy_lock_object((_QWORD *)a1 + 14);
  mtx_destroy_lock_object((_QWORD *)a1 + 10);
  v18 = *((_QWORD *)a1 + 32);
  if ( v18 != 0 )
  {
    vfs_vnode_ops_dispatch(v18, 0x80400u, (__int64)"W:/Build/J04018345/sys/freebsd/sys/dev/md/md.c", 1473);
    *(_DWORD *)(*((_QWORD *)a1 + 32) + 456LL) &= ~0x800u;
    v19 = *((_QWORD *)a1 + 32);
    v32[0] = &off_FFFFFFFF81D1D448;
    v32[1] = v19;
    v33 = 0;
    evf_dispatch_event_slot34(*(_QWORD **)(v19 + 8), (__int64)v32, v20, (__int64)&off_FFFFFFFF81D1D448);
    vfs_vnops_io_open_fault(*((_QWORD *)a1 + 32), 2 * ((a1[40] & 8) == 0) + 1, *((_QWORD *)a1 + 161), a2);
  }
  v21 = *((_QWORD *)a1 + 161);
  if ( v21 != 0 )
    apic_release_resource_refcount(v21);
  v22 = *((_QWORD *)a1 + 162);
  if ( v22 != 0 )
    vm_object_shadow_chain_collapse(v22, v15);
  v23 = *((_QWORD *)a1 + 28);
  if ( v23 != 0 )
    md_pgtbl_free_tree((__int64)a1, v23);
  v24 = *((_QWORD *)a1 + 29);
  if ( v24 != 0 )
    umem_cache_drain_locked(v24);
  v25 = *((_QWORD *)a1 + 1);
  if ( v25 != 0 )
  {
    if ( *(unsigned int **)(v25 + 16) != a1 + 2 )
    {
      dump_write_crash_context_and_walk(v24, v23, v13, (__int64)v14, v16, v17);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF807F6783,
        (__int64)a1,
        *((_QWORD *)a1 + 1),
        *(_QWORD *)(*((_QWORD *)a1 + 1) + 16LL),
        (__int64)(a1 + 2));
      tailq_bad_link_panic_fmt(
        11,
        (__int64)"Bad link in \"list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p",
        (__int64)a1,
        *((_QWORD *)a1 + 1),
        *(_QWORD *)(*((_QWORD *)a1 + 1) + 16LL),
        (__int64)(a1 + 2),
        v31);
    }
    v14 = *((unsigned int ***)a1 + 2);
    if ( *v14 == a1 )
    {
      *(_QWORD *)(v25 + 16) = v14;
      v26 = *((unsigned int **)a1 + 1);
      v27 = *((unsigned int ***)a1 + 2);
      goto LABEL_23;
    }
LABEL_25:
    dump_write_crash_context_and_walk(v24, v23, v13, (__int64)v14, v16, v17);
    dbg_claim_dump_and_store_ctx_arg4(
      (__int64)&loc_FFFFFFFF807F6742,
      (__int64)a1,
      *((_QWORD *)a1 + 2),
      **((_QWORD **)a1 + 2));
    tailq_bad_link_panic_fmt(
      15,
      (__int64)"Bad link in \"list\", elm != prev->next, elm=%p elm->prev=%p *elm->prev=%p",
      (__int64)a1,
      *((_QWORD *)a1 + 2),
      **((_QWORD **)a1 + 2),
      v30,
      v31);
  }
  v27 = *((unsigned int ***)a1 + 2);
  if ( *v27 != a1 )
    goto LABEL_25;
  v26 = nullptr;
LABEL_23:
  *v27 = v26;
  unr_hdr_free_run_wrapper((_QWORD *)qword_FFFFFFFF83908760, *a1);
  free_large_block((unsigned __int64)a1, (__int64)&qword_FFFFFFFF81D29700);
  result = qword_FFFFFFFF83B5C310;
  if ( qword_FFFFFFFF83B5C310 != v34 )
    cpumode_stack_overflow_panic(v28);
  return result;
}


//########## 0xffffffff807f6ee0 md_backing_vnode_reset ##########
// direct callees w/ cred-ish names:
__int64 __fastcall md_backing_vnode_reset(__int64 a1, __int64 a2)
{
  __int64 v4; // rdi
  __int64 v5; // rdi
  unsigned __int64 v6; // r15
  __int64 v7; // rdx
  __int64 v8; // rcx
  __int64 v9; // r8
  __int64 v10; // r9
  __int64 v11; // rax
  __int64 v12; // rax
  __int64 v13; // rcx
  unsigned int v14; // r12d
  __int64 v15; // rax
  __int64 v16; // rdx
  char v18; // [rsp+0h] [rbp-A0h]
  _QWORD v19[2]; // [rsp+8h] [rbp-98h] BYREF
  _QWORD *v20; // [rsp+18h] [rbp-88h] BYREF
  int v21; // [rsp+20h] [rbp-80h]
  __int64 v22; // [rsp+28h] [rbp-78h]
  __int64 v23; // [rsp+30h] [rbp-70h]
  __int64 v24; // [rsp+38h] [rbp-68h]
  char **v25; // [rsp+48h] [rbp-58h] BYREF
  __int64 v26; // [rsp+50h] [rbp-50h]
  _QWORD *v27; // [rsp+58h] [rbp-48h]
  int v28; // [rsp+60h] [rbp-40h]
  __int64 v29; // [rsp+68h] [rbp-38h]
  __int64 v30; // [rsp+70h] [rbp-30h]

  v30 = qword_FFFFFFFF83B5C310;
  v4 = *(_QWORD *)(a1 + 1288);
  if ( v4 != 0 )
    apic_release_resource_refcount(v4);
  *(_QWORD *)(a1 + 1288) = crhold(a2);
  if ( *(_QWORD *)(a1 + 256) != 0 )
  {
    v6 = malloc(*(unsigned int *)(a1 + 144), (__int64)&qword_FFFFFFFF82E3CB40, 2u);
    kmem_bzero_small_buf((char *)&v20, 0x30u, v7, v8, v9, v10, v18);
    v19[0] = v6;
    v11 = *(unsigned int *)(a1 + 144);
    v20 = v19;
    v21 = 1;
    v22 = 0;
    v24 = 1;
    v19[1] = v11;
    v23 = v11;
    vfs_vnode_ops_dispatch(
      *(_QWORD *)(a1 + 256),
      0x80400u,
      (__int64)"W:/Build/J04018345/sys/freebsd/sys/dev/md/md.c",
      1361);
    v12 = *(_QWORD *)(a1 + 256);
    v13 = *(_QWORD *)(a1 + 1288);
    v25 = &off_FFFFFFFF81D1B878;
    v26 = v12;
    v27 = &v20;
    v28 = 0;
    v29 = v13;
    v14 = vfs_dispatch_hook_slot15(*(_QWORD **)(v12 + 8), (__int64)&v25, (__int64)&off_FFFFFFFF81D1B878, v13);
    v15 = *(_QWORD *)(a1 + 256);
    v25 = &off_FFFFFFFF81D1D448;
    v26 = v15;
    LODWORD(v27) = 0;
    evf_dispatch_event_slot34(*(_QWORD **)(v15 + 8), (__int64)&v25, v16, (__int64)&off_FFFFFFFF81D1D448);
    free_large_block(v6, (__int64)&qword_FFFFFFFF82E3CB40);
  }
  else
  {
    v14 = 0;
  }
  if ( qword_FFFFFFFF83B5C310 != v30 )
    cpumode_stack_overflow_panic(v5);
  return v14;
}


//########## 0xffffffff808ef1c0 kern_execve_image_activate ##########
// direct callees w/ cred-ish names:
__int64 __fastcall kern_execve_image_activate(__int64 a1, __int64 a2)
{
  __int64 v4; // rdi
  unsigned int v5; // r15d
  __int64 v6; // rdx
  __int64 v7; // rcx
  __int64 v8; // r8
  __int64 v9; // r9
  __int64 v10; // rbx
  int v11; // r13d
  __int64 v12; // rax
  char *v13; // rbx
  unsigned __int64 v14; // r14
  unsigned __int64 v15; // r15
  __int64 v16; // rdx
  _BYTE *v17; // rax
  __int64 v18; // rcx
  __int64 v19; // r8
  __int64 v20; // r9
  char *v21; // r15
  __int64 v22; // r8
  __int64 v23; // r9
  char **v24; // rcx
  __int64 v25; // r14
  __int64 v26; // rcx
  __int64 v27; // r8
  __int64 v28; // r9
  unsigned __int64 v29; // r14
  char *v30; // r13
  char *v31; // r12
  unsigned __int64 v32; // rbx
  __int64 v33; // r8
  __int64 v34; // r9
  unsigned int v35; // eax
  int qword; // eax
  __int64 v37; // r12
  __int64 v38; // rcx
  __int64 v39; // r8
  __int64 v40; // r9
  unsigned __int64 v41; // r14
  char *v42; // r13
  char *v43; // rbx
  unsigned __int64 v44; // r12
  __int64 v45; // r8
  __int64 v46; // r9
  int v47; // eax
  __int64 v48; // r14
  __int64 v49; // rbx
  int v50; // r14d
  int v51; // eax
  int v52; // r8d
  int v53; // r9d
  unsigned __int64 v55; // rbx
  __int64 v56; // r12
  unsigned __int64 v57; // r15
  __int64 v58; // rdx
  __int64 v59; // rcx
  __int64 v60; // r8
  __int64 v61; // r9
  __int64 v62; // rdx
  __int64 v63; // r8
  __int64 v64; // r9
  __int64 v65; // rax
  __int64 list_entry_locked; // rax
  __int64 v67; // rdx
  __int64 v68; // rcx
  __int64 v69; // rsi
  __int64 v70; // r9
  __int64 v71; // r14
  int v72; // eax
  __int64 *v73; // r12
  __int64 v74; // rdx
  __int64 v75; // rcx
  int (__fastcall *v76)(__int64, __int64); // rbx
  __int64 v77; // r13
  __int64 v78; // r12
  volatile signed __int64 *v79; // rbx
  _BYTE *v80; // r8
  __int64 v81; // rdi
  _QWORD *v82; // rbx
  __int64 v83; // rcx
  unsigned __int64 v84; // r12
  __int64 v85; // rdx
  unsigned __int64 v86; // rbx
  unsigned __int64 v87; // r14
  unsigned int v88; // ebx
  _QWORD *v89; // rax
  __int64 v90; // r15
  unsigned __int64 v91; // r14
  __int64 v92; // rax
  int v93; // eax
  __int64 v94; // rdx
  __int64 v95; // rcx
  __int64 v96; // rsi
  __int64 v97; // rax
  __int64 v98; // r9
  __int64 v99; // rax
  unsigned __int64 v100; // rax
  __int64 v101; // rdi
  unsigned __int64 v102; // rax
  __int64 v103; // rdx
  __int64 v104; // rbx
  __int64 v105; // r13
  int v106; // eax
  char **v107; // rax
  __int64 v108; // rdx
  __int64 v109; // r14
  __int64 (__fastcall *v110)(); // rbx
  unsigned int v111; // r14d
  unsigned __int64 v112; // r15
  unsigned __int64 v113; // rax
  __int64 adjacent; // rax
  __int64 v115; // rbx
  __int64 j; // r14
  __int64 v117; // rcx
  char **v118; // rax
  unsigned __int64 v119; // rcx
  unsigned __int64 v120; // rdx
  unsigned __int64 v121; // rdx
  __int64 v122; // r8
  __int64 v123; // r9
  _BOOL4 v124; // eax
  unsigned __int64 v125; // rax
  __int64 v126; // rax
  bool v127; // zf
  unsigned __int64 v128; // rax
  unsigned __int64 v129; // rax
  __int64 v130; // rax
  __int64 (__fastcall *v131)(_QWORD); // r14
  int v132; // eax
  int v133; // r15d
  __int64 (__fastcall **v134)(_QWORD); // rax
  __int64 (__fastcall *v135)(_QWORD); // rbx
  __int64 v136; // rax
  __int64 v137; // rcx
  __int64 v138; // rdi
  unsigned __int64 v139; // rax
  __int64 v140; // rdx
  __int64 v141; // rbx
  unsigned __int64 v142; // rax
  __int64 v143; // rdx
  __int64 v144; // rcx
  __int64 v145; // rsi
  __int64 v146; // rdi
  unsigned __int64 v147; // rax
  __int64 v148; // rbx
  unsigned __int64 v149; // rdi
  __int64 v150; // rax
  __int64 v151; // rdi
  __int64 v152; // rdx
  __int64 v153; // rcx
  __int64 v154; // rdi
  __int64 v155; // rdi
  int v156; // ecx
  int v157; // r8d
  int v158; // r9d
  int v159; // eax
  __int64 v160; // rcx
  __int64 v161; // rbx
  __int64 v162; // r14
  unsigned __int64 v163; // rax
  __int64 v164; // rdx
  __int64 v165; // rcx
  __int64 v166; // r8
  __int64 v167; // r9
  __int64 v168; // rsi
  const char *v169; // rdx
  _QWORD *v170; // r13
  __int64 v171; // rax
  __int64 v172; // rcx
  __int64 v173; // r8
  __int64 v174; // r9
  int v175; // ecx
  int v176; // r8d
  int v177; // r9d
  __int64 v178; // rax
  __int64 v179; // rcx
  __int64 v180; // r8
  __int64 v181; // r9
  int v182; // ecx
  int v183; // r8d
  int v184; // r9d
  __int64 (__fastcall *v185)(); // rbx
  unsigned __int64 v186; // rax
  __int64 v187; // rdx
  __int64 v188; // rcx
  __int64 (__fastcall *v189)(__int64, __int64, int, int, int, int); // rbx
  __int64 v190; // rdi
  unsigned __int64 v191; // rbx
  int v192; // r8d
  int v193; // r9d
  __int64 v194; // rdi
  __int64 v195; // rsi
  __int64 v196; // r14
  char *v197; // rbx
  __int64 v198; // rcx
  __int64 v199; // r8
  __int64 v200; // r9
  int v201; // r8d
  int v202; // r9d
  _BOOL4 v203; // eax
  __int64 v204; // rcx
  __int64 v205; // rdx
  __int64 v206; // rcx
  __int64 v207; // r8
  __int64 v208; // r9
  int v209; // r8d
  int v210; // r9d
  __int64 v211; // rdx
  __int64 v212; // rcx
  __int64 v213; // rsi
  __int64 v214; // rdx
  unsigned int v215; // eax
  char *v216; // rdi
  unsigned __int64 v217; // rdx
  int v218; // ecx
  int v219; // edx
  __int64 v220; // rdi
  unsigned __int64 v221; // rax
  __int64 v222; // rdx
  int v223; // eax
  __int64 v224; // rdi
  __int64 v225; // rsi
  __int64 v226; // rdx
  __int64 v227; // rax
  void (__fastcall *v228)(__int64); // rbx
  volatile signed __int32 *v229; // rax
  __int64 v230; // rdx
  int v231; // ecx
  int v232; // r8d
  int v233; // r9d
  unsigned __int64 v234; // rax
  __int64 v235; // rax
  __int64 v236; // r14
  int v237; // eax
  __int64 *v238; // r12
  __int64 v239; // rdx
  __int64 v240; // rcx
  int (__fastcall *v241)(__int64, __int64); // rbx
  __int64 v242; // rdx
  __int64 v243; // rcx
  __int64 (__fastcall *v244)(__int64, _BYTE *, int); // rbx
  int v245; // edx
  int v246; // ecx
  int v247; // r8d
  int v248; // r9d
  const char *v249; // rsi
  __int64 v250; // rcx
  const char *v251; // rdx
  __int64 v252; // rax
  __int64 v253; // r14
  int v254; // eax
  __int64 *v255; // r15
  __int64 v256; // rdx
  __int64 v257; // rcx
  void (*v258)(); // rbx
  int v259; // ebx
  int v260; // r14d
  unsigned int v261; // eax
  int v262; // r9d
  int v263; // r13d
  int v264; // r15d
  int v265; // r14d
  __int64 v266; // rdi
  void (__fastcall *v267)(__int64, _QWORD, _QWORD, _QWORD, _QWORD, _QWORD); // rbx
  void (__fastcall *v268)(__int64, _BYTE *, _QWORD, _QWORD, _QWORD, _QWORD); // rbx
  void (__fastcall *v269)(__int64, _BYTE *, _QWORD, _QWORD, _QWORD, _QWORD); // rbx
  int v270; // edx
  __int64 v271; // [rsp+0h] [rbp-310h]
  char v272; // [rsp+0h] [rbp-310h]
  char v273; // [rsp+0h] [rbp-310h]
  char v274; // [rsp+0h] [rbp-310h]
  char v275; // [rsp+0h] [rbp-310h]
  char v276; // [rsp+0h] [rbp-310h]
  char v277; // [rsp+0h] [rbp-310h]
  char v278; // [rsp+0h] [rbp-310h]
  int v279; // [rsp+8h] [rbp-308h]
  __int64 *v280; // [rsp+10h] [rbp-300h]
  __int64 v281; // [rsp+18h] [rbp-2F8h]
  __int64 v282; // [rsp+20h] [rbp-2F0h]
  _QWORD *v283; // [rsp+28h] [rbp-2E8h]
  int v284; // [rsp+28h] [rbp-2E8h]
  char *v285; // [rsp+30h] [rbp-2E0h]
  __int64 v286; // [rsp+38h] [rbp-2D8h]
  volatile signed __int64 *v287; // [rsp+40h] [rbp-2D0h]
  char *v288; // [rsp+48h] [rbp-2C8h]
  volatile signed __int32 *v289; // [rsp+48h] [rbp-2C8h]
  __int64 v290; // [rsp+50h] [rbp-2C0h]
  int v291; // [rsp+50h] [rbp-2C0h]
  char *v292; // [rsp+58h] [rbp-2B8h]
  volatile signed __int64 *v293; // [rsp+58h] [rbp-2B8h]
  int v294; // [rsp+58h] [rbp-2B8h]
  __int64 v295; // [rsp+60h] [rbp-2B0h]
  unsigned __int64 v296; // [rsp+68h] [rbp-2A8h]
  __int64 v297; // [rsp+68h] [rbp-2A8h]
  __int64 v298; // [rsp+70h] [rbp-2A0h]
  int v299; // [rsp+7Ch] [rbp-294h] BYREF
  _BYTE *v300; // [rsp+80h] [rbp-290h] BYREF
  char *v301; // [rsp+88h] [rbp-288h]
  char *v302; // [rsp+90h] [rbp-280h]
  char *v303; // [rsp+98h] [rbp-278h]
  _BYTE *v304; // [rsp+A0h] [rbp-270h]
  unsigned __int64 v305; // [rsp+A8h] [rbp-268h]
  int v306; // [rsp+B0h] [rbp-260h]
  int v307; // [rsp+B4h] [rbp-25Ch]
  int v308; // [rsp+B8h] [rbp-258h]
  unsigned int v309; // [rsp+BCh] [rbp-254h]
  _QWORD *v310; // [rsp+C0h] [rbp-250h]
  unsigned __int64 i; // [rsp+C8h] [rbp-248h] BYREF
  __int64 v312; // [rsp+D0h] [rbp-240h]
  __int64 v313; // [rsp+D8h] [rbp-238h]
  char *v314; // [rsp+E0h] [rbp-230h] BYREF
  unsigned int v315; // [rsp+E8h] [rbp-228h]
  unsigned int v316; // [rsp+ECh] [rbp-224h]
  int unloadable_segments; // [rsp+18Ch] [rbp-184h] BYREF
  int v318; // [rsp+190h] [rbp-180h] BYREF
  int v319; // [rsp+194h] [rbp-17Ch] BYREF
  __int64 v320; // [rsp+198h] [rbp-178h] BYREF
  _QWORD v321[12]; // [rsp+1A8h] [rbp-168h] BYREF
  unsigned __int64 v322; // [rsp+208h] [rbp-108h]
  __int64 v323; // [rsp+260h] [rbp-B0h]
  __int64 v324; // [rsp+268h] [rbp-A8h]
  _QWORD v325[4]; // [rsp+290h] [rbp-80h] BYREF
  char **v326; // [rsp+2B0h] [rbp-60h] BYREF
  unsigned __int64 v327; // [rsp+2B8h] [rbp-58h]
  _QWORD *v328; // [rsp+2C0h] [rbp-50h]
  __int64 v329; // [rsp+2C8h] [rbp-48h]
  unsigned __int64 v330; // [rsp+2D0h] [rbp-40h]
  __int64 v331; // [rsp+2D8h] [rbp-38h]
  __int64 v332; // [rsp+2E0h] [rbp-30h]

  v332 = qword_FFFFFFFF83B5C310;
  v5 = 1;
  if ( !ctx_flag_test_bit62(*(_QWORD *)(a1 + 320)) )
    goto LABEL_47;
  if ( (unsigned int)app_mgr_get_app_category(*(_QWORD *)(a1 + 8), &v299) == 0 )
  {
    v7 = (unsigned int)~v299;
    if ( (~(_WORD)v299 & 0xF000) == 0 || v299 == 0 || v299 == 0x10000 || v299 == 66304 )
      goto LABEL_47;
  }
  v10 = *(_QWORD *)(a1 + 8);
  v295 = a1;
  if ( *(char *)(v10 + 176) < 0 )
  {
    mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v10 + 328), 0, 0);
    v11 = thread_suspend_check_sched_mode(v10, 2u);
    mtx_unlock_flags_internal((volatile signed __int64 *)(v10 + 328), 0, 0);
    v5 = -1;
    if ( v11 != 0 )
      goto LABEL_47;
  }
  v12 = *(_QWORD *)(v10 + 512);
  v13 = *(char **)a2;
  v14 = *(_QWORD *)(a2 + 8);
  v15 = *(_QWORD *)(a2 + 16);
  kmem_bzero_small_buf((char *)&v300, 0x48u, v6, v7, v8, v9, v12);
  if ( v14 == 0 )
  {
    v25 = v295;
    v5 = 14;
    goto LABEL_39;
  }
  v17 = (_BYTE *)vm_map_alloc_reserved_range(qword_FFFFFFFF837A0AA8, 263168, v16);
  v300 = v17;
  if ( v17 == nullptr )
  {
    v25 = v295;
    v5 = 12;
    goto LABEL_39;
  }
  v296 = v15;
  if ( v13 != nullptr )
  {
    v304 = v17;
    v21 = v17;
    sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyinstr", 0, v18, v19, v20);
    v5 = copyinstr_user(v13, v21, 0x400u, &v326, v22, v23, v271);
    if ( v5 != 0 )
      goto LABEL_33;
    v17 = v300;
    v24 = v326;
  }
  else
  {
    v24 = nullptr;
    v326 = nullptr;
  }
  v301 = (char *)v24 + (_QWORD)v17;
  v303 = (char *)v24 + (_QWORD)v17;
  v306 = 0x40000;
  v5 = 14;
  if ( (unsigned int)uaccess_user_load_qword(v14, v321) == -1 )
    goto LABEL_33;
  v29 = v14 + 8;
  while ( 1 )
  {
    v30 = (char *)v321[0];
    if ( v321[0] == 0 )
      break;
    v31 = v303;
    v32 = v306;
    sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyinstr", 0, v26, v27, v28);
    v35 = copyinstr_user(v30, v31, v32, &v326, v33, v34, v271);
    if ( v35 != 0 )
    {
LABEL_31:
      v5 = 7;
      if ( v35 != 63 )
        v5 = v35;
      goto LABEL_33;
    }
    v306 -= (int)v326;
    v303 = &v303[(_QWORD)v326];
    ++v307;
    qword = uaccess_user_load_qword(v29, v321);
    v29 += 8LL;
    if ( qword == -1 )
      goto LABEL_33;
  }
  v37 = v295;
  v302 = v303;
  if ( v296 == 0 )
    goto LABEL_49;
  if ( (unsigned int)uaccess_user_load_qword(v296, &v314) == -1 )
  {
LABEL_33:
    if ( v300 != nullptr )
    {
      vm_map_unmap_range_locked(qword_FFFFFFFF837A0AA8, (__int64)v300, 263168);
      v300 = nullptr;
    }
    v25 = v295;
    if ( v305 != 0 )
    {
      free_large_block(v305, (__int64)&qword_FFFFFFFF82E3CB40);
      v305 = 0;
    }
    if ( v310 != nullptr )
      mp4t_fdl_release_handles(v310);
    goto LABEL_39;
  }
  v41 = v296 + 8;
  while ( 1 )
  {
    v42 = v314;
    if ( v314 == nullptr )
      break;
    v43 = v303;
    v44 = v306;
    sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyinstr", 0, v38, v39, v40);
    v35 = copyinstr_user(v42, v43, v44, &v326, v45, v46, v271);
    if ( v35 != 0 )
      goto LABEL_31;
    v306 -= (int)v326;
    v303 = &v303[(_QWORD)v326];
    ++v308;
    v47 = uaccess_user_load_qword(v41, &v314);
    v37 = v295;
    v41 += 8LL;
    if ( v47 == -1 )
      goto LABEL_33;
  }
LABEL_49:
  v55 = __readgsqword(0);
  if ( (*(_BYTE *)(v55 + 239) & 1) != 0 )
  {
    audit_record_set_text_copy(v301, v307, (_DWORD)v302 - (_DWORD)v301);
    if ( (*(_BYTE *)(v55 + 239) & 1) != 0 )
      icc_indicator_set_pending_state(v302, v308, (_DWORD)v303 - (_DWORD)v302);
  }
  v56 = *(_QWORD *)(v37 + 8);
  v313 = 0;
  v312 = 0;
  v279 = timecounter_ticks_to_usec(__rdtsc());
  v57 = malloc(0x218u, (__int64)&qword_FFFFFFFF8243AB30, 2u);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v56 + 328), 0, 0);
  *(_BYTE *)(v56 + 179) |= 4u;
  v287 = (volatile signed __int64 *)(v56 + 328);
  mtx_unlock_flags_internal((volatile signed __int64 *)(v56 + 328), 0, 0);
  kmem_bzero_small_buf((char *)v57, 0x218u, v58, v59, v60, v61, v271);
  *(_QWORD *)v57 = v56;
  *(_QWORD *)(v57 + 32) = &v314;
  *(_QWORD *)(v57 + 104) = &v300;
  v288 = (char *)(v57 + 200);
  kmem_bzero_small_buf((char *)(v57 + 200), 0x88u, v62, (__int64)&v300, v63, v64, v272);
  v65 = *(_QWORD *)(v56 + 64);
  unloadable_segments = 0;
  v286 = v65;
  list_entry_locked = eventhandler_find_list_entry_locked((__int64)"process_exec_pre");
  v297 = v57;
  v298 = v56;
  if ( list_entry_locked != 0 )
  {
    v71 = list_entry_locked;
    v72 = *(_DWORD *)(list_entry_locked + 12);
    *(_DWORD *)(v71 + 12) = v72 + 1;
    v73 = *(__int64 **)(v71 + 64);
    if ( v73 != nullptr )
    {
      do
      {
        if ( *((_DWORD *)v73 + 4) != -1 )
        {
          mtx_unlock_flags_internal((volatile signed __int64 *)(v71 + 40), 0, 0);
          v76 = (int (__fastcall *)(__int64, __int64))v73[5];
          if ( __ROR8__((char *)j_dbg_thread_set_flag_and_wakeup - (char *)v76, 3) > 0x42u )
            cfi_check_fail_report((__int64)qword_FFFFFFFF8243B060, v73[5], v74, v75);
          ((void (__fastcall *)(__int64, unsigned __int64, int *))v76)(v73[3], v57, &unloadable_segments);
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v71 + 40), 0, 0);
        }
        v73 = (__int64 *)*v73;
      }
      while ( v73 != nullptr );
      v72 = *(_DWORD *)(v71 + 12) - 1;
    }
    *(_DWORD *)(v71 + 12) = v72;
    if ( v72 == 0 )
      eventhandler_drain_dead_entries(v71);
    v77 = 0;
    mtx_unlock_flags_internal((volatile signed __int64 *)(v71 + 40), 0, 0);
    v78 = v298;
    if ( unloadable_segments != 0 )
    {
      v79 = v287;
      v290 = 0;
      v292 = nullptr;
      v289 = nullptr;
      v281 = 0;
      goto LABEL_197;
    }
  }
  v80 = v304;
  if ( v304 != nullptr )
    sched_ctx_init((__int64)v321, 0, 69208132, 1, (__int64)v304, 4294967196LL, 0, nullptr, v295);
  v81 = qword_FFFFFFFF8243AA58;
  if ( qword_FFFFFFFF8243AA58 != 0 )
  {
    v268 = (void (__fastcall *)(__int64, _BYTE *, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
    if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
    {
      cfi_check_fail_report((__int64)qword_FFFFFFFF8243B080, (__int64)off_FFFFFFFF81CDC3E8, v67, v68);
      v81 = qword_FFFFFFFF8243AA58;
    }
    v268(v81, v304, 0, 0, 0, 0);
  }
  v82 = v321;
  v77 = 0;
  v281 = 0;
  v283 = (_QWORD *)(v57 + 120);
  v83 = v57 + 136;
  v280 = (__int64 *)(v57 + 136);
  if ( v304 == nullptr )
    goto LABEL_71;
LABEL_69:
  v84 = (unsigned __int64)v82;
  unloadable_segments = smi_cl45_transfer((__int64)v82, v69, v67, v83, (__int64)v80, v70);
  if ( unloadable_segments != 0 )
  {
LABEL_175:
    v79 = v287;
    v78 = v298;
    v290 = 0;
    v292 = nullptr;
    v289 = nullptr;
LABEL_197:
    mtx_lock_sleep_try_then_sleep(v79, 0, 0);
    *(_BYTE *)(v78 + 179) &= ~4u;
    mtx_unlock_flags_internal(v79, 0, 0);
    v154 = qword_FFFFFFFF8243AAB8;
    if ( qword_FFFFFFFF8243AAB8 != 0 )
    {
      v267 = (void (__fastcall *)(__int64, _QWORD, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
      if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
      {
        cfi_check_fail_report((__int64)qword_FFFFFFFF8243B1C0, (__int64)off_FFFFFFFF81CDC3E8, v152, v153);
        v154 = qword_FFFFFFFF8243AAB8;
      }
      v267(v154, unloadable_segments, 0, 0, 0, 0);
      v25 = v295;
      v57 = v297;
    }
    else
    {
      v25 = v295;
    }
    goto LABEL_199;
  }
  v86 = v322;
  for ( i = v322; ; v86 = i )
  {
    *(_QWORD *)(v57 + 16) = v86;
    v90 = *(_QWORD *)(v57 + 32);
    v91 = __readgsqword(0);
    v92 = *(_QWORD *)(v91 + 320);
    v326 = &off_FFFFFFFF81D1B3F8;
    v327 = v86;
    v328 = (_QWORD *)v90;
    v329 = v92;
    v93 = vfs_dispatch_hook_slot12_invoke(*(_QWORD **)(v86 + 8), (__int64)&v326, v85, (__int64)&off_FFFFFFFF81D1B3F8);
    if ( v93 != 0 )
      goto LABEL_178;
    v95 = *(_QWORD *)(v86 + 24);
    v93 = 13;
    if ( (*(_BYTE *)(v95 + 152) & 4) != 0 || (*(_BYTE *)(v90 + 4) & 0x49) == 0 || *(_DWORD *)v90 != 1 )
      goto LABEL_178;
    if ( *(_QWORD *)(v90 + 32) == 0 )
    {
      v93 = 8;
LABEL_178:
      unloadable_segments = v93;
LABEL_179:
      v25 = v295;
      v57 = v297;
      v78 = v298;
LABEL_180:
      v77 = 0;
      goto LABEL_181;
    }
    v97 = *(_QWORD *)(v91 + 320);
    v326 = &off_FFFFFFFF81D1B0F8;
    v327 = v86;
    LODWORD(v328) = 64;
    v329 = v97;
    v330 = v91;
    v93 = vfs_dispatch_hook_slot10_invoke(*(_QWORD **)(v86 + 8), (__int64)&v326, v94, (__int64)&off_FFFFFFFF81D1B0F8);
    if ( v93 != 0 )
      goto LABEL_178;
    v326 = &off_FFFFFFFF81D20448;
    v327 = v86;
    v328 = v325;
    v93 = vfs_dispatch_slot67_op(*(_QWORD **)(v86 + 8), (__int64)&v326, v94, v95);
    if ( v93 != 0 )
      goto LABEL_178;
    if ( LODWORD(v325[0]) != 0 )
    {
      ufs_sysctl_format_and_copyout_buf(
        0,
        0,
        (__int64)"ERROR: ELF ETXTBSY pid=%d writecount=%d\n",
        *(unsigned int *)(*(_QWORD *)(v91 + 8) + 188LL),
        LODWORD(v325[0]),
        v98,
        v271);
      v93 = 26;
      goto LABEL_178;
    }
    v99 = *(_QWORD *)(v91 + 320);
    v326 = &off_FFFFFFFF81D1AE78;
    v327 = v86;
    LODWORD(v328) = 1;
    v329 = v99;
    v330 = v91;
    v331 = 0;
    v93 = vfs_dispatch_hook_slot8_invoke(*(_QWORD **)(v86 + 8), (__int64)&v326, v94, (__int64)&off_FFFFFFFF81D1AE78);
    if ( v93 != 0 )
      goto LABEL_178;
    v57 = v297;
    unloadable_segments = 0;
    *(_BYTE *)(v297 + 58) = 1;
    v100 = *(_QWORD *)(v297 + 16);
    v101 = *(_QWORD *)(v100 + 248);
    *(_QWORD *)(v297 + 24) = v101;
    if ( v101 != 0 )
    {
      vm_object_wire_unlock(v101);
      v100 = *(_QWORD *)(v297 + 16);
    }
    v326 = &off_FFFFFFFF81D1FFC8;
    v327 = v100;
    v291 = vfs_dispatch_slot64_op(*(_QWORD **)(v100 + 8), (__int64)&v326, v94, (__int64)&off_FFFFFFFF81D1FFC8);
    v102 = *(_QWORD *)(v297 + 16);
    v326 = &off_FFFFFFFF81D20148;
    v327 = v102;
    vfs_dispatch_slot65_op(*(_QWORD **)(v102 + 8), (__int64)&v326, v103, (__int64)&off_FFFFFFFF81D20148);
    v104 = *(_QWORD *)(v297 + 80);
    if ( v104 != 0 )
    {
      *(_QWORD *)(v297 + 80) = 0;
      mtx_lock_sleep_try_then_sleep(
        (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*(_DWORD *)(v104 + 48) >> 15) & 0x3FC0)),
        0,
        0);
      vm_page_wire_dec_and_release(v104);
      mtx_unlock_flags_internal(
        (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*(_DWORD *)(v104 + 48) >> 15) & 0x3FC0)),
        0,
        0);
    }
    v105 = *(_QWORD *)(*(_QWORD *)(v297 + 16) + 248LL);
    if ( v105 == 0 )
    {
      v25 = v295;
      v78 = v298;
      v159 = 13;
      goto LABEL_233;
    }
    v293 = (volatile signed __int64 *)(v105 + 24);
    rw_wlock_hard((volatile signed __int64 *)(v105 + 24), 0, 0);
    v106 = *(_DWORD *)(v105 + 160);
    if ( (v106 & 0x1000) == 0 )
    {
      *(_WORD *)(v105 + 158) = 0;
      *(_DWORD *)(v105 + 160) = v106 | 0x1000;
    }
    v107 = (char **)vm_page_grab(v105, 0, 0);
    v326 = v107;
    if ( *((_DWORD *)v107 + 27) != -1 )
      break;
LABEL_113:
    if ( _InterlockedCompareExchange((volatile signed __int32 *)v326 + 23, 1, 2) != 2 )
      vm_page_unbusy_and_free((__int64)v326);
    mtx_lock_sleep_try_then_sleep(
      (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*((_DWORD *)v326 + 12) >> 15) & 0x3FC0)),
      0,
      0);
    vm_page_wire_inc((__int64)v326);
    vm_page_enqueue_free_pending((__int64)v326);
    mtx_unlock_flags_internal(
      (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*((_DWORD *)v326 + 12) >> 15) & 0x3FC0)),
      0,
      0);
    rw_wunlock_cookie(v293, 0, 0, v117);
    v118 = v326;
    v25 = v295;
    v119 = (unsigned __int64)(unsigned int)dword_FFFFFFFF83D89294 << 39;
    v120 = (unsigned __int64)(unsigned int)dword_FFFFFFFF83D89298 << 30;
    *(_QWORD *)(v57 + 80) = v326;
    v121 = (unsigned __int64)&v118[6][v119 | v120 | 0xFFFF800000000000LL];
    unloadable_segments = 0;
    *(_QWORD *)(v57 + 40) = v121;
    unloadable_segments = self_load_unloadable_segments(v295, (_QWORD *)v57);
    if ( unloadable_segments != 0 )
    {
      v78 = v298;
      v290 = 0;
      v292 = nullptr;
LABEL_229:
      v289 = nullptr;
      v77 = 0;
      goto LABEL_182;
    }
    *(_DWORD *)(*(_QWORD *)v57 + 1504LL) = 0;
    v124 = false;
    if ( (WORD2(v314) & 0x800) != 0 )
    {
      v94 = *(unsigned int *)(v286 + 4);
      v124 = v94 != v315;
      if ( (WORD2(v314) & 0x400) == 0 )
      {
LABEL_118:
        if ( !v124 )
          goto LABEL_127;
        goto LABEL_122;
      }
    }
    else if ( (WORD2(v314) & 0x400) == 0 )
    {
      goto LABEL_118;
    }
    v94 = **(_DWORD **)(v286 + 280) != v316;
    if ( ((unsigned int)v94 | v124) == 0 )
      goto LABEL_127;
LABEL_122:
    if ( (*(_BYTE *)(v298 + 177) & 8) == 0 )
    {
      *(_BYTE *)(v57 + 192) = 1;
      v125 = *(_QWORD *)(v57 + 16);
      v326 = &off_FFFFFFFF81D1D448;
      v327 = v125;
      LODWORD(v328) = 0;
      evf_dispatch_event_slot34(*(_QWORD **)(v125 + 8), (__int64)&v326, v94, (__int64)&off_FFFFFFFF81D1D448);
      v126 = cr_groups_duplicate_new(v286);
      v127 = (BYTE5(v314) & 8) == 0;
      *(_QWORD *)(v57 + 184) = v126;
      if ( !v127 )
      {
        v281 = uidinfo_find_or_alloc(v315);
        apic_replace_resource_cred_fast(*(_QWORD *)(v57 + 184), v281);
      }
      vfs_vnode_ops_dispatch(
        *(_QWORD *)(v57 + 16),
        0x80400u,
        (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c",
        717);
      if ( (BYTE5(v314) & 4) != 0 )
        change_egid(*(_QWORD *)(v57 + 184), v316);
      goto LABEL_130;
    }
LABEL_127:
    if ( *(_DWORD *)(v286 + 12) != *(_DWORD *)(v286 + 4) || *(_DWORD *)(v286 + 24) != **(_DWORD **)(v286 + 280) )
    {
      v128 = *(_QWORD *)(v57 + 16);
      v326 = &off_FFFFFFFF81D1D448;
      v327 = v128;
      LODWORD(v328) = 0;
      evf_dispatch_event_slot34(*(_QWORD **)(v128 + 8), (__int64)&v326, v94, (__int64)&off_FFFFFFFF81D1D448);
      *(_QWORD *)(v57 + 184) = cr_groups_duplicate_new(v286);
      vfs_vnode_ops_dispatch(
        *(_QWORD *)(v57 + 16),
        0x80400u,
        (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c",
        746);
LABEL_130:
      apic_set_resource_flags(*(_QWORD *)(v57 + 184), *(_DWORD *)(*(_QWORD *)(v57 + 184) + 4LL));
      apic_set_resource_priority(*(_QWORD *)(v57 + 184), **(_DWORD **)(*(_QWORD *)(v57 + 184) + 280LL));
    }
    if ( v304 != nullptr && *v304 == 47 )
    {
      v95 = (__int64)v283;
      *v283 = v304;
    }
    else
    {
      v129 = *(_QWORD *)(v57 + 16);
      v326 = &off_FFFFFFFF81D1D448;
      v327 = v129;
      LODWORD(v328) = 0;
      evf_dispatch_event_slot34(*(_QWORD **)(v129 + 8), (__int64)&v326, v94, (__int64)&off_FFFFFFFF81D1D448);
      if ( (unsigned int)vfs_cache_getcwd_alloc(v295, *(_QWORD *)(v57 + 16), v283, v280) != 0 )
        *v283 = v304;
      vfs_vnode_ops_dispatch(
        *(_QWORD *)(v57 + 16),
        0x80400u,
        (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c",
        765);
    }
    v130 = *(_QWORD *)v57;
    unloadable_segments = -1;
    v131 = *(__int64 (__fastcall **)(_QWORD))(*(_QWORD *)(v130 + 2568) + 88LL);
    if ( v131 != nullptr )
    {
      if ( __ROR8__(&sub_FFFFFFFF804688A8 - (_UNKNOWN *)v131, 3) > 0x703u )
        cfi_check_fail_report((__int64)qword_FFFFFFFF8243B0A0, (__int64)v131, v94, v95);
      v132 = v131(v57);
      unloadable_segments = v132;
    }
    else
    {
      v132 = -1;
    }
    v133 = 0;
    while ( v132 == -1 )
    {
      v95 = v133;
      v134 = *(__int64 (__fastcall ***)(_QWORD))(qword_FFFFFFFF83B5B760 + 8LL * v133);
      if ( v134 == nullptr )
      {
        v57 = v297;
        if ( v291 == 0 )
        {
          v147 = *(_QWORD *)(v297 + 16);
          v326 = &off_FFFFFFFF81D202C8;
          v327 = v147;
          vfs_dispatch_slot66_op(*(_QWORD **)(v147 + 8), (__int64)&v326, v94, (__int64)&off_FFFFFFFF81D202C8);
        }
        v77 = 0;
        unloadable_segments = 8;
LABEL_174:
        v25 = v295;
        v78 = v298;
        goto LABEL_181;
      }
      v135 = *v134;
      v132 = -1;
      if ( v135 != nullptr && v135 != v131 )
      {
        if ( __ROR8__(&sub_FFFFFFFF804688A8 - (_UNKNOWN *)v135, 3) > 0x703u )
          cfi_check_fail_report((__int64)qword_FFFFFFFF8243B0C0, (__int64)v135, v94, v133);
        v132 = v135(v297);
        unloadable_segments = v132;
      }
      ++v133;
    }
    if ( v132 != 0 )
      goto LABEL_179;
    v25 = v295;
    v57 = v297;
    v136 = *(_QWORD *)(v297 + 208);
    if ( (*(_BYTE *)(*(_QWORD *)(v295 + 320) + 103LL) & 0x20) != 0 )
    {
      v94 = 0x4000000000000000LL;
      v95 = v136 & 0x4000000000000000LL;
      if ( (v136 & 0x4000000000000000LL) != 0 )
      {
        v78 = v298;
        unloadable_segments = 13;
        goto LABEL_180;
      }
    }
    v137 = 0x5000000000000000LL;
    if ( (v136 & 0x5000000000000000LL) != 0 )
    {
      mtx_lock_sleep_try_then_sleep(v287, 0, 0);
      if ( (*(_BYTE *)(v298 + 1124) & 1) != 0 )
        *(_BYTE *)(v298 + 1149) = -1;
      mtx_unlock_flags_internal(v287, 0, 0);
    }
    v138 = *(_QWORD *)(v297 + 184);
    if ( v138 == 0 )
    {
      v139 = *(_QWORD *)(v297 + 16);
      v326 = &off_FFFFFFFF81D1D448;
      v327 = v139;
      LODWORD(v328) = 0;
      evf_dispatch_event_slot34(*(_QWORD **)(v139 + 8), (__int64)&v326, v94, (__int64)&off_FFFFFFFF81D1D448);
      *(_QWORD *)(v297 + 184) = cr_groups_duplicate_new(v286);
      vfs_vnode_ops_dispatch(
        *(_QWORD *)(v297 + 16),
        0x80400u,
        (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c",
        820);
      v138 = *(_QWORD *)(v297 + 184);
    }
    kmem_memcpy_buf((char *)(v138 + 88), v288, 0x88u, v137, v122, v123, v271);
    if ( *(_BYTE *)(v297 + 57) == 0 )
    {
      v163 = *(_QWORD *)(v297 + 16);
      v326 = &off_FFFFFFFF81D1D448;
      v327 = v163;
      LODWORD(v328) = 0;
      evf_dispatch_event_slot34(*(_QWORD **)(v163 + 8), (__int64)&v326, v140, (__int64)&off_FFFFFFFF81D1D448);
      if ( dword_FFFFFFFF83B5B798 != 0 )
      {
        v168 = *(unsigned int *)(v298 + 1504);
        if ( (int)v168 >= 1200000 )
        {
          v57 = v297;
          v169 = "<unresolved>";
          unloadable_segments = 8;
          if ( *(_QWORD *)(v297 + 120) != 0 )
            v169 = *(const char **)(v297 + 120);
          v77 = 0;
          sce_deci_log_printf_ext(
            (__int64)"Osrel %d for image %s too high\n",
            v168,
            (__int64)v169,
            v165,
            v166,
            v167,
            v271);
          vfs_vnode_ops_dispatch(
            *(_QWORD *)(v297 + 16),
            0x200400u,
            (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c",
            876);
          goto LABEL_174;
        }
      }
      if ( (*(_BYTE *)(*(_QWORD *)(v298 + 2568) + 162LL) & 2) != 0 )
        j_stub_return_enosys_a(v295, 0);
      v170 = *(_QWORD **)(v298 + 512);
      if ( (*(_BYTE *)(v298 + 3232) & 1) != 0 )
      {
        v319 = *(_DWORD *)(v298 + 3236);
        kmem_bzero_small_buf((char *)v325, 0x14u, v164, v165, v166, v167, v271);
        kmem_memcpy_buf((char *)v325, (char *)&v319, 4u, v172, v173, v174, v273);
        bignum_big_endian_add_and_compare(&v326, (_BYTE *)(v298 + 3240), (__int64)v325);
        bcopy_overlap_safe((char *)&v326, (char *)&v318, 4u, v175, v176, v177, v274);
        v171 = v318 & 0xFFC000;
      }
      else
      {
        v171 = 0;
      }
      v170[63] = v171 | 0x200000000LL;
      v170[64] = v171 | 0x6FF000000LL;
      if ( (*(_BYTE *)(v298 + 3232) & 1) != 0 )
      {
        v319 = *(_DWORD *)(v298 + 3236);
        kmem_bzero_small_buf((char *)v325, 0x14u, v171 | 0x6FF000000LL, v298, v166, v167, v271);
        kmem_memcpy_buf((char *)v325, (char *)&v319, 4u, v179, v180, v181, v275);
        bignum_big_endian_add_and_compare(&v326, (_BYTE *)(v298 + 3240), (__int64)v325);
        bcopy_overlap_safe((char *)&v326, (char *)&v318, 4u, v182, v183, v184, v276);
        v178 = v318 & 0xFFC000;
      }
      else
      {
        v178 = 0;
      }
      v170[65] = v178 + 0x880000000LL;
      v170[66] = v178 + 0x8FF000000LL;
      v185 = *(__int64 (__fastcall **)())(*(_QWORD *)(v298 + 2568) + 128LL);
      if ( v185 != nullptr )
      {
        if ( __ROR8__((char *)j_wlan_get_static_return_6 - (char *)v185, 3) > 0x22u )
          cfi_check_fail_report((__int64)qword_FFFFFFFF8243B0E0, (__int64)v185, v178 + 0x880000000LL, v298);
        v186 = ((__int64 (__fastcall *)(__int64))v185)(v297);
      }
      else
      {
        v186 = copyout_build_stack_frame((__int64 *)v297);
      }
      v325[0] = v186;
      v188 = *(_QWORD *)(v298 + 2568);
      v189 = *(__int64 (__fastcall **)(__int64, __int64, int, int, int, int))(v188 + 40);
      if ( v189 != nullptr )
      {
        if ( __ROR8__((char *)j_nvme_ns_get_geometry_info - (char *)v189, 3) > 0x3A5u )
          cfi_check_fail_report((__int64)qword_FFFFFFFF8243B100, *(_QWORD *)(v188 + 40), v187, v188);
        ((void (__fastcall *)(_QWORD *, __int64))v189)(v325, v297);
      }
      else
      {
        v325[0] = v186 - 8;
        suword_user_store(v186 - 8, *(int *)(*(_QWORD *)(v297 + 104) + 52LL));
      }
      if ( v310 != nullptr )
      {
        mp4t_fdl_set_owner_ctx(v295, (__int64)v310);
        v310 = nullptr;
      }
      else
      {
        filedesc_replace_fdtable_shared(v295);
        fdcloseexec(v295);
      }
      v190 = *(_QWORD *)(*(_QWORD *)(v297 + 104) + 16LL) - *(_QWORD *)(*(_QWORD *)(v297 + 104) + 8LL);
      v191 = (int)v190;
      if ( qword_FFFFFFFF8243AD90 >= (unsigned __int64)((int)v190 + 12LL) )
      {
        v292 = (char *)kern_proc_vmmap_entry_alloc(v190);
        bcopy_overlap_safe(*(char **)(*(_QWORD *)(v297 + 104) + 8LL), v292 + 8, v191, (_DWORD)v292, v192, v193, v271);
      }
      else
      {
        v292 = nullptr;
      }
      if ( ksi_refcount_is_shared(*(_QWORD *)(v298 + 168)) )
      {
        v196 = *(_QWORD *)(v298 + 168);
        v197 = (char *)sigacts_alloc(v194, v195);
        v290 = v196;
        ksi_proc_lock_and_dump(v197, v196);
      }
      else
      {
        v197 = nullptr;
        v290 = 0;
      }
      vfs_vnode_ops_dispatch(
        *(_QWORD *)(v297 + 16),
        0x200400u,
        (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c",
        960);
      mtx_lock_sleep_try_then_sleep(v287, 0, 0);
      if ( v290 != 0 )
        *(_QWORD *)(v298 + 168) = v197;
      kmem_memcpy_buf((char *)(*(_QWORD *)(v297 + 184) + 88LL), v288, 0x88u, v198, v199, v200, v271);
      v203 = (*(_QWORD *)(v297 + 208) & 0x4000000000000000LL) == 0;
      *(_DWORD *)(*(_QWORD *)(v297 + 184) + 24LL) = v203;
      *(_DWORD *)(*(_QWORD *)(v297 + 184) + 20LL) = v203;
      *(_DWORD *)(*(_QWORD *)(v297 + 184) + 4LL) = v203;
      *(_DWORD *)(*(_QWORD *)(v297 + 184) + 12LL) = v203;
      v204 = *(_QWORD *)(v297 + 184);
      *(_DWORD *)(v204 + 8) = v203;
      if ( (*(_QWORD *)(v297 + 208) & 0x4000000000000000LL) == 0 )
      {
        LODWORD(v326) = 1;
        cr_groups_set_sorted_unique(*(_QWORD *)(v297 + 184), 1, (char *)&v326, v204, v201, v202);
      }
      clock_profile_timer_stop(v298);
      sigset_drain_pending_signals((_QWORD *)v298);
      v285 = (char *)(v298 + 1508);
      kmem_bzero_small_buf((char *)(v298 + 1508), 0x20u, v205, v206, v207, v208, v277);
      if ( v304 != nullptr && v324 > 0 )
      {
        v211 = v324;
        v212 = 0;
        while ( v211 >= 2 )
        {
          v127 = *(_BYTE *)(v323 + v211 - 1) == 92;
          v213 = --v211;
          if ( v127 )
          {
            v212 = v213 + 1;
            break;
          }
        }
        v214 = 0;
        if ( v212 < v324 )
          v214 = v212;
        v215 = v324 - v214;
        v216 = (char *)(v214 + v323);
        v217 = 31;
        if ( v215 < 0x1F )
          v217 = v215;
      }
      else
      {
        if ( (unsigned int)vfs_cache_vnode_name_copy(*(_QWORD *)(v297 + 16), v285, 32) == 0 )
          goto LABEL_288;
        v216 = "(fexecv)";
        v217 = 9;
      }
      bcopy_overlap_safe(v216, v285, v217, v212, v209, v210, v278);
LABEL_288:
      bcopy_overlap_safe(v285, (char *)(v295 + 660), 0x20u, v212, v209, v210, v278);
      if ( (unsigned int)return_zero_stub_second() != 0 )
        sched_rt_noop();
      v218 = *(_DWORD *)(v298 + 176);
      v219 = *(_DWORD *)(v298 + 180);
      *(_DWORD *)(v298 + 176) = v218 | 0x4000;
      if ( (v219 & 4) == 0 )
        *(_DWORD *)(v298 + 180) = v219 & 0xFFFFFFF9;
      if ( (v218 & 0x10) != 0 )
      {
        *(_DWORD *)(v298 + 176) = v218 & 0x7FFFBFEF | 0x4000;
        sce_sbl_socket_buffer_reset_count_release(v298 + 3056, 0);
        sigset_check_pending_mask_and_resched(v295);
      }
      if ( *(_BYTE *)(v297 + 192) == 1 )
      {
        setsugid(v298);
        if ( (unsigned int)return_zero_stub_second() != 0 )
        {
          v220 = *(_QWORD *)(v298 + 840);
          if ( v220 != 0 && (unsigned int)gbase_ioctl_dispatch_request(v220, 80) != 0 )
            int3_trap_pad_23e6d0();
        }
        mtx_unlock_flags_internal(v287, 0, 0);
        v221 = *(_QWORD *)(v297 + 16);
        v326 = &off_FFFFFFFF81D1D448;
        v327 = v221;
        LODWORD(v328) = 0;
        evf_dispatch_event_slot34(*(_QWORD **)(v221 + 8), (__int64)&v326, v222, (__int64)&off_FFFFFFFF81D1D448);
        mp4t_fdl_cleanup_entries(v295);
        v223 = fdcheckstd(v295);
        v224 = *(_QWORD *)(v297 + 16);
        unloadable_segments = v223;
        vfs_vnode_ops_dispatch(v224, 0x200400u, (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c", 1052);
        if ( unloadable_segments != 0 )
        {
          v25 = v295;
          v78 = v298;
          v57 = v297;
          goto LABEL_229;
        }
        mtx_lock_sleep_try_then_sleep(v287, 0, 0);
      }
      else if ( *(_DWORD *)(v286 + 4) == *(_DWORD *)(v286 + 8) && **(_DWORD **)(v286 + 280) == *(_DWORD *)(v286 + 20) )
      {
        *(_BYTE *)(v298 + 177) &= ~1u;
      }
      v225 = *(_QWORD *)(v297 + 184);
      if ( v225 != 0 )
      {
        proc_set_cred(v298, v225);
        apic_release_resource_refcount(v286);
        v286 = 0;
      }
      v226 = i;
      v227 = *(_QWORD *)(v298 + 848);
      *(_QWORD *)(v298 + 848) = i;
      v228 = (void (__fastcall *)(__int64))qword_FFFFFFFF83B5B768;
      v282 = v227;
      if ( qword_FFFFFFFF83B5B768 != 0 )
      {
        if ( __ROR8__((char *)j_stub_noop_ee59d0 - qword_FFFFFFFF83B5B768, 3) > 0x8CAu )
          cfi_check_fail_report((__int64)qword_FFFFFFFF8243B120, qword_FFFFFFFF83B5B768, v226, v298);
        v228(v298);
      }
      if ( (unsigned int)return_zero_stub_first() != 0 )
        int3_trap_pad_2ca010();
      knote(*(__int64 **)(v298 + 2880), 0x20000000, 1);
      *(_BYTE *)(v298 + 179) &= ~4u;
      *(_BYTE *)(v298 + 2984) &= ~1u;
      v229 = *(volatile signed __int32 **)(v298 + 2576);
      *(_QWORD *)(v298 + 2576) = v292;
      v289 = v229;
      if ( *(_BYTE *)(v298 + 1136) != 0
        && *(_BYTE *)(v298 + 1146) <= 1u
        && (unsigned __int8)(*(_BYTE *)(v298 + 1192) - 1) <= 1u )
      {
        spin_lock_hard_wait_timeout((volatile signed __int64 *)(v298 + 56));
        *(_BYTE *)(v298 + 1424) = 1;
        hv_vmmcall_return_status4();
        __writemsr(0xC0000103, (unsigned __int8)cpuset_invert_nibble_index(__readgsdword(0x34u)) >> 1);
        __writegsbyte(0x878u, 1u);
        spin_unlock_fast_path((_QWORD *)(v298 + 56), 0, 0);
      }
      mtx_unlock_flags_internal(v287, 0, 0);
      cr_set_ucred_ref(v295);
      if ( *(_DWORD *)(v297 + 368) != 0 || ctx_flag_test_bit62(*(_QWORD *)(__readgsqword(0) + 320)) )
      {
        v234 = *(_QWORD *)(v297 + 16);
        v326 = &off_FFFFFFFF81D1D448;
        v327 = v234;
        LODWORD(v328) = 0;
        evf_dispatch_event_slot34(*(_QWORD **)(v234 + 8), (__int64)&v326, v230, (__int64)&off_FFFFFFFF81D1D448);
        unloadable_segments = rtld_post_load_finalize_proc(v298, v297);
        v235 = eventhandler_find_list_entry_locked((__int64)"process_exec_end2");
        if ( v235 != 0 )
        {
          v236 = v235;
          v237 = *(_DWORD *)(v235 + 12);
          *(_DWORD *)(v236 + 12) = v237 + 1;
          v238 = *(__int64 **)(v236 + 64);
          if ( v238 != nullptr )
          {
            do
            {
              if ( *((_DWORD *)v238 + 4) != -1 )
              {
                mtx_unlock_flags_internal((volatile signed __int64 *)(v236 + 40), 0, 0);
                v241 = (int (__fastcall *)(__int64, __int64))v238[5];
                if ( __ROR8__((char *)j_dbg_thread_set_flag_and_wakeup - (char *)v241, 3) > 0x42u )
                  cfi_check_fail_report((__int64)qword_FFFFFFFF8243B140, v238[5], v239, v240);
                ((void (__fastcall *)(__int64, __int64, int *))v241)(v238[3], v298, &unloadable_segments);
                mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v236 + 40), 0, 0);
              }
              v238 = (__int64 *)*v238;
            }
            while ( v238 != nullptr );
            v237 = *(_DWORD *)(v236 + 12) - 1;
          }
          *(_DWORD *)(v236 + 12) = v237;
          if ( v237 == 0 )
            eventhandler_drain_dead_entries(v236);
          mtx_unlock_flags_internal((volatile signed __int64 *)(v236 + 40), 0, 0);
        }
        vfs_vnode_ops_dispatch(
          *(_QWORD *)(v297 + 16),
          0x80400u,
          (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c",
          1185);
        v244 = *(__int64 (__fastcall **)(__int64, _BYTE *, int))(*(_QWORD *)(v298 + 2568) + 136LL);
        if ( v244 != nullptr )
        {
          if ( __ROR8__((char *)j_geom_part_gpt_get_scheme_info - (char *)v244, 3) > 0x11u )
            cfi_check_fail_report((__int64)qword_FFFFFFFF8243B160, (__int64)v244, v242, v243);
          v244(v295, (_BYTE *)v297, v325[0]);
        }
        else
        {
          j_cpu_context_setup_thread(v295, v297, v325[0]);
        }
        sdma_queue_detach_and_release_event_list(*(_QWORD *)(v297 + 16), *(_QWORD *)(v295 + 320));
        if ( (unsigned int)proc_flags128_check_sandbox_state(*(_QWORD *)(v298 + 64)) == 0 )
        {
          *(_BYTE *)(v298 + 177) &= ~8u;
          if ( sys_is_devmode_enabled() )
            j_kprintf_va_log_hdmi_entry(
              (unsigned int)"mDBG: Process %d untraced!\n",
              *(_DWORD *)(v298 + 188),
              v245,
              v246,
              v247,
              v248);
        }
        v249 = "user";
        v250 = *(_QWORD *)(*(_QWORD *)(v295 + 320) + 96LL);
        *(_QWORD *)(*(_QWORD *)(v295 + 8) + 1464LL) = 0;
        v251 = "system";
        if ( (v250 & 0x2000000000000000LL) == 0 )
          v249 = "unspecified";
        *(_QWORD *)(*(_QWORD *)(v295 + 8) + 1456LL) = 0;
        if ( (v250 & 0x4000000000000000LL) == 0 )
          LODWORD(v251) = (_DWORD)v249;
        v294 = (int)v251;
        display_hw_store_mode_flags_percpu(v295);
        v252 = eventhandler_find_list_entry_locked((__int64)"process_exec_end");
        if ( v252 != 0 )
        {
          v253 = v252;
          v254 = *(_DWORD *)(v252 + 12);
          *(_DWORD *)(v253 + 12) = v254 + 1;
          v255 = *(__int64 **)(v253 + 64);
          if ( v255 != nullptr )
          {
            do
            {
              if ( *((_DWORD *)v255 + 4) != -1 )
              {
                mtx_unlock_flags_internal((volatile signed __int64 *)(v253 + 40), 0, 0);
                v258 = (void (*)())v255[5];
                if ( __ROR8__((char *)j_sbl_secreg_noop - (char *)v258, 3) > 0x197u )
                  cfi_check_fail_report((__int64)qword_FFFFFFFF8243B180, v255[5], v256, v257);
                ((void (__fastcall *)(__int64, __int64))v258)(v255[3], v298);
                mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v253 + 40), 0, 0);
              }
              v255 = (__int64 *)*v255;
            }
            while ( v255 != nullptr );
            v254 = *(_DWORD *)(v253 + 12) - 1;
          }
          *(_DWORD *)(v253 + 12) = v254;
          if ( v254 == 0 )
            eventhandler_drain_dead_entries(v253);
          mtx_unlock_flags_internal((volatile signed __int64 *)(v253 + 40), 0, 0);
        }
        v259 = timecounter_ticks_to_usec(__rdtsc()) - v279;
        v260 = *(_DWORD *)(v298 + 188);
        v261 = (unsigned int)app_type_to_name(*(_DWORD *)(v298 + 1200));
        j_kprintf_va_log_hdmi_entry(
          (unsigned int)"[NPTXO] proc_name: %s(%d), exec_time: %lu usec (category=%s)\n",
          (_DWORD)v285,
          v260,
          v259,
          v261,
          v262);
        if ( sys_is_devmode_enabled() || ctx_desc_type_is_default(*(_QWORD *)(v298 + 64)) )
        {
          kdbg_trace_record_event(
            0x8000u,
            (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c",
            1227,
            "EXEC pid:%d",
            *(int *)(v298 + 188),
            0,
            0,
            0,
            0,
            0);
          v263 = *(_DWORD *)(v298 + 188);
          v264 = (int)v304;
          v265 = *(_DWORD *)(v298 + 1476);
          v284 = *(_DWORD *)(v298 + 1472);
          app_type_to_name(*(_DWORD *)(v298 + 1200));
          timecounter_ticks_to_usec(__rdtsc());
          j_kprintf_va_log_hdmi_entry(
            (unsigned int)"<%d> EXEC %s [%s], vm#%d, dmem#%d abi=%s category=%s <%ju msec>\n",
            v263,
            v264,
            v294,
            v284,
            v265);
        }
        v266 = qword_FFFFFFFF8243AB18;
        if ( qword_FFFFFFFF8243AB18 != 0 )
        {
          v269 = (void (__fastcall *)(__int64, _BYTE *, _QWORD, _QWORD, _QWORD, _QWORD))off_FFFFFFFF81CDC3E8;
          if ( __ROR8__(&sub_FFFFFFFF80470288 - (_UNKNOWN *)off_FFFFFFFF81CDC3E8, 3) > 1u )
          {
            cfi_check_fail_report((__int64)qword_FFFFFFFF8243B1A0, (__int64)off_FFFFFFFF81CDC3E8, v94, v95);
            v266 = qword_FFFFFFFF8243AB18;
          }
          v292 = nullptr;
          v269(v266, v304, 0, 0, 0, 0);
        }
        else
        {
          v292 = nullptr;
        }
      }
      else
      {
        v292 = nullptr;
        j_kprintf_va_log_hdmi_entry((unsigned int)"This doesn't have system ucred %s\n", *v283, v230, v231, v232, v233);
        unloadable_segments = 8;
      }
      v25 = v295;
      v78 = v298;
      v57 = v297;
      v77 = v282;
      goto LABEL_182;
    }
    v141 = *(_QWORD *)(v297 + 80);
    if ( v141 != 0 )
    {
      *(_QWORD *)(v297 + 80) = 0;
      mtx_lock_sleep_try_then_sleep(
        (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*(_DWORD *)(v141 + 48) >> 15) & 0x3FC0)),
        0,
        0);
      vm_page_wire_dec_and_release(v141);
      mtx_unlock_flags_internal(
        (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*(_DWORD *)(v141 + 48) >> 15) & 0x3FC0)),
        0,
        0);
    }
    v142 = *(_QWORD *)(v297 + 16);
    v326 = &off_FFFFFFFF81D202C8;
    v327 = v142;
    vfs_dispatch_slot66_op(*(_QWORD **)(v142 + 8), (__int64)&v326, v140, (__int64)&off_FFFFFFFF81D202C8);
    v82 = (_QWORD *)v84;
    if ( v304 != nullptr )
      proc_reset_pending_state(v84, 4294967263LL, v143);
    v77 = 0;
    if ( *(_BYTE *)(v297 + 58) != 0 )
    {
      v144 = *(_QWORD *)(v295 + 320);
      v326 = &off_FFFFFFFF81D1AF78;
      v327 = i;
      LODWORD(v328) = 1;
      v329 = v144;
      v330 = v295;
      vfs_dispatch_hook_slot9_invoke(*(_QWORD **)(i + 8), (__int64)&v326);
      *(_BYTE *)(v297 + 58) = 0;
    }
    vnode_put_lock_exclusive(i);
    vm_object_shadow_chain_collapse(*(_QWORD *)(v297 + 24), v145);
    *(_QWORD *)(v297 + 24) = 0;
    *(_BYTE *)(v297 + 192) = 0;
    v146 = *(_QWORD *)(v297 + 184);
    if ( v146 != 0 )
    {
      apic_release_resource_refcount(v146);
      *(_QWORD *)(v297 + 184) = 0;
    }
    *(_QWORD *)(v297 + 120) = 0;
    free_large_block(*(_QWORD *)(v297 + 136), (__int64)&qword_FFFFFFFF82E3CB40);
    *(_QWORD *)(v297 + 136) = 0;
    sched_ctx_init(v84, 0, 2116, 1, *(_QWORD *)(v297 + 64), 4294967196LL, 0, nullptr, v295);
    v304 = *(_BYTE **)(v297 + 64);
    if ( v304 != nullptr )
      goto LABEL_69;
LABEL_71:
    v87 = __readgsqword(0);
    v84 = (unsigned __int64)v82;
    if ( (*(_BYTE *)(v87 + 239) & 1) != 0 )
      dce_hwif_record_set_field_304(v309);
    v88 = v309;
    v89 = hdmi_icc_build_msg_ex(0, &v320, 0x200000000000080LL, 0, (__int64)v80, v70, v271);
    unloadable_segments = fd_table_get_file_handle(v295, v88, (__int64)v89, (__int64 *)&i);
    if ( unloadable_segments != 0 )
      goto LABEL_175;
    vfs_vnode_ops_dispatch(i, 0x80400u, (__int64)"W:/Build/J04018345/sys/freebsd/sys/kern/kern_exec.c", 634);
    if ( (*(_BYTE *)(v87 + 239) & 1) != 0 )
      audit_record_set_sysctl_mib(i);
  }
  v109 = (__int64)v107;
  v110 = (__int64 (__fastcall *)())(&off_FFFFFFFF81D03E00)[*(unsigned __int8 *)(v105 + 157)][7];
  if ( __ROR8__((char *)j_phys_pager_haspage - (char *)v110, 3) > 0xDu )
    cfi_check_fail_report(
      (__int64)qword_FFFFFFFF8243B220,
      (&off_FFFFFFFF81D03E00)[*(unsigned __int8 *)(v105 + 157)][7],
      v108,
      (__int64)&off_FFFFFFFF81D03E00);
  if ( ((unsigned int (__fastcall *)(__int64, _QWORD, _QWORD, _QWORD *))v110)(v105, 0, 0, v325) == 0 )
  {
    mtx_lock_sleep_try_then_sleep(
      (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*(_DWORD *)(v109 + 48) >> 15) & 0x3FC0)),
      0,
      0);
    vm_page_clear_dirty_and_free(v109);
    mtx_unlock_flags_internal(
      (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*(_DWORD *)(v109 + 48) >> 15) & 0x3FC0)),
      0,
      0);
    v160 = 1;
    v78 = v298;
    if ( _InterlockedCompareExchange((volatile signed __int32 *)(v109 + 92), 1, 2) != 2 )
      vm_page_unbusy_and_free(v109);
    goto LABEL_232;
  }
  v111 = 4;
  if ( LODWORD(v325[0]) < 4 )
    v111 = v325[0];
  if ( LODWORD(v325[0]) < 2 )
  {
    v111 = 1;
    if ( (unsigned int)bdev_sw_flush_bufs_and_release(v105, (__int64)&v326, 1, 0) == 0 )
      goto LABEL_113;
    goto LABEL_234;
  }
  v112 = 1;
  while ( 2 )
  {
    adjacent = vm_map_entry_next_adjacent(v325[v112 + 3]);
    (&v326)[v112] = (char **)adjacent;
    if ( adjacent == 0 )
    {
      v113 = vm_page_alloc_container_pindex(v105, v112, 0x800u);
      (&v326)[v112] = (char **)v113;
      if ( v113 == 0 )
        goto LABEL_106;
    }
    else if ( *(_DWORD *)(adjacent + 108) != 0
           || _InterlockedCompareExchange((volatile signed __int32 *)(adjacent + 92), 2, 1) == 1 )
    {
LABEL_106:
      v111 = v112;
LABEL_107:
      v57 = v297;
      if ( (unsigned int)bdev_sw_flush_bufs_and_release(v105, (__int64)&v326, v111, 0) == 0 )
      {
        if ( v111 >= 2 )
        {
          v115 = v111;
          for ( j = 1; j != v115; ++j )
            vm_page_busy_free_or_requeue((__int64)(&v326)[j]);
        }
        goto LABEL_113;
      }
LABEL_234:
      v78 = v298;
      v161 = v111;
      v162 = 0;
      do
      {
        mtx_lock_sleep_try_then_sleep(
          (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*((_DWORD *)(&v326)[v162] + 12) >> 15) & 0x3FC0)),
          0,
          0);
        vm_page_clear_dirty_and_free((__int64)(&v326)[v162]);
        mtx_unlock_flags_internal(
          (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*((_DWORD *)(&v326)[v162] + 12) >> 15) & 0x3FC0)),
          0,
          0);
        v160 = (__int64)(&v326)[v162];
        if ( _InterlockedCompareExchange((volatile signed __int32 *)(v160 + 92), 1, 2) != 2 )
          vm_page_unbusy_and_free((__int64)(&v326)[v162]);
        ++v162;
      }
      while ( v161 != v162 );
LABEL_232:
      rw_wunlock_cookie(v293, 0, 0, v160);
      v25 = v295;
      v57 = v297;
      v159 = 5;
LABEL_233:
      v77 = 0;
      unloadable_segments = v159;
LABEL_181:
      v290 = 0;
      v292 = nullptr;
      v289 = nullptr;
LABEL_182:
      v148 = *(_QWORD *)(v57 + 80);
      if ( v148 != 0 )
      {
        *(_QWORD *)(v57 + 80) = 0;
        mtx_lock_sleep_try_then_sleep(
          (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*(_DWORD *)(v148 + 48) >> 15) & 0x3FC0)),
          0,
          0);
        vm_page_wire_dec_and_release(v148);
        mtx_unlock_flags_internal(
          (__int64 *)((char *)&qword_FFFFFFFF83FBD6C0[3] + ((*(_DWORD *)(v148 + 48) >> 15) & 0x3FC0)),
          0,
          0);
      }
      v149 = *(_QWORD *)(v57 + 16);
      if ( v149 != 0 )
      {
        if ( v304 != nullptr )
        {
          proc_reset_pending_state((unsigned __int64)v321, 4294967263LL, v94);
          v149 = *(_QWORD *)(v57 + 16);
        }
        if ( *(_BYTE *)(v57 + 58) != 0 )
        {
          v150 = *(_QWORD *)(v25 + 320);
          v326 = &off_FFFFFFFF81D1AF78;
          v327 = v149;
          LODWORD(v328) = 1;
          v329 = v150;
          v330 = v25;
          vfs_dispatch_hook_slot9_invoke(*(_QWORD **)(v149 + 8), (__int64)&v326);
          v149 = *(_QWORD *)(v57 + 16);
        }
        if ( unloadable_segments == 0 || v149 == *(_QWORD *)(v78 + 848) )
        {
          v326 = &off_FFFFFFFF81D1D448;
          v327 = v149;
          LODWORD(v328) = 0;
          evf_dispatch_event_slot34(*(_QWORD **)(v149 + 8), (__int64)&v326, v94, v95);
        }
        else
        {
          vnode_put_lock_exclusive(v149);
        }
      }
      v151 = *(_QWORD *)(v57 + 24);
      if ( v151 != 0 )
        vm_object_shadow_chain_collapse(v151, v96);
      free_large_block(*v280, (__int64)&qword_FFFFFFFF82E3CB40);
      if ( unloadable_segments != 0 )
      {
        v79 = v287;
        goto LABEL_197;
      }
      mtx_lock_sleep_try_then_sleep(v287, 0, 0);
      *(_BYTE *)(v25 + 704) |= 0x20u;
      mtx_unlock_flags_internal(v287, 0, 0);
      if ( (*(_BYTE *)(v78 + 888) & 1) != 0 )
      {
        mtx_lock_sleep_try_then_sleep(v287, 0, 0);
        stopevent(v78, 1, 0);
        mtx_unlock_flags_internal(v287, 0, 0);
      }
LABEL_199:
      v155 = *(_QWORD *)(v57 + 184);
      if ( v155 != 0 && v286 != 0 )
        apic_release_resource_refcount(v155);
      if ( v300 != nullptr )
      {
        vm_map_unmap_range_locked(qword_FFFFFFFF837A0AA8, (__int64)v300, 263168);
        v300 = nullptr;
      }
      if ( v305 != 0 )
      {
        free_large_block(v305, (__int64)&qword_FFFFFFFF82E3CB40);
        v305 = 0;
      }
      if ( v310 != nullptr )
        mp4t_fdl_release_handles(v310);
      if ( v77 != 0 )
        vnode_put_lock_shared(v77);
      if ( (unsigned int)return_zero_stub_second() != 0 )
      {
        if ( v313 != 0 )
          vnode_put_lock_shared(v313);
        if ( v312 != 0 )
          apic_release_resource_refcount(v312);
      }
      kern_proc_vmmap_entry_release(v289);
      kern_proc_vmmap_entry_release((volatile signed __int32 *)v292);
      if ( v290 != 0 )
        ksi_release_ref(v290);
      if ( v281 != 0 )
        uifree(v281);
      if ( unloadable_segments != 0 && *(_BYTE *)(v57 + 56) != 0 )
      {
        j_kprintf_va_log_hdmi_entry(
          (unsigned int)"<%d> EXECFAIL error=%d\n",
          *(_DWORD *)(v78 + 188),
          unloadable_segments,
          v156,
          v157,
          v158);
        mdbg_pevt_set_flag_bit3(v25);
        v270 = 6;
        if ( unloadable_segments == 102 )
          v270 = 33;
        proc_exit_init_died_sigexit(v25, 0, v270);
      }
      if ( (unsigned int)return_zero_stub_second() != 0 && unloadable_segments == 0 )
        int3_trap_pad_23ec80();
      free_large_block(v57, (__int64)&qword_FFFFFFFF8243AB30);
      v5 = unloadable_segments;
LABEL_39:
      v48 = *(_QWORD *)(v25 + 8);
      if ( *(char *)(v48 + 176) < 0 )
      {
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v48 + 328), 0, 0);
        if ( v5 != 0 )
          thread_proc_set_suspend_state(v48, 2);
        else
          thread_suspend_check_sched_mode(v48, 1u);
        mtx_unlock_flags_internal((volatile signed __int64 *)(v48 + 328), 0, 0);
      }
      if ( (*(_BYTE *)(v295 + 239) & 0x40) != 0 )
      {
        vmspace_free(v271);
        *(_BYTE *)(v295 + 239) &= ~0x40u;
      }
      v49 = *(_QWORD *)(v295 + 8);
      v50 = *(_DWORD *)(v49 + 1120);
      v51 = timecounter_ticks_to_usec(__rdtsc());
      j_kprintf_va_log_hdmi_entry(
        (unsigned int)"[NPTXO] sys_execve(%s, appid=%d) end: %lu usec\n",
        v49 + 1136,
        v50,
        v51,
        v52,
        v53);
LABEL_47:
      if ( qword_FFFFFFFF83B5C310 != v332 )
        cpumode_stack_overflow_panic(v4);
      return v5;
    }
    if ( v111 == ++v112 )
      goto LABEL_107;
    continue;
  }
}


//########## 0xffffffff80931560 tcp_tw_2msl_remove ##########
// direct callees w/ cred-ish names:
__int64 __fastcall tcp_tw_2msl_remove(__int64 *a1, int a2)
{
  int v4; // edx
  __int64 **v5; // rcx
  __int64 v6; // rdi
  int v7; // esi
  __int64 v8; // r8
  __int64 v9; // r9
  __int64 v10; // r15
  __int64 v11; // rax
  _QWORD *v12; // rcx
  __int64 v13; // r12
  __int64 result; // rax
  __int64 v15; // r9
  char v16; // [rsp+0h] [rbp-20h]

  rw_wlock_hard(&qword_FFFFFFFF83BC1E10, 0, 0);
  v10 = *a1;
  v11 = a1[8];
  *a1 = 0;
  if ( v11 != 0 )
  {
    if ( *(__int64 **)(v11 + 72) != a1 + 8 )
    {
      dump_write_crash_context_and_walk(v6, v7, v4, (__int64)v5, v8, v9);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF80931670,
        (__int64)a1,
        a1[8],
        *(_QWORD *)(a1[8] + 72),
        (__int64)(a1 + 8));
      tailq_bad_link_panic_fmt(
        23,
        (__int64)"Bad link in \"tw_2msl\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p",
        (__int64)a1,
        a1[8],
        *(_QWORD *)(a1[8] + 72),
        (__int64)(a1 + 8),
        v16);
    }
    v5 = (__int64 **)a1[9];
    if ( *v5 == a1 )
    {
      *(_QWORD *)(v11 + 72) = v5;
      goto LABEL_7;
    }
LABEL_12:
    dump_write_crash_context_and_walk(v6, v7, v4, (__int64)v5, v8, v9);
    dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF80931636, (__int64)a1, a1[9], *(_QWORD *)a1[9]);
    tailq_bad_link_panic_fmt(
      27,
      (__int64)"Bad link in \"tw_2msl\", elm != prev->next, elm=%p prev=%p prev->next=%p",
      (__int64)a1,
      a1[9],
      *(_QWORD *)a1[9],
      v15,
      v16);
  }
  if ( *(__int64 **)a1[9] != a1 )
    goto LABEL_12;
  qword_FFFFFFFF83BC1DF0 = a1[9];
LABEL_7:
  v12 = (_QWORD *)a1[9];
  *v12 = a1[8];
  v13 = a1[4];
  a1[4] = 0;
  rw_wunlock_cookie(&qword_FFFFFFFF83BC1E10, 0, 0, (__int64)v12);
  if ( v13 != 0 )
    apic_release_resource_refcount(v13);
  inp_pcb_refcount_release(v10);
  if ( a2 == 0 )
    uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83BC1DE0, (unsigned __int64)a1, 0);
  result = qword_FFFFFFFF83C74BA0 - (_QWORD)qword_FFFFFFFF83E08F80;
  __addgsqword(qword_FFFFFFFF83C74BA0 - (_QWORD)qword_FFFFFFFF83E08F80, 0xFFFFFFFFFFFFFFFFLL);
  return result;
}


//########## 0xffffffff80939110 fdesc_release_last_ref ##########
// direct callees w/ cred-ish names:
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


//########## 0xffffffff80939710 filedesc_unlink_fdfile_entry ##########
// direct callees w/ cred-ish names:
int __fastcall filedesc_unlink_fdfile_entry(int **a1)
{
  unsigned __int64 v2; // rbx
  __int64 v3; // r14
  volatile signed __int64 *v4; // r14
  __int64 v5; // rax
  __int64 v6; // rcx

  mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF83BC1E70, 0, 0);
  v2 = (unsigned __int64)*a1;
  if ( *a1 == nullptr )
    return mtx_unlock_flags_internal(&qword_FFFFFFFF83BC1E70, 0, 0);
  *a1 = nullptr;
  **(_QWORD **)(v2 + 16) = 0;
  v3 = *(_QWORD *)v2;
  if ( *(int *)(v2 + 32) < 0 )
  {
    v4 = (volatile signed __int64 *)(v3 + 72);
    mtx_lock_sleep_try_then_sleep(v4, 0, 0);
    v5 = *(_QWORD *)(*(_QWORD *)v2 + 32LL);
    if ( v5 == v2 )
    {
      *(_QWORD *)(*(_QWORD *)v2 + 32LL) = *(_QWORD *)(v5 + 8);
      goto LABEL_12;
    }
    do
    {
      v6 = v5;
      v5 = *(_QWORD *)(v5 + 8);
    }
    while ( v5 != v2 );
  }
  else
  {
    v4 = (volatile signed __int64 *)(v3 + 328);
    mtx_lock_sleep_try_then_sleep(v4, 0, 0);
    v5 = *(_QWORD *)(*(_QWORD *)v2 + 864LL);
    if ( v5 == v2 )
    {
      *(_QWORD *)(*(_QWORD *)v2 + 864LL) = *(_QWORD *)(v5 + 8);
      goto LABEL_12;
    }
    do
    {
      v6 = v5;
      v5 = *(_QWORD *)(v5 + 8);
    }
    while ( v5 != v2 );
  }
  *(_QWORD *)(v6 + 8) = *(_QWORD *)(v5 + 8);
LABEL_12:
  mtx_unlock_flags_internal(v4, 0, 0);
  mtx_unlock_flags_internal(&qword_FFFFFFFF83BC1E70, 0, 0);
  apic_release_resource_refcount(*(_QWORD *)(v2 + 24));
  return free_large_block(v2, (__int64)&qword_FFFFFFFF82445B60);
}


//########## 0xffffffff80939840 filedesc_close_all_fdfiles ##########
// direct callees w/ cred-ish names:
int __fastcall filedesc_close_all_fdfiles(__int64 **a1)
{
  unsigned __int64 v1; // rax
  int v2; // r15d
  __int64 v3; // r13
  unsigned __int64 v5; // r14
  __int64 v6; // r12
  volatile signed __int64 *v7; // r15
  volatile signed __int64 *v8; // rdi
  __int64 v9; // rax
  __int64 v10; // rcx
  __int64 v11; // rax
  __int64 v12; // rcx

  v1 = (unsigned __int64)*a1;
  if ( *a1 != nullptr )
  {
    v2 = *(_DWORD *)(v1 + 32);
    v3 = *(_QWORD *)v1;
    mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF83BC1E70, 0, 0);
    v5 = (unsigned __int64)*a1;
    if ( *a1 != nullptr )
    {
      v6 = 0;
      if ( v2 < 0 )
      {
        v6 = v3;
        v3 = 0;
      }
      v7 = (volatile signed __int64 *)(v3 + 328);
      do
      {
        **(_QWORD **)(v5 + 16) = 0;
        if ( v6 != 0 )
        {
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v6 + 72), 0, 0);
          v9 = *(_QWORD *)(v6 + 32);
          if ( v9 == v5 )
          {
            v8 = (volatile signed __int64 *)(v6 + 72);
            *(_QWORD *)(v6 + 32) = *(_QWORD *)(v9 + 8);
          }
          else
          {
            do
            {
              v10 = v9;
              v9 = *(_QWORD *)(v9 + 8);
            }
            while ( v9 != v5 );
            v8 = (volatile signed __int64 *)(v6 + 72);
            *(_QWORD *)(v10 + 8) = *(_QWORD *)(v9 + 8);
          }
        }
        else
        {
          mtx_lock_sleep_try_then_sleep(v7, 0, 0);
          v11 = *(_QWORD *)(v3 + 864);
          if ( v11 == v5 )
          {
            v8 = v7;
            *(_QWORD *)(v3 + 864) = *(_QWORD *)(v11 + 8);
          }
          else
          {
            do
            {
              v12 = v11;
              v11 = *(_QWORD *)(v11 + 8);
            }
            while ( v11 != v5 );
            v8 = (volatile signed __int64 *)(v3 + 328);
            *(_QWORD *)(v12 + 8) = *(_QWORD *)(v11 + 8);
          }
        }
        mtx_unlock_flags_internal(v8, 0, 0);
        mtx_unlock_flags_internal(&qword_FFFFFFFF83BC1E70, 0, 0);
        apic_release_resource_refcount(*(_QWORD *)(v5 + 24));
        free_large_block(v5, (__int64)&qword_FFFFFFFF82445B60);
        mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF83BC1E70, 0, 0);
        v7 = (volatile signed __int64 *)(v3 + 328);
        v5 = (unsigned __int64)*a1;
      }
      while ( *a1 != nullptr );
    }
    LODWORD(v1) = mtx_unlock_flags_internal(&qword_FFFFFFFF83BC1E70, 0, 0);
  }
  return v1;
}


//########## 0xffffffff809399e0 fsetown ##########
// direct callees w/ cred-ish names:
__int64 __fastcall fsetown(int a1, int **a2)
{
  __int64 v4; // rax
  int *v5; // rbx
  unsigned __int64 v6; // r14
  __int64 v7; // rax
  __int64 v8; // rcx
  __int64 v9; // r8
  __int64 v10; // r9
  unsigned int v11; // r13d
  __int64 v12; // r15
  volatile signed __int64 *v13; // r12
  int **v14; // r14
  __int64 v15; // rax
  __int64 v16; // rcx
  __int64 v17; // r8
  __int64 v18; // r9
  int **v20; // [rsp+0h] [rbp-30h]
  int **v21; // [rsp+0h] [rbp-30h]

  if ( a1 != 0 )
  {
    v4 = malloc(0x28u, (__int64)&qword_FFFFFFFF82445B60, 2u);
    *(_DWORD *)(v4 + 32) = a1;
    v5 = (int *)v4;
    v6 = __readgsqword(0);
    *(_QWORD *)(v4 + 24) = crhold(*(_QWORD *)(v6 + 320));
    *((_QWORD *)v5 + 2) = a2;
    sx_slock((__int64)qword_FFFFFFFF837C9E60, 0);
    if ( a1 <= 0 )
    {
      v15 = proc_tid_lookup_locked(-a1);
      if ( v15 != 0 )
      {
        v21 = a2;
        v12 = v15;
        v13 = (volatile signed __int64 *)(v15 + 72);
        mtx_unlock_flags_internal((volatile signed __int64 *)(v15 + 72), 0, 0);
        v11 = 1;
        v8 = *(_QWORD *)(*(_QWORD *)(v6 + 8) + 2872LL);
        if ( *(_QWORD *)(v12 + 24) == *(_QWORD *)(v8 + 24) )
        {
          v14 = v21;
          filedesc_unlink_fdfile_entry(v21);
          mtx_lock_sleep_try_then_sleep(v13, 0, 0);
          *((_QWORD *)v5 + 1) = *(_QWORD *)(v12 + 32);
          *(_QWORD *)(v12 + 32) = v5;
          goto LABEL_11;
        }
LABEL_14:
        sx_sunlock((__int64)qword_FFFFFFFF837C9E60, 0, 0, v8, v9, v10);
        apic_release_resource_refcount(*((_QWORD *)v5 + 3));
        free_large_block((unsigned __int64)v5, (__int64)&qword_FFFFFFFF82445B60);
        return v11;
      }
    }
    else
    {
      v7 = proc_pid_lookup_locked(a1);
      v11 = 3;
      if ( v7 == 0 )
        goto LABEL_14;
      v20 = a2;
      v12 = v7;
      v13 = (volatile signed __int64 *)(v7 + 328);
      mtx_unlock_flags_internal((volatile signed __int64 *)(v7 + 328), 0, 0);
      v11 = 1;
      v8 = *(_QWORD *)(*(_QWORD *)(v6 + 8) + 2872LL);
      if ( *(_QWORD *)(*(_QWORD *)(v12 + 2872) + 24LL) != *(_QWORD *)(v8 + 24) )
        goto LABEL_14;
      filedesc_unlink_fdfile_entry(v20);
      mtx_lock_sleep_try_then_sleep(v13, 0, 0);
      if ( (*(_BYTE *)(v12 + 177) & 0x20) == 0 )
      {
        v14 = v20;
        *((_QWORD *)v5 + 1) = *(_QWORD *)(v12 + 864);
        *(_QWORD *)(v12 + 864) = v5;
LABEL_11:
        *(_QWORD *)v5 = v12;
        v11 = 0;
        mtx_unlock_flags_internal(v13, 0, 0);
        sx_sunlock((__int64)qword_FFFFFFFF837C9E60, 0, 0, v16, v17, v18);
        mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF83BC1E70, 0, 0);
        *v14 = v5;
        mtx_unlock_flags_internal(&qword_FFFFFFFF83BC1E70, 0, 0);
        return v11;
      }
      mtx_unlock_flags_internal(v13, 0, 0);
    }
    v11 = 3;
    goto LABEL_14;
  }
  filedesc_unlink_fdfile_entry(a2);
  return 0;
}


//########## 0xffffffff809c6bc0 proc_module_list_insert ##########
// direct callees w/ cred-ish names:
int __fastcall proc_module_list_insert(__int64 a1)
{
  __int64 v1; // rax
  volatile signed __int64 *v2; // r14
  __int64 v4; // r15
  _QWORD *v5; // r14
  __int64 v6; // rax

  if ( a1 != 0 )
  {
    v2 = (volatile signed __int64 *)(a1 + 328);
    mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 328), 0, 0);
    v4 = crhold(*(_QWORD *)(a1 + 64));
    mtx_unlock_flags_internal(v2, 0, 0);
    LODWORD(v2) = devpfs_a53_is_asset_file_open(v4);
    LODWORD(v1) = apic_release_resource_refcount(v4);
    if ( (_DWORD)v2 != 0 )
    {
      v1 = malloc(0x80u, (__int64)&qword_FFFFFFFF82E3CB40, 0x101u);
      if ( v1 != 0 )
      {
        v5 = (_QWORD *)v1;
        *(_DWORD *)(v1 + 16) = *(_DWORD *)(a1 + 188);
        *(_BYTE *)(v1 + 20) |= 1u;
        mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF83C6E918, 0, 0);
        v6 = qword_FFFFFFFF83C6E8F8;
        *v5 = qword_FFFFFFFF83C6E8F8;
        if ( v6 != 0 )
          *(_QWORD *)(v6 + 8) = v5;
        qword_FFFFFFFF83C6E8F8 = (__int64)v5;
        v5[1] = &qword_FFFFFFFF83C6E8F8;
        LODWORD(v1) = mtx_unlock_flags_internal(&qword_FFFFFFFF83C6E918, 0, 0);
      }
    }
  }
  return v1;
}


//########## 0xffffffff809c6cb0 proc_module_list_update_info ##########
// direct callees w/ cred-ish names:
int __fastcall proc_module_list_update_info(__int64 a1)
{
  volatile signed __int64 *v1; // r14
  __int64 v3; // r15
  int v4; // ebx
  __int64 v5; // rdx
  __int64 v6; // rcx
  __int64 v7; // rsi
  __int64 v8; // r8
  __int64 v9; // r9
  __int64 *v10; // r14
  __int64 v11; // rdx
  __int64 v12; // rcx
  __int64 v13; // rsi
  __int64 v14; // r8
  __int64 v15; // r9
  __int64 v16; // rdx
  __int64 v17; // rcx
  __int64 v18; // rdi
  __int64 v19; // rsi
  __int64 v20; // r8
  __int64 v21; // r9
  int result; // eax
  int v23; // [rsp+0h] [rbp-40h] BYREF
  int v24; // [rsp+4h] [rbp-3Ch]
  __int64 v25; // [rsp+18h] [rbp-28h]

  v25 = qword_FFFFFFFF83B5C310;
  if ( a1 == 0 )
    goto LABEL_9;
  v1 = (volatile signed __int64 *)(a1 + 328);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 328), 0, 0);
  v3 = crhold(*(_QWORD *)(a1 + 64));
  mtx_unlock_flags_internal(v1, 0, 0);
  LODWORD(v1) = devpfs_a53_is_asset_file_open(v3);
  apic_release_resource_refcount(v3);
  if ( (_DWORD)v1 == 0 )
    goto LABEL_9;
  v4 = *(_DWORD *)(a1 + 188);
  mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF83C6E918, 0, 0);
  v10 = &qword_FFFFFFFF83C6E8F8;
  do
  {
    v10 = (__int64 *)*v10;
    if ( v10 == nullptr )
    {
      if ( qword_FFFFFFFF83B5C310 == v25 )
        return mtx_unlock_flags_internal(&qword_FFFFFFFF83C6E918, 0, 0);
LABEL_13:
      cpumode_stack_overflow_panic(a1);
    }
  }
  while ( *((_DWORD *)v10 + 4) != v4 );
  if ( (*((_BYTE *)v10 + 20) & 2) == 0 )
  {
    dbggc_wfdebug_ppr_fr_gpuprintf_pair((char *)&v23, v7, v5, v6, v8, v9, v23);
    *((_DWORD *)v10 + 26) = v23;
    *((_DWORD *)v10 + 27) = v24;
    dbggc_wfdebug_ppr_free_gpuprintf_pair((char *)&v23, v13, v11, v12, v14, v15, v23);
    *((_DWORD *)v10 + 28) = v23;
    *((_DWORD *)v10 + 29) = v24;
    *((_BYTE *)v10 + 20) |= 2u;
    dbggc_wfdebug_ppr_log_gpuprintf_pair(v18, v19, v16, v17, v20, v21, v23);
  }
  mtx_unlock_flags_internal(&qword_FFFFFFFF83C6E918, 0, 0);
LABEL_9:
  result = qword_FFFFFFFF83B5C310;
  if ( qword_FFFFFFFF83B5C310 != v25 )
    goto LABEL_13;
  return result;
}


//########## 0xffffffff809c7250 netsock_create_connection_info ##########
// direct callees w/ cred-ish names:
__int64 __fastcall netsock_create_connection_info(__int64 a1, int a2)
{
  __int64 v4; // rax
  __int64 v5; // rdx
  __int64 v6; // rcx
  __int64 v7; // rdi
  __int64 v8; // r8
  __int64 v9; // r9
  unsigned __int64 v10; // rbx
  __int64 v11; // r13
  _BOOL4 is_asset_file_open; // r15d
  int v13; // r14d
  __int64 v14; // r13
  __int64 v15; // rcx
  __int64 v16; // r8
  __int64 v17; // r9
  __int64 *v18; // r15
  __int64 v19; // rax
  __int64 v20; // rax
  __int64 v21; // r14
  char *v22; // r13
  __int64 v23; // rax
  __int64 v24; // rax
  __int64 v25; // rax
  __int64 v26; // rax
  __int64 v27; // rax
  __int64 v28; // rax
  __int64 v29; // rax
  __int64 v30; // rax
  __int64 v31; // rax
  __int64 v32; // rax
  __int64 v33; // rax
  __int64 v34; // rax
  __int64 v35; // rax
  __int64 v36; // rax
  __int64 v37; // rax
  __int64 v38; // rax
  __int64 v39; // rax
  __int64 v40; // r13
  __int64 v41; // r13
  __int64 v42; // r12
  __int64 *v43; // rax
  __int64 v44; // rcx
  __int64 *v45; // r13
  __int64 v46; // rax
  char *v47; // r8
  __int64 v48; // rax
  __int64 v49; // rax
  __int64 v50; // rax
  __int64 v51; // rax
  __int64 v52; // rax
  __int64 v53; // rax
  __int64 v54; // rax
  int v55; // eax
  int v56; // ecx
  int v57; // eax
  int v58; // eax
  int v59; // eax
  __int64 result; // rax
  char v61; // [rsp+0h] [rbp-50h]
  char v62; // [rsp+0h] [rbp-50h]
  int v63; // [rsp+8h] [rbp-48h]
  int v64; // [rsp+Ch] [rbp-44h]
  int v65; // [rsp+10h] [rbp-40h] BYREF
  char v66[10]; // [rsp+16h] [rbp-3Ah] BYREF
  __int64 v67; // [rsp+20h] [rbp-30h]

  v67 = qword_FFFFFFFF83B5C310;
  v4 = malloc(0x8E7u, (__int64)&qword_FFFFFFFF82E3CB40, 0x101u);
  if ( v4 == 0 )
    goto LABEL_35;
  v10 = v4;
  v64 = a2;
  kmem_bzero_small_buf(v66, 0xAu, v5, v6, v8, v9, v61);
  *(_DWORD *)(v10 + 68) = 0;
  rtc_strncpy_pad(v10, (__int64)"NetSocketConnection", 20);
  if ( a1 != 0 )
  {
    mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 328), 0, 0);
    v11 = crhold(*(_QWORD *)(a1 + 64));
    mtx_unlock_flags_internal((volatile signed __int64 *)(a1 + 328), 0, 0);
    is_asset_file_open = devpfs_a53_is_asset_file_open(v11);
    apic_release_resource_refcount(v11);
    if ( is_asset_file_open )
    {
      v13 = *(_DWORD *)(a1 + 188);
      v14 = v10 + 72;
      mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF83C6E918, 0, 0);
      v18 = &qword_FFFFFFFF83C6E8F8;
      do
      {
        v18 = (__int64 *)*v18;
        if ( v18 == nullptr )
        {
          mtx_unlock_flags_internal(&qword_FFFFFFFF83C6E918, 0, 0);
          goto LABEL_34;
        }
      }
      while ( *((_DWORD *)v18 + 4) != v13 );
      v63 = *((_DWORD *)v18 + 5);
      if ( (v63 & 1) == 0 )
      {
        if ( v64 != 0 )
          goto LABEL_32;
        goto LABEL_31;
      }
      kmem_memcpy_buf(v66, (char *)(a1 + 1136), 9u, v15, v16, v17, v62);
      v19 = icc_strnlen_bounded((__int64)v66, 64);
      v20 = kevent_event_data_pack(v10, 0x8E7u, v10 + 72, (__int64)"titleId", v66, 2, v19 + 1);
      ++*(_DWORD *)(v10 + 68);
      v21 = v20;
      v22 = "SUSPEND";
      if ( v64 == 0 )
        v22 = "APP_EXIT";
      v23 = icc_strnlen_bounded((__int64)v22, 64);
      v24 = kevent_event_data_pack(v10, 0x8E7u, v21, (__int64)"sendTrigger", v22, 2, v23 + 1);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 11);
      v25 = kevent_event_data_pack(v10, 0x8E7u, v24, (__int64)"maxTcpSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 12);
      v26 = kevent_event_data_pack(v10, 0x8E7u, v25, (__int64)"maxUdpSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 13);
      v27 = kevent_event_data_pack(v10, 0x8E7u, v26, (__int64)"maxRawSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 14);
      v28 = kevent_event_data_pack(v10, 0x8E7u, v27, (__int64)"maxUdpP2pSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 15);
      v29 = kevent_event_data_pack(v10, 0x8E7u, v28, (__int64)"maxTcpOverUdpP2pSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 16);
      v30 = kevent_event_data_pack(v10, 0x8E7u, v29, (__int64)"totalTcpSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 17);
      v31 = kevent_event_data_pack(v10, 0x8E7u, v30, (__int64)"totalUdpSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 18);
      v32 = kevent_event_data_pack(v10, 0x8E7u, v31, (__int64)"totalRawSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 19);
      v33 = kevent_event_data_pack(v10, 0x8E7u, v32, (__int64)"totalUdpP2pSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 20);
      v34 = kevent_event_data_pack(v10, 0x8E7u, v33, (__int64)"totalTcpOverUdpP2pSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 21);
      v35 = kevent_event_data_pack(v10, 0x8E7u, v34, (__int64)"totalTcpShortLifeSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 22);
      v36 = kevent_event_data_pack(v10, 0x8E7u, v35, (__int64)"totalUdpShortLifeSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 23);
      v37 = kevent_event_data_pack(v10, 0x8E7u, v36, (__int64)"totalRawShortLifeSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 24);
      v38 = kevent_event_data_pack(v10, 0x8E7u, v37, (__int64)"totalUdpP2pShortLifeSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 25);
      v39 = kevent_event_data_pack(
              v10,
              0x8E7u,
              v38,
              (__int64)"totalTcpOverUdpP2pShortLifeSocketCount",
              (char *)&v65,
              1,
              4u);
      ++*(_DWORD *)(v10 + 68);
      v40 = v39;
      LOBYTE(v65) = (unsigned int)devpfs_a53_check_thread_cred_privilege() != 0;
      v41 = kevent_event_data_pack(v10, 0x8E7u, v40, (__int64)"isMediaProcess", (char *)&v65, 4, 1u);
      ++*(_DWORD *)(v10 + 68);
      LOBYTE(v65) = devpfs_a53_is_flag_clear_3201(a1);
      v42 = kevent_event_data_pack(v10, 0x8E7u, v41, (__int64)"isPs4Process", (char *)&v65, 4, 1u);
      ++*(_DWORD *)(v10 + 68);
      rw_rlock_hard((__int64)&qword_FFFFFFFF837776D8, 0);
      v43 = ifnet_find_by_flags_unlocked(0x1000000);
      if ( v43 != nullptr )
      {
        v45 = v43;
        if ( (unsigned int)strncmp_bounded_compare((__int64)(v43 + 12), (__int64)"eth", 3) == 0 )
        {
          v46 = v45[22];
          if ( (v46 & 0x10) != 0 )
          {
            v47 = "10M";
          }
          else if ( (v46 & 0x20) != 0 )
          {
            v47 = "100M";
          }
          else if ( (v46 & 0x40) != 0 )
          {
            v47 = "1G";
          }
          else if ( (v46 & 0x80u) != 0LL )
          {
            v47 = "2.5G";
          }
          else if ( (v46 & 0x100) != 0 )
          {
            v47 = "5G";
          }
          else
          {
            if ( (v46 & 0x200) == 0 )
              goto LABEL_28;
            v47 = "10G";
          }
          v42 = netsock_add_string_field(v10, 0x8E7u, v42, (__int64)"linkModeSpeed", v47);
        }
      }
LABEL_28:
      rw_runlock_hard(&qword_FFFFFFFF837776D8, 0, 0, v44);
      LOBYTE(v65) = (unsigned int)devpfs_a53_get_thread_context_id() != 0;
      v48 = kevent_event_data_pack(v10, 0x8E7u, v42, (__int64)"wifiInternalAp", (char *)&v65, 4, 1u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 28);
      v49 = kevent_event_data_pack(v10, 0x8E7u, v48, (__int64)"totalAppSendMaxBps", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 29);
      v50 = kevent_event_data_pack(v10, 0x8E7u, v49, (__int64)"totalAppRecvMaxBps", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 26);
      v51 = kevent_event_data_pack(v10, 0x8E7u, v50, (__int64)"totalSystemSendMaxBps", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 27);
      v52 = kevent_event_data_pack(v10, 0x8E7u, v51, (__int64)"totalSystemRecvMaxBps", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = *((_DWORD *)v18 + 31);
      v53 = kevent_event_data_pack(v10, 0x8E7u, v52, (__int64)"maxAppSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v65 = dword_FFFFFFFF83C6E924;
      v54 = kevent_event_data_pack(v10, 0x8E7u, v53, (__int64)"maxSystemSocketCount", (char *)&v65, 1, 4u);
      ++*(_DWORD *)(v10 + 68);
      v14 = v54;
      if ( v64 == 1 )
      {
        v55 = *((_DWORD *)v18 + 6);
        v56 = *((_DWORD *)v18 + 7);
        *((_DWORD *)v18 + 11) = v55;
        *((_DWORD *)v18 + 16) = v55;
        *((_DWORD *)v18 + 21) = 0;
        *((_DWORD *)v18 + 12) = v56;
        *((_DWORD *)v18 + 17) = v56;
        v18[11] = 0;
        v57 = *((_DWORD *)v18 + 8);
        *((_DWORD *)v18 + 13) = v57;
        *((_DWORD *)v18 + 18) = v57;
        v58 = *((_DWORD *)v18 + 9);
        *((_DWORD *)v18 + 14) = v58;
        *((_DWORD *)v18 + 19) = v58;
        v18[12] = 0;
        v59 = *((_DWORD *)v18 + 10);
        *((_DWORD *)v18 + 15) = v59;
        *((_DWORD *)v18 + 20) = v59;
      }
      *((_BYTE *)v18 + 20) &= ~2u;
      if ( v64 == 0 )
LABEL_31:
        tailq_chain_remove_checked(v18);
LABEL_32:
      mtx_unlock_flags_internal(&qword_FFFFFFFF83C6E918, 0, 0);
      if ( (v63 & 1) != 0 )
        nd_spc_bounce_page_alloc_wrapper(4, v10, v14 - v10, 4u);
    }
  }
LABEL_34:
  free_large_block(v10, (__int64)&qword_FFFFFFFF82E3CB40);
LABEL_35:
  result = qword_FFFFFFFF83B5C310;
  if ( qword_FFFFFFFF83B5C310 != v67 )
    cpumode_stack_overflow_panic(v7);
  return result;
}


//########## 0xffffffff80b08c00 kern_accessat ##########
// direct callees w/ cred-ish names:
__int64 __fastcall kern_accessat(__int64 a1, unsigned int a2, __int64 a3, unsigned int a4, __int64 a5, __int64 a6)
{
  __int64 v7; // rbx
  unsigned int v8; // r12d
  __int64 v9; // r14
  unsigned int v10; // r15d
  __int64 v11; // rax
  __int64 *v12; // rax
  __int64 v13; // rdx
  __int64 v14; // rcx
  __int64 v15; // rsi
  __int64 v16; // r8
  __int64 v17; // r9
  __int64 v18; // rdx
  __int64 v19; // rcx
  __int64 v20; // rsi
  unsigned __int64 v21; // r12
  unsigned int v22; // r13d
  char v24; // [rsp+0h] [rbp-170h]
  __int64 v26; // [rsp+10h] [rbp-160h]
  _QWORD v28[2]; // [rsp+20h] [rbp-150h] BYREF
  int v29; // [rsp+30h] [rbp-140h]
  __int64 v30; // [rsp+38h] [rbp-138h]
  __int64 v31; // [rsp+40h] [rbp-130h]
  __int64 v32; // [rsp+48h] [rbp-128h] BYREF
  _BYTE v33[96]; // [rsp+58h] [rbp-118h] BYREF
  unsigned __int64 v34; // [rsp+B8h] [rbp-B8h]
  __int64 v35; // [rsp+140h] [rbp-30h]

  v7 = a1;
  v8 = 22;
  LOBYTE(a1) = (a5 & 0xFFFFFEFF) != 0 || (unsigned int)a6 >= 8;
  v35 = qword_FFFFFFFF83B5C310;
  if ( (_BYTE)a1 == 0 )
  {
    v9 = *(_QWORD *)(v7 + 320);
    v10 = a6;
    v11 = v9;
    if ( (_DWORD)a5 == 0 )
    {
      if ( *(_DWORD *)(v9 + 4) != *(_DWORD *)(v9 + 8)
        || (v11 = *(_QWORD *)(v7 + 320), *(_DWORD *)(v9 + 20) != **(_DWORD **)(v9 + 280)) )
      {
        v11 = cr_groups_duplicate_new(v9);
        *(_DWORD *)(v11 + 4) = *(_DWORD *)(v9 + 8);
        **(_DWORD **)(v11 + 280) = *(_DWORD *)(v9 + 20);
        *(_QWORD *)(v7 + 320) = v11;
      }
    }
    v26 = v11;
    if ( (*(_BYTE *)(__readgsqword(0) + 239) & 1) != 0 )
      audit_arg_value(v10);
    v12 = hdmi_icc_build_msg_ex(0, &v32, 0x200000000080000LL, 0, a5, a6, v24);
    sched_ctx_init((__int64)v33, 0, 67109188, a4, a3, a2, 0, v12, v7);
    v8 = smi_cl45_transfer((__int64)v33, v15, v13, v14, v16, v17);
    if ( v8 == 0 )
    {
      v21 = v34;
      v22 = 0;
      if ( v10 != 0 && ((v10 & 2) == 0 || (v22 = vfs_vnode_ops_call_locked(v34, v20, v18, v19)) == 0) )
      {
        v28[0] = &off_FFFFFFFF81D1B0F8;
        v28[1] = v21;
        v29 = v10 << 6;
        v30 = v26;
        v31 = v7;
        v22 = vfs_dispatch_hook_slot10_invoke(*(_QWORD **)(v21 + 8), (__int64)v28, v18, v19);
      }
      proc_reset_pending_state((unsigned __int64)v33, 4294967263LL, v18);
      vnode_put_lock_exclusive(v21);
      v8 = v22;
    }
    a1 = v26;
    if ( v26 != v9 )
    {
      *(_QWORD *)(v7 + 320) = v9;
      apic_release_resource_refcount(v26);
    }
  }
  if ( qword_FFFFFFFF83B5C310 != v35 )
    cpumode_stack_overflow_panic(a1);
  return v8;
}


//########## 0xffffffff80b11cf0 devfs_devs_dev_destroy_free ##########
// direct callees w/ cred-ish names:
__int64 __fastcall devfs_devs_dev_destroy_free(unsigned __int64 a1)
{
  __int64 v2; // rdi
  unsigned int v3; // esi

  v2 = *(_QWORD *)(a1 + 80);
  if ( v2 != 0 )
    apic_release_resource_refcount(v2);
  v3 = *(_DWORD *)(a1 + 304);
  if ( v3 != 0 )
    unr_hdr_free_run_wrapper((_QWORD *)qword_FFFFFFFF83D9C050, v3);
  if ( *(_DWORD *)(a1 + 316) != 0 )
    free_large_block(*(_QWORD *)(a1 + 320), (__int64)&qword_FFFFFFFF8278FBB0);
  return free_large_block(a1, (__int64)&qword_FFFFFFFF8278FB90);
}


//########## 0xffffffff80b65730 bufobj_detach_and_release_vnode ##########
// direct callees w/ cred-ish names:
int __fastcall bufobj_detach_and_release_vnode(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  int v4; // r14d
  __int64 v6; // r15
  __int64 v7; // rdi
  __int64 v8; // rdi
  __int64 v9; // r15
  __int64 v10; // rdi
  __int64 v11; // rdi
  __int64 v12; // rdx
  __int64 v13; // rcx
  __int64 v14; // r12
  unsigned int v15; // eax

  v4 = 0;
  if ( (*(_BYTE *)(a1 + 38) & 1) != 0 )
    v4 = *(_DWORD *)(a1 + 32);
  v6 = *(_QWORD *)(a1 + 336);
  v7 = *(_QWORD *)(a1 + 24);
  if ( v7 != qword_FFFFFFFF83E36FC0 )
    pmap_kremove_range_clear((char *)(v7 & 0xFFFFFFFFFFFFC000LL), *(_DWORD *)(a1 + 320));
  v8 = *(_QWORD *)(a1 + 240);
  if ( v8 != 0 )
  {
    do
    {
      if ( v4 != 0 )
      {
        *(_BYTE *)(v8 + 38) |= 1u;
        *(_DWORD *)(v8 + 32) = v4;
      }
      else
      {
        *(_QWORD *)(v8 + 176) = 0;
        a4 = *(unsigned int *)(v8 + 104);
        v15 = *(_DWORD *)(v8 + 104) & 0xFFFFDFFF;
        *(_DWORD *)(v8 + 104) = v15;
        *(_BYTE *)(v8 + 38) &= ~1u;
        if ( (a4 & 8) != 0 )
          *(_DWORD *)(v8 + 104) = v15 | 0x400000;
      }
      v14 = *(_QWORD *)(v8 + 240);
      bufobj_flush_and_release_pending(v8, a2, a3, a4);
      v8 = v14;
    }
    while ( v14 != 0 );
  }
  pbrelvp(a1);
  v9 = *(_QWORD *)(v6 + 176);
  v10 = *(_QWORD *)(a1 + 208);
  if ( v10 != 0 )
  {
    apic_release_resource_refcount(v10);
    *(_QWORD *)(a1 + 208) = 0;
  }
  v11 = *(_QWORD *)(a1 + 216);
  if ( v11 != 0 )
  {
    apic_release_resource_refcount(v11);
    *(_QWORD *)(a1 + 216) = 0;
  }
  _lockmgr_args(a1 + 112, 0x100000, 0, 0, 0, 0, 0, 0);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v9 + 256), 0, 0);
  v12 = *(_QWORD *)(v9 + 272);
  v13 = a1 + 224;
  *(_QWORD *)(a1 + 224) = v12;
  if ( v12 != 0 )
    *(_QWORD *)(v12 + 232) = v13;
  else
    *(_QWORD *)(v9 + 280) = v13;
  *(_QWORD *)(v9 + 272) = a1;
  *(_QWORD *)(a1 + 232) = v9 + 272;
  ++*(_DWORD *)(v9 + 264);
  return mtx_unlock_flags_internal((volatile signed __int64 *)(v9 + 256), 0, 0);
}


//########## 0xffffffff80b81220 ipfw_ip6_check_pkt ##########
// direct callees w/ cred-ish names:
__int64 __fastcall ipfw_ip6_check_pkt(
        __int64 _RDI,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        unsigned __int16 _R9)
{
  unsigned int v6; // r14d
  __int64 v7; // rcx
  __int64 v9; // rax
  unsigned __int64 v11; // rdx
  __int64 v13; // r15
  __int64 v14; // rcx
  __int64 v15; // r14
  int v16; // esi
  __int64 v17; // r12
  int v18; // r15d
  unsigned __int64 v19; // rax
  unsigned int v20; // esi
  unsigned __int16 *v21; // r12
  __int64 v22; // r12
  unsigned __int64 v23; // rax
  __int64 v24; // r12
  unsigned __int64 v25; // rax
  __int64 v26; // rax
  __int64 v27; // rcx
  unsigned __int64 v28; // rsi
  unsigned int v29; // r13d
  __int16 v30; // ax
  int v31; // r12d
  unsigned __int64 v32; // rax
  int v33; // r12d
  unsigned __int64 v34; // rax
  unsigned __int64 v35; // rax
  unsigned __int64 v36; // r12
  __int64 v37; // r13
  int v38; // r12d
  unsigned __int64 v39; // rax
  int v40; // r12d
  unsigned __int64 v41; // rax
  __int64 v42; // rbx
  __int64 v43; // r12
  int v44; // esi
  int v45; // eax
  int v46; // r12d
  unsigned __int64 v47; // rax
  unsigned __int16 v48; // ax
  __int16 v49; // r14
  int v50; // r12d
  unsigned __int64 v51; // rax
  __int64 v52; // r12
  unsigned __int64 v53; // rax
  int v54; // r12d
  unsigned __int64 v55; // rax
  int v56; // r12d
  unsigned __int64 v57; // rax
  int v58; // r12d
  unsigned __int64 v59; // rax
  int v60; // r12d
  unsigned __int64 v61; // rax
  int v62; // r12d
  unsigned __int64 v63; // rax
  __int64 v64; // r12
  unsigned __int32 v65; // eax
  unsigned __int64 v66; // r13
  int v67; // r15d
  __int64 v68; // rdi
  __int64 v71; // rax
  unsigned int v74; // r12d
  unsigned __int8 v75; // al
  __int64 v76; // r13
  unsigned int v77; // r14d
  bool v78; // al
  int v79; // eax
  __int64 v80; // r9
  int v81; // eax
  __int16 v82; // r12
  int v83; // r11d
  unsigned __int16 v84; // r13
  unsigned __int64 v85; // rax
  unsigned __int16 v86; // r12
  bool v87; // r14
  unsigned int v88; // ebx
  unsigned int *v89; // r9
  __int16 v90; // si
  unsigned int *v91; // r9
  int v92; // esi
  unsigned __int64 v93; // rdi
  int v94; // eax
  int v95; // r15d
  unsigned __int16 *v96; // r14
  __int64 v97; // rbx
  _BOOL4 v98; // eax
  unsigned int v99; // r13d
  __int64 v100; // rax
  __int64 v101; // kr00_8
  int v102; // r12d
  int is_self_segment_present_by_hash; // eax
  unsigned int v104; // r12d
  unsigned __int8 *v105; // rbx
  unsigned __int8 *v106; // rax
  __int64 v107; // rcx
  int v108; // eax
  bool v109; // cc
  int v110; // eax
  int v111; // eax
  unsigned int *v112; // rax
  unsigned int v113; // eax
  _DWORD *v114; // rcx
  bool v115; // cf
  unsigned int *v116; // rax
  unsigned int v117; // eax
  unsigned int v118; // eax
  int v119; // ecx
  int v120; // edi
  bool v121; // zf
  unsigned __int16 v122; // cx
  unsigned __int16 v123; // ax
  unsigned __int16 *v124; // rcx
  int v125; // eax
  unsigned __int16 *v126; // rax
  __int64 v127; // rcx
  int v128; // eax
  unsigned int v129; // eax
  __int64 *v130; // r15
  _QWORD *v131; // rbx
  unsigned __int8 *v132; // rcx
  int v133; // eax
  unsigned __int16 v134; // bx
  unsigned __int16 v135; // ax
  int v136; // eax
  int v137; // edx
  unsigned __int8 *v138; // r8
  unsigned int v139; // eax
  unsigned __int8 v140; // al
  __int64 v141; // rdi
  int v142; // edx
  int v143; // edi
  __int64 v144; // rsi
  _DWORD *v145; // rax
  unsigned __int8 *v146; // rdi
  __int64 v147; // rdi
  unsigned __int8 *v148; // rdi
  unsigned __int16 *v149; // rax
  unsigned int v150; // ecx
  int v151; // eax
  int is_sctp_flag_match; // eax
  __int64 v153; // rbx
  int v154; // edx
  int v155; // eax
  int v156; // esi
  unsigned __int64 v157; // rax
  int v158; // eax
  unsigned int v159; // ecx
  int v160; // eax
  int v161; // eax
  unsigned __int16 *v164; // rcx
  unsigned int v165; // ecx
  int v166; // eax
  int v167; // eax
  int v168; // eax
  int v169; // ecx
  int v170; // eax
  int v171; // eax
  int v172; // ecx
  __int64 v173; // rax
  unsigned int v174; // eax
  __int64 *v175; // rax
  unsigned __int64 v176; // r15
  char v177; // si
  int v178; // esi
  __int16 v179; // ax
  int v180; // eax
  int v181; // eax
  unsigned __int64 random; // rax
  int v183; // esi
  unsigned __int64 v184; // rax
  char v185; // al
  __int64 *v186; // rax
  int v187; // ecx
  __int64 v188; // rcx
  unsigned int v189; // ebx
  __int64 v190; // rsi
  __int64 v191; // rdx
  __int64 (__fastcall *v192)(__int64 *, _QWORD, __int64, __int64, __int64); // r15
  __int64 v193; // rax
  __int64 (__fastcall *v194)(__int64, __int64, __int64, __int64, __int64); // rbx
  __int64 v195; // r15
  int is_self_segment_present_in_list; // eax
  unsigned __int16 v197; // bx
  __int64 v198; // rcx
  unsigned int *v199; // rcx
  unsigned __int16 v200; // ax
  int v201; // ebx
  __int64 *v202; // rax
  __int64 *v203; // rax
  __int64 v204; // rax
  int v205; // eax
  unsigned __int8 v206; // al
  int v207; // eax
  _WORD *v208; // rax
  _QWORD *v209; // rax
  bool v211; // zf
  int v212; // r12d
  unsigned int v213; // edi
  __int16 v214; // dx
  unsigned __int16 v215; // cx
  unsigned __int16 v216; // dx
  __int64 *v217; // rax
  __int64 v218; // rcx
  unsigned __int16 v219; // bx
  unsigned __int16 v220; // ax
  __int64 v221; // r11
  int v222; // ecx
  __int64 v223; // r14
  unsigned int v224; // ebx
  unsigned __int8 *v225; // rdi
  __int64 v226; // rsi
  int v227; // eax
  _WORD *v228; // rcx
  _QWORD *v229; // rax
  unsigned int v230; // eax
  int v231; // eax
  unsigned __int16 v232; // ax
  __int64 v233; // rax
  __int64 locked; // rax
  _QWORD *v235; // rdi
  unsigned __int8 v236; // cl
  _QWORD *v237; // rbx
  char *v238; // rax
  int v239; // eax
  int v240; // eax
  int v241; // eax
  __int64 v242; // rax
  unsigned __int64 v243; // rcx
  _WORD *v244; // rcx
  int v245; // eax
  _BOOL4 v246; // eax
  __int64 v247; // r15
  int v249; // esi
  unsigned __int64 v250; // rax
  unsigned __int8 *v251; // rsi
  __int16 v252; // ax
  __int64 v253; // rax
  int v254; // esi
  unsigned __int64 v255; // rax
  unsigned __int8 *v256; // rsi
  unsigned __int64 v257; // rsi
  int v258; // esi
  unsigned __int64 v259; // rax
  __int64 v260; // rax
  __int64 v261; // rbx
  unsigned __int64 v262; // rsi
  __int64 v263; // rdi
  unsigned __int64 v264; // rax
  unsigned __int8 *v265; // r9
  char v266; // r15
  unsigned __int64 v267; // rax
  __int64 v268; // rax
  int v269; // edx
  __int64 v270; // rcx
  int v271; // r8d
  int v272; // r9d
  __int64 v273; // rcx
  __int64 v274; // r8
  __int64 v275; // r9
  unsigned int *v276; // [rsp+0h] [rbp-1B0h]
  unsigned int *v277; // [rsp+8h] [rbp-1A8h]
  unsigned int *v278; // [rsp+10h] [rbp-1A0h]
  unsigned __int64 *v279; // [rsp+18h] [rbp-198h]
  unsigned __int16 v280; // [rsp+24h] [rbp-18Ch]
  unsigned __int16 v281; // [rsp+28h] [rbp-188h]
  unsigned __int16 v282; // [rsp+34h] [rbp-17Ch]
  int v283; // [rsp+38h] [rbp-178h]
  int v284; // [rsp+3Ch] [rbp-174h]
  int v285; // [rsp+40h] [rbp-170h]
  int v286; // [rsp+44h] [rbp-16Ch]
  __int64 v287; // [rsp+48h] [rbp-168h]
  unsigned __int8 *v288; // [rsp+50h] [rbp-160h]
  char v289; // [rsp+58h] [rbp-158h]
  char v290; // [rsp+60h] [rbp-150h]
  unsigned __int16 *v291; // [rsp+68h] [rbp-148h]
  unsigned __int8 v292; // [rsp+7Ch] [rbp-134h]
  unsigned __int64 v293; // [rsp+80h] [rbp-130h]
  int v294; // [rsp+80h] [rbp-130h]
  __int64 v295; // [rsp+88h] [rbp-128h]
  int v296; // [rsp+90h] [rbp-120h]
  int v297; // [rsp+94h] [rbp-11Ch]
  unsigned __int8 *v298; // [rsp+98h] [rbp-118h]
  __int64 v299; // [rsp+A0h] [rbp-110h]
  unsigned __int64 v300; // [rsp+A8h] [rbp-108h]
  unsigned __int64 v301; // [rsp+A8h] [rbp-108h]
  int v302; // [rsp+B4h] [rbp-FCh]
  bool v303; // [rsp+B8h] [rbp-F8h]
  __int16 v304; // [rsp+C4h] [rbp-ECh]
  __int16 v305; // [rsp+C4h] [rbp-ECh]
  int v306; // [rsp+C8h] [rbp-E8h]
  int v307; // [rsp+C8h] [rbp-E8h]
  unsigned int v308; // [rsp+D4h] [rbp-DCh]
  bool v309; // [rsp+D9h] [rbp-D7h]
  bool v310; // [rsp+DAh] [rbp-D6h]
  char v311; // [rsp+DBh] [rbp-D5h]
  bool v312; // [rsp+DEh] [rbp-D2h]
  __int16 v313; // [rsp+E0h] [rbp-D0h]
  __int16 v314; // [rsp+E0h] [rbp-D0h]
  char v315; // [rsp+E8h] [rbp-C8h]
  unsigned __int8 *v316; // [rsp+F0h] [rbp-C0h]
  __int64 v317; // [rsp+F8h] [rbp-B8h]
  __int64 v318; // [rsp+F8h] [rbp-B8h]
  unsigned __int16 v319; // [rsp+100h] [rbp-B0h]
  unsigned __int16 v320; // [rsp+100h] [rbp-B0h]
  int v321; // [rsp+100h] [rbp-B0h]
  unsigned __int16 *v322; // [rsp+108h] [rbp-A8h]
  unsigned __int8 *v323; // [rsp+108h] [rbp-A8h]
  int v324; // [rsp+114h] [rbp-9Ch]
  unsigned __int64 v325; // [rsp+118h] [rbp-98h]
  __int64 v326; // [rsp+118h] [rbp-98h]
  char v327; // [rsp+124h] [rbp-8Ch]
  __int64 v328; // [rsp+128h] [rbp-88h]
  bool v329; // [rsp+137h] [rbp-79h]
  __int64 v330; // [rsp+138h] [rbp-78h]
  unsigned int v331; // [rsp+138h] [rbp-78h]
  unsigned __int16 v332; // [rsp+138h] [rbp-78h]
  unsigned __int16 v333; // [rsp+138h] [rbp-78h]
  unsigned __int16 v334; // [rsp+138h] [rbp-78h]
  unsigned __int16 v335; // [rsp+138h] [rbp-78h]
  int v336; // [rsp+140h] [rbp-70h] BYREF
  int v337; // [rsp+144h] [rbp-6Ch] BYREF
  int v338; // [rsp+148h] [rbp-68h] BYREF
  _DWORD v339[4]; // [rsp+14Ch] [rbp-64h] BYREF
  unsigned int v340; // [rsp+15Ch] [rbp-54h] BYREF
  unsigned int v341; // [rsp+160h] [rbp-50h] BYREF
  int v342; // [rsp+164h] [rbp-4Ch] BYREF
  __int64 v343; // [rsp+168h] [rbp-48h] BYREF
  __int64 v344; // [rsp+170h] [rbp-40h] BYREF
  __int64 v345; // [rsp+178h] [rbp-38h]
  __int64 v346; // [rsp+180h] [rbp-30h]

  v6 = 0;
  v346 = qword_FFFFFFFF83B5C310;
  v328 = _RDI;
  v7 = *(_QWORD *)(_RDI + 64);
  _R8 = *(_QWORD *)(v7 + 16);
  v343 = 0;
  v342 = 0;
  v9 = *(_QWORD *)(_RDI + 24);
  v338 = 0;
  v295 = v9;
  if ( (*(_BYTE *)(v7 + 30) & 0x40) != 0 || dword_FFFFFFFF83DE403C == 0 )
    goto LABEL_631;
  _RBX = _RDI;
  v340 = 0;
  v341 = 0;
  _RDI = v7;
  v308 = 0;
  v11 = *(int *)(v7 + 48);
  v339[0] = 3;
  if ( (*(_BYTE *)v328 & 1) != 0 )
  {
    _RAX = *(_QWORD *)(v328 + 40);
    __asm { movbe   ax, [rax+0Ch] }
    v308 = (unsigned __int16)_RAX;
  }
  v293 = v11;
  if ( (unsigned int)v11 < 0x28 || v308 != 34525 && v308 != 0 || (*(_BYTE *)_R8 & 0xF0) != 0x60 )
  {
    if ( (unsigned int)v11 < 0x14 || (v308 & 0xF7FF) != 0 || (*(_BYTE *)_R8 & 0xF0) != 0x40 )
    {
      v11 = v7;
      v323 = (unsigned __int8 *)_R8;
      v341 = 0;
      v340 = 0;
      *(_BYTE *)(v328 + 87) = 1;
      v289 = 0;
      v296 = 0;
      LOWORD(v324) = 0;
      LODWORD(v15) = 0;
      LODWORD(_R8) = 0;
      v297 = 0;
      v316 = nullptr;
      LODWORD(_RSI) = 0;
      _R13 = 0;
      LOBYTE(v13) = 0;
      v304 = 0;
      v313 = 0;
      _RCX = 0;
      _RDI = 0;
      v327 = 1;
      v315 = 1;
      goto LABEL_96;
    }
    v74 = *(_DWORD *)(_R8 + 12);
    LOBYTE(v13) = *(_BYTE *)(_R8 + 9);
    v75 = 4 * *(_BYTE *)_R8;
    v76 = v75;
    v341 = v74;
    v77 = *(_DWORD *)(_R8 + 16);
    v340 = v77;
    __asm { movbe   r9w, [r8+2] }
    LODWORD(v14) = *(_WORD *)(_R8 + 6) & 0xFF1F;
    if ( (*(_WORD *)(_R8 + 6) & 0xFF1F) != 0 )
    {
      v16 = *(_WORD *)(_R8 + 6) & 0xFF1F;
      v78 = (_WORD)v14 == 256;
      LOBYTE(v14) = (_BYTE)v13 == 6;
      if ( (_BYTE)v13 == 6 && v78 )
        goto LABEL_93;
      _RBX = v328;
      v11 = _RDI;
      _RCX = v76;
      v252 = *(_WORD *)(_R8 + 6) & 0xFF1F;
      v316 = nullptr;
      _R13 = 0;
      _RDI = 0;
LABEL_675:
      LODWORD(_RSI) = _R9;
      v265 = *(unsigned __int8 **)(v11 + 16);
      *(_BYTE *)(_RBX + 87) = 4;
      *(_DWORD *)(_RBX + 76) = _byteswap_ulong(v74);
      *(_DWORD *)(_RBX + 72) = _byteswap_ulong(v77);
      v327 = 0;
      v296 = 1;
      LOWORD(v324) = 0;
      LODWORD(v15) = 0;
      LODWORD(_R8) = 0;
      v297 = 0;
      v304 = 0;
      v313 = __ROL2__(v252, 8);
      v289 = 1;
      v315 = 1;
      v323 = v265;
      goto LABEL_96;
    }
    v314 = *(_WORD *)(_R8 + 6) & 0xFF1F;
    v316 = nullptr;
    if ( (unsigned __int8)v13 <= 0x10u )
    {
      if ( (unsigned __int8)v13 == 1 )
      {
        v11 = _RDI;
        v258 = (unsigned __int8)(v75 + 4);
        if ( *(_DWORD *)(_RDI + 24) < v258 )
        {
          v334 = _R9;
          v259 = mbuf_prepend_reserve(_RDI, v258, _RDI, (unsigned __int8)v13, _R8, _R9);
          _R9 = v334;
          *(_QWORD *)(v328 + 64) = v259;
          if ( v259 == 0 )
            goto LABEL_93;
          _R8 = *(_QWORD *)(v259 + 16);
          _RBX = v328;
          v11 = v259;
        }
        _RCX = v76;
        v260 = (unsigned int)v76;
        _R13 = 0;
        _RDI = 0;
        v316 = (unsigned __int8 *)(_R8 + v260);
        v252 = v314;
        goto LABEL_675;
      }
      v11 = _RDI;
      if ( (unsigned __int8)v13 == 6 )
      {
        v254 = (unsigned __int8)(v75 + 20);
        if ( *(_DWORD *)(_RDI + 24) < v254 )
        {
          v333 = _R9;
          v255 = mbuf_prepend_reserve(_RDI, v254, _RDI, (unsigned __int8)v13, _R8, _R9);
          _R9 = v333;
          *(_QWORD *)(v328 + 64) = v255;
          if ( v255 == 0 )
            goto LABEL_93;
          _R8 = *(_QWORD *)(v255 + 16);
          _RBX = v328;
          v11 = v255;
        }
        _RCX = v76;
        v256 = (unsigned __int8 *)(_R8 + (unsigned int)v76);
        _RDI = *(unsigned __int16 *)v256;
        _R13 = *((_WORD *)v256 + 1);
        v316 = v256;
        *(_BYTE *)(_RBX + 86) = v256[13];
        v252 = v314;
        goto LABEL_675;
      }
      goto LABEL_663;
    }
    if ( (unsigned __int8)v13 == 17 )
    {
LABEL_637:
      v11 = _RDI;
      v249 = (unsigned __int8)(v75 + 8);
      if ( *(_DWORD *)(_RDI + 24) >= v249 )
      {
LABEL_640:
        _RCX = v76;
        v251 = (unsigned __int8 *)(_R8 + (unsigned int)v76);
        _RDI = *(unsigned __int16 *)v251;
        _R13 = *((_WORD *)v251 + 1);
        v252 = v314;
LABEL_674:
        v316 = v251;
        goto LABEL_675;
      }
      v332 = _R9;
      v250 = mbuf_prepend_reserve(_RDI, v249, _RDI, (unsigned __int8)v13, _R8, _R9);
      _R9 = v332;
      *(_QWORD *)(v328 + 64) = v250;
      if ( v250 != 0 )
      {
        _R8 = *(_QWORD *)(v250 + 16);
        _RBX = v328;
        v11 = v250;
        goto LABEL_640;
      }
LABEL_93:
      v6 = 1;
      if ( dword_FFFFFFFF83DE40D8 != 0 )
        j_kprintf_va_log_hdmi_entry((unsigned int)"ipfw: pullup failed\n", v16, v11, v14, _R8, _R9);
      goto LABEL_631;
    }
    if ( (unsigned __int8)v13 != 132 )
    {
      if ( (unsigned __int8)v13 == 136 )
        goto LABEL_637;
      v11 = _RDI;
LABEL_663:
      v252 = *(_WORD *)(_R8 + 6) & 0xFF1F;
      _RCX = v76;
      _RDI = 0;
      _R13 = 0;
      goto LABEL_675;
    }
    _RCX = v75;
    v257 = v75 + 20LL;
    if ( v257 <= v11 )
    {
      v11 = _RDI;
      if ( *(_DWORD *)(_RDI + 24) >= (int)v257 )
      {
LABEL_672:
        v252 = v314;
LABEL_673:
        v251 = (unsigned __int8 *)(_R8 + (unsigned int)v76);
        _RDI = *(unsigned __int16 *)v251;
        _R13 = *((_WORD *)v251 + 1);
        _RBX = v328;
        goto LABEL_674;
      }
    }
    else
    {
      v252 = *(_WORD *)(_R8 + 6) & 0xFF1F;
      LODWORD(v257) = v76 + 12;
      if ( (int)v76 + 12 <= (unsigned int)v11 )
      {
        if ( *(_DWORD *)(_RDI + 24) >= (int)v11 )
        {
          v11 = _RDI;
          goto LABEL_673;
        }
        LODWORD(v257) = v11;
        goto LABEL_670;
      }
      v11 = _RDI;
      if ( *(_DWORD *)(_RDI + 24) >= (int)v257 )
        goto LABEL_673;
    }
    _RDI = v11;
LABEL_670:
    v335 = _R9;
    v264 = mbuf_prepend_reserve(_RDI, v257, v11, _RCX, _R8, _R9);
    _R9 = v335;
    LODWORD(v14) = v328;
    v11 = v264;
    *(_QWORD *)(v328 + 64) = v264;
    if ( v264 == 0 )
      goto LABEL_93;
    _R8 = *(_QWORD *)(v264 + 16);
    _RCX = v76;
    goto LABEL_672;
  }
  v13 = *(unsigned __int8 *)(_R8 + 6);
  v14 = 40;
  v11 = _RDI;
  v15 = 0;
  v322 = (unsigned __int16 *)_R8;
  v304 = 0;
  v317 = 0;
  v319 = 0;
  v324 = 0;
  while ( 2 )
  {
    v16 = (unsigned __int8)v13;
    switch ( (char)v13 )
    {
      case 0:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 2 )
        {
          v52 = v14;
          v53 = mbuf_prepend_reserve(v11, (int)v14 + 2, v11, v14, _R8, _R9);
          v14 = v52;
          v11 = v53;
          *(_QWORD *)(_RBX + 64) = v53;
          if ( v53 == 0 )
            goto LABEL_93;
        }
        v324 |= 2u;
        goto LABEL_55;
      case 4:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 20 )
        {
          v56 = v14;
          v57 = mbuf_prepend_reserve(v11, (int)v14 + 20, v11, v14, _R8, _R9);
          LODWORD(v14) = v56;
          v11 = v57;
          *(_QWORD *)(_RBX + 64) = v57;
          if ( v57 == 0 )
            goto LABEL_93;
        }
        v21 = (unsigned __int16 *)(*(_QWORD *)(v11 + 16) + (unsigned int)v14);
        LOBYTE(v13) = 4;
        goto LABEL_69;
      case 6:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 20 )
        {
          v13 = v14;
          v35 = mbuf_prepend_reserve(v11, (int)v14 + 20, v11, v14, _R8, _R9);
          LODWORD(v14) = v13;
          v11 = v35;
          *(_QWORD *)(_RBX + 64) = v35;
          if ( v35 == 0 )
            goto LABEL_93;
        }
        _RDI = *(_QWORD *)(v11 + 16);
        _RBX = v328;
        LOBYTE(v13) = 6;
        v29 = v14;
        v21 = (unsigned __int16 *)(_RDI + (unsigned int)v14);
        v317 = *v21;
        LODWORD(_R8) = v21[1];
        *(_BYTE *)(v328 + 86) = *((_BYTE *)v21 + 13);
        v319 = _R8;
        v30 = 0;
        goto LABEL_84;
      case 17:
      case -120:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 8 )
        {
          v17 = v13;
          v18 = v14;
          v19 = mbuf_prepend_reserve(v11, (int)v14 + 8, v11, v14, _R8, _R9);
          LODWORD(v14) = v18;
          v13 = v17;
          v11 = v19;
          *(_QWORD *)(_RBX + 64) = v19;
          if ( v19 == 0 )
            goto LABEL_93;
        }
        _RDI = *(_QWORD *)(v11 + 16);
        v20 = v14;
        LODWORD(_R8) = *(unsigned __int16 *)(_RDI + (unsigned int)v14);
        v21 = (unsigned __int16 *)(_RDI + (unsigned int)v14);
        v317 = *v21;
        v319 = v21[1];
        goto LABEL_74;
      case 41:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 40 )
        {
          v31 = v14;
          v32 = mbuf_prepend_reserve(v11, (int)v14 + 40, v11, v14, _R8, _R9);
          LODWORD(v14) = v31;
          v11 = v32;
          *(_QWORD *)(_RBX + 64) = v32;
          if ( v32 == 0 )
            goto LABEL_93;
        }
        v21 = (unsigned __int16 *)(*(_QWORD *)(v11 + 16) + (unsigned int)v14);
        LOBYTE(v13) = 41;
        goto LABEL_69;
      case 43:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 4 )
        {
          v40 = v14;
          v41 = mbuf_prepend_reserve(v11, (int)v14 + 4, v11, v14, _R8, _R9);
          LODWORD(v14) = v40;
          v11 = v41;
          *(_QWORD *)(_RBX + 64) = v41;
          if ( v41 == 0 )
            goto LABEL_93;
        }
        v42 = *(_QWORD *)(v11 + 16);
        v43 = (unsigned int)v14;
        v44 = *(unsigned __int8 *)(v42 + (unsigned int)v14 + 2);
        if ( v44 == 2 )
        {
          v45 = v324 | 0x80;
        }
        else
        {
          v45 = v324;
          if ( *(_BYTE *)(v42 + (unsigned int)v14 + 2) != 0 )
          {
            if ( dword_FFFFFFFF83DE40D8 != 0 )
            {
              v66 = v11;
              v67 = v14;
              j_kprintf_va_log_hdmi_entry(
                (unsigned int)"IPFW2: IPV6 - Unknown Routing Header type(%d)\n",
                v44,
                v11,
                v14,
                _R8,
                _R9);
              v45 = v324;
              LODWORD(v14) = v67;
              v11 = v66;
            }
            if ( dword_FFFFFFFF83DE40DC != 0 )
              goto LABEL_651;
          }
          else
          {
            v45 = v324 | 0x40;
          }
        }
        v13 = *(unsigned __int8 *)(v42 + v43);
        v324 = v45 | 4;
        v29 = v14 + 8 * *(unsigned __int8 *)(v42 + v43 + 1) + 8;
LABEL_81:
        v21 = nullptr;
LABEL_82:
        v30 = 0;
LABEL_83:
        _RBX = v328;
        goto LABEL_84;
      case 44:
        v29 = v14 + 8;
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 8 )
        {
          v46 = v14;
          v47 = mbuf_prepend_reserve(v11, v29, v11, v14, _R8, _R9);
          LODWORD(v14) = v46;
          v11 = v47;
          *(_QWORD *)(_RBX + 64) = v47;
          if ( v47 == 0 )
            goto LABEL_93;
        }
        v330 = v15;
        v324 |= 1u;
        v21 = (unsigned __int16 *)(*(_QWORD *)(v11 + 16) + (unsigned int)v14);
        v13 = *(unsigned __int8 *)v21;
        v48 = v21[1];
        v49 = v48 & 0xF8FF;
        v304 = v48 & 0x100;
        if ( dword_FFFFFFFF82797BB0 != 0 || (v21[1] & 0xF9FF) != 0 )
        {
          _RBX = v328;
          v65 = _byteswap_ulong(*((_DWORD *)v21 + 1));
          v21 = nullptr;
          *(_DWORD *)(v328 + 124) = v65;
          v30 = v49;
          v15 = v330;
        }
        else
        {
          _RBX = v328;
          if ( dword_FFFFFFFF83DE40D8 != 0 )
          {
            v325 = v11;
            j_kprintf_va_log_hdmi_entry(
              (unsigned int)"IPFW2: IPV6 - Invalid Fragment Header\n",
              v16,
              v11,
              v48 & 0x100,
              _R8,
              _R9);
            v11 = v325;
          }
          v30 = v49;
          v15 = v330;
          if ( dword_FFFFFFFF83DE40DC != 0 )
          {
LABEL_651:
            v6 = 1;
            goto LABEL_631;
          }
        }
LABEL_84:
        if ( v21 == nullptr )
        {
          v14 = v29;
          if ( v30 == 0 )
            continue;
        }
        v68 = v29;
        _RSI = *(_QWORD *)(v11 + 16);
        _R13 = v319;
        v316 = (unsigned __int8 *)v21;
        v313 = v30;
        goto LABEL_87;
      case 47:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 4 )
        {
          v60 = v14;
          v61 = mbuf_prepend_reserve(v11, (int)v14 + 4, v11, v14, _R8, _R9);
          LODWORD(v14) = v60;
          v11 = v61;
          *(_QWORD *)(_RBX + 64) = v61;
          if ( v61 == 0 )
            goto LABEL_93;
        }
        v21 = (unsigned __int16 *)(*(_QWORD *)(v11 + 16) + (unsigned int)v14);
        LOBYTE(v13) = 47;
        goto LABEL_69;
      case 50:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 4 )
        {
          v58 = v14;
          v59 = mbuf_prepend_reserve(v11, (int)v14 + 4, v11, v14, _R8, _R9);
          LODWORD(v14) = v58;
          v11 = v59;
          *(_QWORD *)(_RBX + 64) = v59;
          if ( v59 == 0 )
            goto LABEL_93;
        }
        v324 |= 0x10u;
        v21 = (unsigned __int16 *)(*(_QWORD *)(v11 + 16) + (unsigned int)v14);
        LOBYTE(v13) = 50;
        goto LABEL_69;
      case 51:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 2 )
        {
          v24 = v14;
          v25 = mbuf_prepend_reserve(v11, (int)v14 + 2, v11, v14, _R8, _R9);
          v14 = v24;
          v11 = v25;
          *(_QWORD *)(_RBX + 64) = v25;
          if ( v25 == 0 )
            goto LABEL_93;
        }
        v26 = (unsigned int)v14;
        _RDI = v14;
        v27 = *(_QWORD *)(v11 + 16);
        v324 |= 8u;
        v28 = v11;
        v29 = _RDI + 4 * *(unsigned __int8 *)(v27 + v26 + 1) + 8;
        goto LABEL_56;
      case 58:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 8 )
        {
          v33 = v14;
          v34 = mbuf_prepend_reserve(v11, (int)v14 + 8, v11, v14, _R8, _R9);
          LODWORD(v14) = v33;
          v11 = v34;
          *(_QWORD *)(_RBX + 64) = v34;
          if ( v34 == 0 )
            goto LABEL_93;
        }
        _RDI = *(_QWORD *)(v11 + 16);
        v20 = v14;
        LOBYTE(v13) = 58;
        v15 = *(unsigned __int8 *)(_RDI + (unsigned int)v14);
        v21 = (unsigned __int16 *)(_RDI + (unsigned int)v14);
        goto LABEL_74;
      case 59:
        v21 = v322;
        v30 = 0;
        v29 = v14;
        goto LABEL_84;
      case 60:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 2 )
        {
          v22 = v14;
          v23 = mbuf_prepend_reserve(v11, (int)v14 + 2, v11, v14, _R8, _R9);
          v14 = v22;
          v11 = v23;
          *(_QWORD *)(_RBX + 64) = v23;
          if ( v23 == 0 )
            goto LABEL_93;
        }
        v324 |= 0x20u;
LABEL_55:
        v26 = (unsigned int)v14;
        _RDI = v14;
        v27 = *(_QWORD *)(v11 + 16);
        v28 = v11;
        v29 = _RDI + 8 * *(unsigned __int8 *)(v27 + v26 + 1) + 8;
LABEL_56:
        v13 = *(unsigned __int8 *)(v27 + v26);
        v11 = v28;
        goto LABEL_81;
      case 89:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 2 )
        {
          v50 = v14;
          v51 = mbuf_prepend_reserve(v11, (int)v14 + 2, v11, v14, _R8, _R9);
          LODWORD(v14) = v50;
          v11 = v51;
          *(_QWORD *)(_RBX + 64) = v51;
          if ( v51 == 0 )
            goto LABEL_93;
        }
        v21 = (unsigned __int16 *)(*(_QWORD *)(v11 + 16) + (unsigned int)v14);
        LOBYTE(v13) = 89;
        goto LABEL_69;
      case 103:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 4 )
        {
          v54 = v14;
          v55 = mbuf_prepend_reserve(v11, (int)v14 + 4, v11, v14, _R8, _R9);
          LODWORD(v14) = v54;
          v11 = v55;
          *(_QWORD *)(_RBX + 64) = v55;
          if ( v55 == 0 )
            goto LABEL_93;
        }
        v21 = (unsigned __int16 *)(*(_QWORD *)(v11 + 16) + (unsigned int)v14);
        LOBYTE(v13) = 103;
        goto LABEL_69;
      case 112:
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 8 )
        {
          v62 = v14;
          v63 = mbuf_prepend_reserve(v11, (int)v14 + 8, v11, v14, _R8, _R9);
          LODWORD(v14) = v62;
          v11 = v63;
          *(_QWORD *)(_RBX + 64) = v63;
          if ( v63 == 0 )
            goto LABEL_93;
        }
        v64 = *(_QWORD *)(v11 + 16);
        v20 = v14;
        if ( (*(_BYTE *)(v64 + (unsigned int)v14) & 0xF) != 1 )
          goto LABEL_651;
        v21 = (unsigned __int16 *)((unsigned int)v14 + v64);
        LOBYTE(v13) = 112;
LABEL_74:
        v30 = 0;
        v29 = v20;
        goto LABEL_83;
      case -124:
        v261 = (unsigned int)v14;
        v262 = (unsigned int)v14 + 20LL;
        if ( v262 > v293 && (LODWORD(v262) = v14 + 12, (unsigned __int64)(unsigned int)v14 + 12 <= v293) )
        {
          if ( *(_DWORD *)(v11 + 24) >= (int)v293 )
            goto LABEL_681;
          v263 = v11;
          LODWORD(v262) = v293;
        }
        else
        {
          if ( *(_DWORD *)(v11 + 24) >= (int)v262 )
            goto LABEL_681;
          v263 = v11;
        }
        v266 = v15;
        v15 = v14;
        v267 = mbuf_prepend_reserve(v263, v262, v11, v14, _R8, _R9);
        LODWORD(v14) = v328;
        v11 = v267;
        *(_QWORD *)(v328 + 64) = v267;
        if ( v267 == 0 )
          goto LABEL_93;
        v14 = v15;
        LOBYTE(v15) = v266;
LABEL_681:
        _RSI = *(_QWORD *)(v11 + 16);
        v68 = v14;
        LOBYTE(v13) = -124;
        v313 = 0;
        _R13 = *(_WORD *)(_RSI + v261 + 2);
        v316 = (unsigned __int8 *)(_RSI + v261);
        v268 = *(unsigned __int16 *)(_RSI + v261);
        _RBX = v328;
        v317 = v268;
LABEL_87:
        *(_BYTE *)(_RBX + 87) = 6;
        v323 = (unsigned __int8 *)_RSI;
        LODWORD(v15) = (unsigned __int8)v15;
        v297 = 1;
        v289 = 0;
        v296 = 0;
        v315 = 0;
        LOBYTE(_R8) = 1;
        v71 = *(_QWORD *)(_RSI + 8);
        *(_QWORD *)(_RBX + 112) = *(_QWORD *)(_RSI + 16);
        *(_QWORD *)(_RBX + 104) = v71;
        _RAX = *(_QWORD *)(_RSI + 24);
        *(_QWORD *)(_RBX + 96) = *(_QWORD *)(_RSI + 32);
        *(_QWORD *)(_RBX + 88) = _RAX;
        _RCX = v68;
        _RDI = v317;
        *(_DWORD *)(_RBX + 120) = _byteswap_ulong(*(_DWORD *)_RSI);
        __asm { movbe   ax, [rsi+4] }
        LODWORD(_RSI) = (unsigned __int16)_RAX + 40;
        v327 = 1;
LABEL_96:
        *(_BYTE *)(_RBX + 85) = v13;
        __asm
        {
          movbe   [rbx+52h], di
          movbe   [rbx+50h], r13w
        }
        v79 = v293;
        LOWORD(v80) = *(unsigned __int8 *)(v11 + 64);
        *(_BYTE *)(_RBX + 84) = v80;
        if ( (int)_RSI < (int)v293 )
          v79 = _RSI;
        v294 = v79;
        if ( dword_FFFFFFFF83DE403C == 0 )
        {
          v6 = 0;
          goto LABEL_631;
        }
        v81 = 0;
        v292 = _R8;
        v326 = v11;
        v299 = _RCX;
        v331 = _RSI;
        if ( (*(_BYTE *)_RBX & 0x20) != 0 )
        {
          if ( *(_DWORD *)(_RBX + 16) == dword_FFFFFFFF83DE4058 )
          {
            v81 = *(_DWORD *)(_RBX + 4);
          }
          else
          {
            v82 = _RDI;
            v81 = ipfw_rule_bsearch(&qword_FFFFFFFF83DE4050, *(_DWORD *)(_RBX + 8), *(_DWORD *)(_RBX + 12));
            LOWORD(_RDI) = v82;
          }
        }
        v83 = dword_FFFFFFFF83DE405C;
        if ( v81 >= dword_FFFFFFFF83DE405C )
        {
LABEL_628:
          j_kprintf_va_log_hdmi_entry(
            (unsigned int)"ipfw: ouch!, skip past end of rules, denying packet\n",
            _RSI,
            v11,
            _RCX,
            _R8,
            (_WORD)v80);
          v6 = 1;
          goto LABEL_629;
        }
        v320 = _R13;
        v84 = __ROL2__(_R13, 8);
        v306 = v81;
        v85 = _RBX;
        v291 = nullptr;
        v290 = v13;
        v86 = __ROL2__(_RDI, 8);
        v281 = v84;
        v280 = v86;
        v303 = (unsigned int)v15 >= 0xCA;
        v87 = (v15 & 0xFD) != 128 && (_DWORD)v15 != 139;
        v305 = v313 | v304;
        v88 = v331;
        v312 = v313 == 0 && (_BYTE)v13 == 1;
        v329 = v313 == 0 && (_BYTE)v13 == 6;
        v311 = (v313 == 0) & ((_BYTE)v13 == 58) & v292;
        v89 = &v341;
        v309 = v313 == 0 && ((_BYTE)v13 == 17 || (_BYTE)v13 == 0x88 || (_BYTE)v13 == 6 || (_BYTE)v13 == 0x84);
        v90 = 16;
        if ( v315 != 0 )
          v90 = 4;
        v282 = v90;
        v298 = (unsigned __int8 *)(v85 + 104);
        if ( v327 != 0 )
          v89 = (unsigned int *)(v85 + 104);
        v278 = v89;
        v91 = &v340;
        v288 = (unsigned __int8 *)(v85 + 88);
        if ( v327 != 0 )
          v91 = (unsigned int *)(v85 + 88);
        v92 = v320;
        v321 = 0;
        v277 = v91;
        v284 = v92;
        v283 = (unsigned __int16)_RDI;
        v286 = v84;
        v287 = v85 + 72;
        _R8 = 262;
        v279 = (unsigned __int64 *)(v85 + 40);
        v93 = v85;
        v310 = (v313 & 0xF8FF) != 0 || !(((_DWORD)v299 != 0) & v292) || (_BYTE)v13 == 58 && (v303 || v87);
        v302 = (unsigned __int8)v13;
        v80 = v85 + 76;
        v285 = v86;
        v94 = v306;
        v276 = (unsigned int *)v80;
        while ( 1 )
        {
          v337 = 0;
          _RSI = *(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v94);
          _RCX = (unsigned int)dword_FFFFFFFF83DE40E0;
          LODWORD(v11) = *(unsigned __int8 *)(_RSI + 6);
          if ( !_bittest((const int *)&_RCX, v11) )
          {
            v95 = *(unsigned __int16 *)(_RSI + 2);
            if ( *(_WORD *)(_RSI + 2) != 0 )
              break;
          }
LABEL_114:
          if ( ++v94 >= v83 )
            goto LABEL_628;
        }
        v80 = v88;
        v96 = (unsigned __int16 *)(_RSI + 48);
        v97 = v93;
        v307 = v94;
        v98 = false;
        v318 = _RSI;
        while ( 2 )
        {
          v11 = *((unsigned __int8 *)v96 + 1);
          v99 = *((_BYTE *)v96 + 1) & 0x3F;
          if ( v98 )
          {
            v98 = (v11 & 0x40) != 0;
            goto LABEL_119;
          }
          LOBYTE(v100) = *(_BYTE *)v96;
          v101 = _RCX;
          LODWORD(_RCX) = v80;
          switch ( *(_BYTE *)v96 )
          {
            case 0:
              goto LABEL_217;
            case 1:
              if ( v327 != 0 )
                goto LABEL_499;
              v102 = *((_DWORD *)v96 + 1) == v341;
              goto LABEL_609;
            case 2:
            case 6:
              v102 = 0;
              if ( v327 == 0 )
              {
                v121 = (_BYTE)v100 == 6;
                v112 = &v341;
                if ( v121 )
                  v112 = &v340;
                if ( v99 >= 2 )
                {
                  v113 = *v112;
                  LODWORD(v11) = v99 - 1;
                  v114 = v96 + 2;
                  do
                  {
                    LODWORD(_RSI) = *v114;
                    v93 = v113 & v114[1];
                    if ( *v114 == (_DWORD)v93 )
                      break;
                    v114 += 2;
                    v115 = (unsigned int)v11 < 3;
                    LODWORD(v11) = v11 - 2;
                  }
                  while ( !v115 );
                  v102 = _RSI == v93;
                }
              }
              goto LABEL_609;
            case 3:
              if ( v327 != 0 )
                goto LABEL_270;
              v213 = v341;
              goto LABEL_472;
            case 4:
            case 8:
              v102 = 0;
              if ( v327 == 0 )
              {
                v121 = (_BYTE)v100 == 8;
                v116 = v276;
                if ( v121 )
                  v116 = (unsigned int *)v287;
                v117 = *v116;
                v115 = v117 < *((_DWORD *)v96 + 1);
                v118 = v117 - *((_DWORD *)v96 + 1);
                if ( !v115 && v118 < v96[1] )
                  v102 = (*(_DWORD *)&v96[2 * (v118 >> 5) + 4] >> v118) & 1;
              }
              goto LABEL_609;
            case 5:
              if ( v327 != 0 )
                goto LABEL_499;
              v102 = *((_DWORD *)v96 + 1) == v340;
              goto LABEL_609;
            case 7:
              if ( v327 != 0 )
                goto LABEL_257;
              v213 = v340;
LABEL_472:
              is_self_segment_present_by_hash = sce_sbl_authmgr_is_self_segment_present_by_hash(v213);
              goto LABEL_473;
            case 9:
            case 0xA:
              v102 = 0;
              if ( v309 )
              {
                v121 = (_BYTE)v100 == 9;
                v123 = v281;
                if ( v121 )
                  v123 = v280;
                if ( v99 >= 2 )
                {
                  v124 = v96 + 3;
                  LODWORD(v11) = *((_BYTE *)v96 + 1) & 0x3F;
                  do
                  {
                    v102 = 0;
                    if ( v123 >= *(v124 - 1) )
                      v102 = v123 <= *v124;
                    if ( v102 != 0 )
                      break;
                    v124 += 2;
                    v109 = (unsigned int)v11 <= 2;
                    LODWORD(v11) = v11 - 1;
                  }
                  while ( !v109 );
                }
              }
              goto LABEL_609;
            case 0xB:
              LOWORD(v161) = v302;
              goto LABEL_347;
            case 0xC:
              v102 = 0;
              if ( (*(_BYTE *)v97 & 1) != 0 )
              {
                v145 = (_DWORD *)*v279;
                if ( *((_DWORD *)v96 + 1) == (*(_DWORD *)*v279 & *((_DWORD *)v96 + 4))
                  && *((_DWORD *)v96 + 2) == (v145[1] & *((_DWORD *)v96 + 5)) )
                {
                  v102 = *((_DWORD *)v96 + 3) == (v145[2] & *((_DWORD *)v96 + 6));
                }
              }
              goto LABEL_609;
            case 0xD:
              v102 = 0;
              if ( (*(_BYTE *)v97 & 1) != 0 && v99 >= 2 )
              {
                v149 = v96 + 3;
                v150 = *((_BYTE *)v96 + 1) & 0x3F;
                do
                {
                  LODWORD(v11) = *(v149 - 1);
                  v102 = 0;
                  if ( v308 >= (unsigned int)v11 )
                  {
                    LODWORD(v11) = *v149;
                    v102 = v308 <= (unsigned int)v11;
                  }
                  if ( v102 != 0 )
                    break;
                  v149 += 2;
                  v109 = v150-- <= 2;
                }
                while ( !v109 );
              }
              goto LABEL_609;
            case 0xE:
              v102 = *(_DWORD *)v97 & 1;
              goto LABEL_609;
            case 0xF:
              v102 = v295 == 0;
              goto LABEL_609;
            case 0x10:
              v102 = v313 != 0;
              goto LABEL_609;
            case 0x11:
              v141 = *(_QWORD *)(v326 + 32);
              goto LABEL_352;
            case 0x12:
              v141 = v295;
LABEL_352:
              is_self_segment_present_by_hash = ipfw_table_lookup_addr_match(v141, (__int64)v96, (__int64)&v337);
              goto LABEL_473;
            case 0x13:
              v147 = v295;
              if ( v295 == 0 )
                v147 = *(_QWORD *)(v326 + 32);
              v102 = ipfw_table_lookup_addr_match(v147, (__int64)v96, (__int64)&v337);
              goto LABEL_608;
            case 0x14:
              v102 = 0;
              if ( v327 != 0 )
                goto LABEL_609;
              v169 = 255;
              v170 = (4 * *v323) & 0x3C;
              if ( (unsigned __int8)v170 < 0x15u )
                goto LABEL_540;
              v171 = v170 - 20;
              v11 = (unsigned __int64)(v323 + 20);
              v172 = 0;
              while ( 2 )
              {
                v93 = *(unsigned __int8 *)v11;
                if ( (_DWORD)v93 == 1 )
                {
                  LODWORD(_RSI) = 1;
                  goto LABEL_323;
                }
                if ( *(_BYTE *)v11 != 0 )
                {
                  LODWORD(_RSI) = *(unsigned __int8 *)(v11 + 1);
                  if ( *(_BYTE *)(v11 + 1) == 0 || v171 < (unsigned int)_RSI )
                    goto LABEL_499;
                  if ( *(unsigned __int8 *)v11 > 0x82u )
                  {
                    if ( (_DWORD)v93 == 137 )
                    {
                      v172 |= 2u;
                    }
                    else if ( (_DWORD)v93 == 131 )
                    {
                      v172 |= 1u;
                    }
                  }
                  else if ( (_DWORD)v93 == 7 )
                  {
                    v172 |= 4u;
                  }
                  else if ( (_DWORD)v93 == 68 )
                  {
                    v172 |= 8u;
                  }
LABEL_323:
                  v93 = (unsigned int)_RSI;
                  v11 += (unsigned int)_RSI;
                  v109 = v171 <= (int)_RSI;
                  v171 -= _RSI;
                  if ( v109 )
                    break;
                  continue;
                }
                break;
              }
              v169 = (unsigned __int8)~(_BYTE)v172;
LABEL_540:
              v230 = v96[1];
              if ( (v230 & v169) == 0 )
                v102 = ((v230 >> 8) & ~v169) == 0;
              goto LABEL_609;
            case 0x15:
              goto LABEL_146;
            case 0x16:
            case 0x19:
              if ( v327 != 0 )
                goto LABEL_499;
              if ( (_BYTE)v100 == 25 )
              {
                LOWORD(_RCX) = v323[8];
LABEL_146:
                if ( v99 == 1 )
                {
LABEL_465:
                  v102 = 0;
                  v211 = v96[1] == (unsigned __int16)_RCX;
                  goto LABEL_466;
                }
              }
              else
              {
                _RAX = v323;
                __asm { movbe   cx, [rax+4] }
                if ( v99 == 1 )
                  goto LABEL_465;
              }
              if ( (*((_BYTE *)v96 + 1) & 0x3F) == 0 )
                goto LABEL_148;
              v208 = v96 + 3;
              LODWORD(v11) = *((_BYTE *)v96 + 1) & 0x3F;
              do
              {
                v102 = 0;
                if ( (unsigned __int16)_RCX >= *(v208 - 1) )
                  v102 = (unsigned __int16)_RCX <= *v208;
                if ( v102 != 0 )
                  break;
                v208 += 2;
                v109 = (unsigned int)v11 <= 2;
                LODWORD(v11) = v11 - 1;
              }
              while ( !v109 );
              goto LABEL_609;
            case 0x17:
              v102 = 0;
              if ( v327 != 0 )
                goto LABEL_609;
              v151 = v323[1];
              goto LABEL_308;
            case 0x18:
              if ( v327 != 0 )
                goto LABEL_499;
              LOWORD(v161) = v323[1] & 0xE0;
              goto LABEL_347;
            case 0x1A:
              if ( v327 != 0 )
                goto LABEL_499;
              v161 = *v323 >> 4;
              goto LABEL_347;
            case 0x1B:
            case 0x1C:
            case 0x3E:
              v102 = 0;
              if ( v313 != 0 || v290 != 6 && v302 != 17 && v302 != 136 )
                goto LABEL_609;
              is_self_segment_present_by_hash = check_uidgid((unsigned __int8 *)v96, v97, &v342, &v343);
LABEL_473:
              v80 = v331;
              _R8 = 262;
              v102 = is_self_segment_present_by_hash;
              goto LABEL_609;
            case 0x1D:
              if ( !v329 )
                goto LABEL_499;
              v102 = (v316[13] & 0x16) != 2;
              goto LABEL_609;
            case 0x1E:
              v102 = 0;
              if ( !v329 )
                goto LABEL_609;
              v151 = v316[13];
LABEL_308:
              v165 = v96[1];
              v166 = v151 ^ 0xFF;
              if ( (v166 & v165) == 0 )
                v102 = ((v165 >> 8) & ~v166) == 0;
              goto LABEL_609;
            case 0x1F:
              if ( !v329 )
                goto LABEL_499;
              _RAX = v316;
              __asm { movbe   ax, [rax+0Eh] }
              if ( v99 == 1 )
              {
                v102 = 0;
                v211 = v96[1] == _AX;
                goto LABEL_466;
              }
              if ( (*((_BYTE *)v96 + 1) & 0x3F) == 0 )
                goto LABEL_148;
              v164 = v96 + 3;
              LODWORD(v11) = *((_BYTE *)v96 + 1) & 0x3F;
              do
              {
                v102 = 0;
                if ( _AX >= *(v164 - 1) )
                  v102 = _AX <= *v164;
                if ( v102 != 0 )
                  break;
                v164 += 2;
                v109 = (unsigned int)v11 <= 2;
                LODWORD(v11) = v11 - 1;
              }
              while ( !v109 );
              goto LABEL_609;
            case 0x20:
              if ( !v329 )
                goto LABEL_499;
              v102 = *((_DWORD *)v96 + 1) == *((_DWORD *)v316 + 1);
              goto LABEL_609;
            case 0x21:
              if ( !v329 )
                goto LABEL_499;
              v102 = *((_DWORD *)v96 + 1) == *((_DWORD *)v316 + 2);
              goto LABEL_609;
            case 0x22:
              v102 = 0;
              if ( v312 )
              {
                v174 = *v316;
                if ( v174 <= 0x28 )
                  v102 = (*((_DWORD *)v96 + 1) >> v174) & 1;
              }
              goto LABEL_609;
            case 0x23:
              if ( !v329 || v316 == nullptr )
                goto LABEL_499;
              v156 = v299 + 4 * ((*((_DWORD *)v316 + 3) >> 4) & 0xF);
              v157 = v326;
              if ( *(_DWORD *)(v326 + 24) < v156 )
              {
                v157 = mbuf_prepend_reserve(v326, v156, v11, v299, 262, (unsigned __int16)v80);
                *(_QWORD *)(v97 + 64) = v157;
                if ( v157 == 0 )
                  goto LABEL_93;
              }
              v326 = v157;
              v102 = 0;
              v323 = *(unsigned __int8 **)(v157 + 16);
              v316 = &v323[(unsigned int)v299];
              v158 = ipfw_ip_opts_scan_flags((__int64)v316, 0);
              v159 = v96[1];
              v160 = v158 ^ 0xFF;
              if ( (v159 & v160) == 0 )
                v102 = ((v159 >> 8) & ~v160) == 0;
              goto LABEL_608;
            case 0x24:
              v102 = 1;
              if ( v295 != 0 )
                goto LABEL_609;
              v153 = *(_QWORD *)(v326 + 32);
              if ( v153 == 0 )
                goto LABEL_430;
              v154 = *(unsigned __int8 *)(v328 + 84);
              if ( v315 != 0 )
              {
                v155 = sceKernelMapWavefrontAccessInfo(v154, v341, 1, 0, (__int64)&v344);
                v121 = v153 == v344;
                v97 = v328;
                v102 = v155 == 0 && v121;
              }
              else
              {
                v239 = ipfw_check_in6_addr_is_local(v298, v153, v154);
                v97 = v328;
                v102 = v239;
              }
              goto LABEL_608;
            case 0x25:
              if ( (_DWORD)v299 == 0 )
                goto LABEL_499;
              v102 = 1;
              if ( v295 != 0 )
                goto LABEL_609;
              v142 = *(unsigned __int8 *)(v97 + 84);
              if ( v315 != 0 )
              {
                v143 = v341;
                v144 = 0;
                goto LABEL_410;
              }
              v225 = v298;
              v226 = 0;
              goto LABEL_559;
            case 0x26:
            case 0x2C:
              if ( LOWORD(v339[0]) == 3 || HIWORD(v339[0]) != 0 && HIWORD(v339[0]) != v96[1] )
              {
                v126 = (unsigned __int16 *)ipfw_dyn_build_canonical_key(
                                             v97,
                                             (__int64)v316,
                                             v294,
                                             (__int64)v96,
                                             (__int64)v339);
                if ( v126 != nullptr )
                {
                  v99 = 0;
                  v102 = 1;
                  v291 = v126;
                  v318 = (__int64)v126;
                  v307 = v339[3];
                  v127 = *v126;
                  v96 = &v126[2 * v127 + 24];
                  v95 = v126[1] - (_DWORD)v127;
                  goto LABEL_608;
                }
                v100 = *(unsigned __int8 *)v96;
                v80 = v331;
                _R8 = 262;
                v291 = nullptr;
              }
              v102 = 1;
              if ( (_BYTE)v100 == 44 )
                v95 = 0;
              goto LABEL_609;
            case 0x27:
            case 0x28:
              if ( (unsigned int)ipfw_dyn_lookup_or_create(
                                   (__int64)&qword_FFFFFFFF83DE4050,
                                   v318,
                                   (char *)v96,
                                   v97,
                                   (__int64)v316,
                                   v294,
                                   (__int64)v339,
                                   v337) != 0 )
              {
                v338 = 1;
                v95 = 0;
                v102 = 1;
                goto LABEL_142;
              }
              v102 = 1;
              goto LABEL_608;
            case 0x2A:
              ipfw_rule_dump_action_format(
                (__int64)&qword_FFFFFFFF83DE4050,
                (unsigned __int16 *)v318,
                v299,
                v97,
                v326,
                v295,
                v305,
                v337,
                v323);
              v80 = v331;
              _R8 = 262;
              v102 = 1;
              goto LABEL_609;
            case 0x2B:
              random = lcg_next_random();
              v80 = v331;
              _R8 = 262;
              v102 = random < *((unsigned int *)v96 + 1);
              goto LABEL_609;
            case 0x2D:
              goto LABEL_375;
            case 0x2E:
              v11 = v326;
              goto LABEL_291;
            case 0x2F:
              if ( ((v313 == 0) & ((_DWORD)v299 != 0) & (unsigned __int8)v289) == 0 )
                goto LABEL_225;
              v11 = v326;
              if ( v290 == 1 && (*v316 > 0x28u || ((1 << *v316) & 0x2A500) == 0) )
              {
                if ( v292 == 0 )
                  goto LABEL_291;
              }
              else
              {
                if ( (*(_BYTE *)(v326 + 29) & 0x30) == 0 && (_byteswap_ulong(v340) & 0xF0000000) != 0xE0000000 )
                {
                  wlan_pcie_rx_frame_teardown(v97, v96[1]);
                  v80 = v331;
                  v11 = *(_QWORD *)(v97 + 64);
                  _R8 = 262;
                }
LABEL_226:
                if ( v310 )
                  goto LABEL_291;
              }
              if ( (*(_BYTE *)(v11 + 29) & 0x30) == 0 && *v288 != 0xFF )
              {
                v137 = v96[1];
                if ( *(_BYTE *)v96 == 47 )
                {
                  v138 = v323;
                  if ( (unsigned __int16)v137 < 0xDu )
                  {
                    v137 = *((_DWORD *)&qword_FFFFFFFF81A56E08 + v96[1]);
                    goto LABEL_561;
                  }
                  v235 = *(_QWORD **)(v97 + 64);
                  v137 = 1;
LABEL_582:
                  netinet6_ip6_fastpath_icmp6_stat_dispatch((__int64)v235, 1, v137, 0);
                }
                else
                {
                  v138 = v323;
LABEL_561:
                  v235 = *(_QWORD **)(v97 + 64);
                  if ( v137 == 256 )
                  {
                    if ( *(_BYTE *)(v97 + 85) == 6 )
                    {
                      v236 = v138[(unsigned int)v299 + 13];
                      if ( (v236 & 4) == 0 )
                      {
                        v237 = *(_QWORD **)(v97 + 64);
                        v238 = ip6_cksum_pseudo_hdr_build(
                                 v287,
                                 _byteswap_ulong(*(_DWORD *)&v138[(unsigned int)v299 + 4]),
                                 _byteswap_ulong(*(_DWORD *)&v138[(unsigned int)v299 + 8]),
                                 v236 | 4u);
                        v235 = v237;
                        if ( v238 != nullptr )
                        {
                          ip6_output((_DWORD)v238, 0, 0, 0, 0, 0, 0);
                          v235 = v237;
                        }
                      }
                      mbuf_chain_free_list(v235);
                      v97 = v328;
                      goto LABEL_583;
                    }
                  }
                  else if ( (unsigned int)(v137 - 258) <= 0xFFFFFFFD )
                  {
                    goto LABEL_582;
                  }
                  mbuf_chain_free_list(v235);
                }
LABEL_583:
                v80 = v331;
                _R8 = 262;
                v11 = 0;
                *(_QWORD *)(v97 + 64) = 0;
              }
LABEL_291:
              v111 = 1;
              v326 = v11;
LABEL_292:
              v338 = 1;
LABEL_293:
              v321 = v111;
LABEL_294:
              v102 = 0;
              v95 = 0;
              goto LABEL_609;
            case 0x30:
              goto LABEL_480;
            case 0x31:
              __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
              __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80 + 8, v294);
              if ( qword_FFFFFFFF82B0C340 != *(_DWORD *)(v318 + 16) )
                *(_DWORD *)(v318 + 16) = qword_FFFFFFFF82B0C340;
              v134 = v96[1];
              if ( v134 != 0 )
              {
                v135 = v96[1];
                if ( *(_DWORD *)(v318 + 24) == dword_FFFFFFFF83DE4058 )
                {
                  v136 = *(_DWORD *)(v318 + 28);
                  goto LABEL_515;
                }
              }
              else
              {
                v135 = *(_WORD *)(qword_FFFFFFFF83DE4068 + ((__int64)v337 << 6) + 10);
              }
              LODWORD(_RSI) = *(unsigned __int16 *)(v318 + 4) + 1;
              if ( v135 > (unsigned int)_RSI )
                LODWORD(_RSI) = v135;
              if ( qword_FFFFFFFF83DE4070 != 0 )
              {
                v136 = *(_DWORD *)(qword_FFFFFFFF83DE4070 + 4LL * (unsigned int)_RSI);
                if ( v134 == 0 )
                  goto LABEL_515;
LABEL_514:
                *(_DWORD *)(v318 + 24) = dword_FFFFFFFF83DE4058;
                *(_DWORD *)(v318 + 28) = v136;
                goto LABEL_515;
              }
              v136 = ipfw_rule_bsearch(&qword_FFFFFFFF83DE4050, _RSI, 0);
              v80 = v331;
              _R8 = 262;
              if ( v134 != 0 )
                goto LABEL_514;
LABEL_515:
              v97 = v328;
              v221 = qword_FFFFFFFF83DE4050;
              v222 = dword_FFFFFFFF83DE405C - 1;
              if ( v136 >= dword_FFFFFFFF83DE405C - 1 )
                goto LABEL_594;
              LODWORD(v11) = dword_FFFFFFFF83DE40E0;
              v223 = v328;
              v224 = v80;
              _RSI = v222 - (__int64)v136;
              v93 = 0;
              while ( _bittest(
                        (const int *)&v11,
                        *(unsigned __int8 *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v136 + 8 * v93) + 6LL)) )
              {
                if ( _RSI == ++v93 )
                  goto LABEL_591;
              }
              goto LABEL_592;
            case 0x32:
            case 0x33:
              LODWORD(v11) = v307 + 1;
              *(_DWORD *)(v97 + 16) = dword_FFFFFFFF83DE4058;
              *(_DWORD *)(v97 + 4) = v307 + 1;
              *(_DWORD *)(v97 + 12) = *(_DWORD *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 20LL) + 1;
              *(_DWORD *)(v97 + 8) = *(unsigned __int16 *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 4LL);
              *(_BYTE *)v97 |= 0x20u;
              v125 = v96[1];
              if ( v96[1] == 0 )
                v125 = *(_DWORD *)(qword_FFFFFFFF83DE4068 + ((unsigned __int64)(unsigned int)v337 << 6) + 4);
              *(_DWORD *)(v97 + 20) = v125;
              if ( *(_BYTE *)v96 == 50 )
              {
                v125 |= 0x8000000u;
                *(_DWORD *)(v97 + 20) = v125;
              }
              if ( dword_FFFFFFFF827976A0 != 0 )
                *(_DWORD *)(v97 + 20) = v125 | 0x40000000;
              v111 = 4;
              goto LABEL_292;
            case 0x34:
            case 0x35:
              v119 = *(_DWORD *)v97;
              if ( (*(_DWORD *)v97 & 1) != 0 )
                goto LABEL_499;
              LODWORD(_RSI) = v307;
              v338 = 1;
              v120 = 0;
              v121 = *(_BYTE *)v96 == 52;
              *(_DWORD *)(v97 + 16) = dword_FFFFFFFF83DE4058;
              *(_DWORD *)(v97 + 4) = v307 + 1;
              *(_DWORD *)(v97 + 12) = *(_DWORD *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 20LL) + 1;
              LODWORD(v11) = *(unsigned __int16 *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 4LL);
              *(_DWORD *)(v97 + 8) = v11;
              *(_DWORD *)v97 = v119 | 0x20;
              v122 = v96[1];
              if ( v122 == 0 )
              {
                v11 = (unsigned __int64)(unsigned int)v337 << 6;
                v122 = *(_WORD *)(qword_FFFFFFFF83DE4068 + v11 + 8);
              }
              LOBYTE(v120) = v121;
              v93 = v120 ^ 3u;
              *(_DWORD *)(v97 + 20) = v122;
              v321 = v93;
              goto LABEL_294;
            case 0x36:
              v181 = *(_DWORD *)v97;
              if ( (*(_DWORD *)v97 & 1) != 0 )
                goto LABEL_499;
              if ( v291 == (unsigned __int16 *)v318 && LOWORD(v339[0]) != 1 )
                goto LABEL_375;
              if ( *((_DWORD *)v96 + 2) != 0 )
              {
                v132 = (unsigned __int8 *)(v96 + 2);
                v133 = v181 | 8;
LABEL_374:
                *(_DWORD *)v97 = v133;
                *(_QWORD *)(v97 + 40) = v132;
              }
              else if ( v315 != 0 )
              {
                *(_DWORD *)v97 = v181 | 2;
                *(_WORD *)(v97 + 42) = v96[3];
                *(_WORD *)(v97 + 40) = 528;
                *(_DWORD *)(v97 + 44) = _byteswap_ulong(*(_DWORD *)(qword_FFFFFFFF83DE4068
                                                                  + ((unsigned __int64)(unsigned int)v337 << 6)
                                                                  + 24));
              }
              else
              {
                LODWORD(_RSI) = (_DWORD)v279;
                *(_DWORD *)v97 = v181 | 4;
                v243 = (unsigned __int64)(unsigned int)v337 << 6;
                v11 = *(_QWORD *)(qword_FFFFFFFF83DE4068 + v243 + 32);
                v279[1] = *(_QWORD *)(qword_FFFFFFFF83DE4068 + v243 + 40);
                *v279 = v11;
                *(_WORD *)(v97 + 60) = v96[3];
                *(_DWORD *)(v97 + 56) = *(_DWORD *)(qword_FFFFFFFF83DE4068 + v243 + 52);
              }
LABEL_375:
              v338 = 1;
              v102 = 0;
              v95 = 0;
              v321 = 0;
              goto LABEL_609;
            case 0x37:
              v102 = 0;
              j_kprintf_va_log_hdmi_entry(
                (unsigned int)"ipfw: opcode %d unimplemented\n",
                55,
                v11,
                v80,
                262,
                (_WORD)v80);
              v80 = v331;
              _R8 = 262;
              goto LABEL_609;
            case 0x38:
              v338 = 1;
              v102 = 0;
              if ( ((unsigned __int8)v289 & (dword_FFFFFFFF83DE4040 != 0)) != 1 )
              {
                v95 = 0;
                v321 = 1;
                goto LABEL_609;
              }
              *(_DWORD *)(v97 + 20) = 0;
              v188 = v307;
              *(_DWORD *)(v97 + 16) = dword_FFFFFFFF83DE4058;
              *(_DWORD *)(v97 + 4) = v307 + 1;
              *(_DWORD *)(v97 + 12) = *(_DWORD *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 20LL) + 1;
              *(_DWORD *)(v97 + 8) = *(unsigned __int16 *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 4LL);
              *(_BYTE *)v97 |= 0x20u;
              v189 = v96[1];
              if ( v189 == 0xFFFF )
              {
                v194 = (__int64 (__fastcall *)(__int64, __int64, __int64, __int64, __int64))qword_FFFFFFFF83DE4048;
                v191 = v326;
                if ( __ROR8__((char *)j_stub_return_6_ec3970 - qword_FFFFFFFF83DE4048, 3) > 0xBEu )
                {
                  cfi_check_fail_report((__int64)qword_FFFFFFFF82797BC0, qword_FFFFFFFF83DE4048, v326, v307);
                  v191 = v326;
                }
                v195 = v328;
                v102 = 0;
                v190 = 0;
                goto LABEL_545;
              }
              v190 = *((_QWORD *)v96 + 1);
              v191 = v326;
              if ( v190 != 0 )
                goto LABEL_402;
              if ( v96[1] == 0 )
              {
                v188 = (unsigned __int64)(unsigned int)v337 << 6;
                v189 = *(_DWORD *)(qword_FFFFFFFF83DE4068 + v188 + 20);
              }
              v192 = (__int64 (__fastcall *)(__int64 *, _QWORD, __int64, __int64, __int64))qword_FFFFFFFF83DE40E8;
              if ( __ROR8__((char *)j_inp_route_check_and_clear - qword_FFFFFFFF83DE40E8, 3) > 6u )
                cfi_check_fail_report((__int64)qword_FFFFFFFF82797BE0, qword_FFFFFFFF83DE40E8, v326, v188);
              v193 = v192(&qword_FFFFFFFF83DE4088, v189, v191, v188, _R8);
              if ( v193 != 0 )
              {
                v190 = v193;
                if ( v96[1] != 0 )
                  *((_QWORD *)v96 + 1) = v193;
                v191 = v326;
LABEL_402:
                v194 = (__int64 (__fastcall *)(__int64, __int64, __int64, __int64, __int64))qword_FFFFFFFF83DE4048;
                if ( __ROR8__((char *)j_stub_return_6_ec3970 - qword_FFFFFFFF83DE4048, 3) > 0xBEu )
                {
                  v247 = v190;
                  cfi_check_fail_report((__int64)qword_FFFFFFFF82797C00, qword_FFFFFFFF83DE4048, v191, v188);
                  v191 = v326;
                  v190 = v247;
                }
                v195 = v328;
LABEL_545:
                v231 = v194(v195, v190, v191, v188, _R8);
                v97 = v195;
                v321 = v231;
                v95 = 0;
                goto LABEL_608;
              }
              v97 = v328;
              v95 = 0;
LABEL_142:
              v321 = 1;
              goto LABEL_608;
            case 0x39:
              v102 = 0;
              if ( v315 == 0 )
                goto LABEL_481;
              LODWORD(v11) = v318;
              __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
              __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80 + 8, v294);
              if ( qword_FFFFFFFF82B0C340 != *(_DWORD *)(v318 + 16) )
                *(_DWORD *)(v318 + 16) = qword_FFFFFFFF82B0C340;
              v93 = v326;
              if ( (*((_WORD *)v323 + 3) & 0xFF3F) == 0 )
                goto LABEL_481;
              v175 = (__int64 *)ipreass_queue_dequeue_frag(v326);
              *(_QWORD *)(v97 + 64) = v175;
              v326 = (__int64)v175;
              if ( v175 != nullptr )
              {
                v176 = v175[2];
                v177 = *(_BYTE *)v176;
                *(_WORD *)(v176 + 10) = 0;
                v178 = (4 * v177) & 0x3C;
                if ( v178 == 20 )
                  v179 = net_inet_cksum_finalize_ones_complement(v176);
                else
                  v179 = net_inet_mbuf_cksum_chain(v175, v178, 0);
                *(_WORD *)(v176 + 10) = v179;
                *(_DWORD *)(v97 + 20) = 0;
                v323 = (unsigned __int8 *)v176;
                LODWORD(v11) = v307 + 1;
                *(_DWORD *)(v97 + 16) = dword_FFFFFFFF83DE4058;
                *(_DWORD *)(v97 + 4) = v307 + 1;
                *(_DWORD *)(v97 + 12) = *(_DWORD *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 20LL) + 1;
                *(_DWORD *)(v97 + 8) = *(unsigned __int16 *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 4LL);
                *(_BYTE *)v97 |= 0x20u;
                v240 = 8;
              }
              else
              {
                v240 = 1;
              }
              v80 = v331;
              v321 = v240;
              _R8 = 262;
              v338 = 1;
              v95 = 0;
              goto LABEL_609;
            case 0x3A:
              v93 = v326;
              if ( *(_QWORD *)(v326 + 40) == 0 )
                goto LABEL_499;
              v186 = sys_callout_list_find_by_key(v326, 0, 1, nullptr);
              v80 = v331;
              _R8 = 262;
              v102 = v186 != nullptr;
              goto LABEL_609;
            case 0x3B:
              goto LABEL_422;
            case 0x3C:
              if ( v99 >= 3 )
              {
                LODWORD(v344) = *((_DWORD *)v96 + 2);
                v102 = 0;
                if ( (((unsigned int)(v344 - 6) < 0xFFFFFFFE) & (unsigned __int8)(v315 & v327)) != 0 )
                  goto LABEL_609;
                v11 = (unsigned __int64)&v336;
                v197 = 4;
                v198 = (__int64)v277;
                if ( (unsigned int)v344 < 2 )
                {
                  v11 = v300;
                  v197 = v282;
                }
                if ( (_DWORD)v344 != 0 )
                {
                  if ( (_DWORD)v344 == 6 )
                  {
                    if ( v327 != 0 )
                      v241 = ((unsigned __int16)*(_DWORD *)(v328 + 120) >> 14) + 4 * (*(_DWORD *)(v328 + 120) & 0xF);
                    else
                      v241 = v323[1] >> 2;
LABEL_604:
                    v336 = v241;
                    v198 = v11;
                    goto LABEL_605;
                  }
                  v198 = (__int64)v278;
                  if ( (_DWORD)v344 != 1 )
                  {
                    if ( (v344 & 0xFFFFFFFE) != 4 )
                    {
                      if ( (v344 & 0xFFFFFFFE) != 2 || v313 != 0 )
                      {
LABEL_421:
                        v97 = v328;
                        v300 = v11;
                        goto LABEL_609;
                      }
                      if ( v302 > 131 )
                      {
                        if ( v302 != 136 && v302 != 132 )
                          goto LABEL_421;
                      }
                      else if ( v302 != 6 && v302 != 17 )
                      {
                        goto LABEL_421;
                      }
                      if ( (_DWORD)v344 == 2 )
                        v241 = v286;
                      else
                        v241 = v285;
                      goto LABEL_604;
                    }
                    v301 = v11;
                    check_uidgid((unsigned __int8 *)v96, v328, &v342, &v343);
                    if ( (_DWORD)v344 == 5 )
                    {
                      v198 = v301;
                      v336 = *(_DWORD *)(*(_QWORD *)(v343 + 48) + 16LL);
                    }
                    else
                    {
                      v198 = v301;
                      if ( (_DWORD)v344 == 4 )
                        v336 = *(_DWORD *)(v343 + 4);
                    }
                  }
                }
LABEL_605:
                v300 = v198;
                v245 = ipc_dispatch_method_thunk_invoke(
                         (__int64)&qword_FFFFFFFF83DE4050,
                         v96[1],
                         v197,
                         v198,
                         (__int64)&v344);
                if ( v245 != 0 )
                {
                  v102 = v245;
                  v337 = v344;
                }
LABEL_607:
                v97 = v328;
                goto LABEL_608;
              }
LABEL_422:
              if ( v327 != 0 )
              {
                v102 = 0;
                if ( v315 != 0 )
                  goto LABEL_609;
                v199 = (unsigned int *)(16 * (unsigned int)(*(_BYTE *)v96 != 60) + v97 + 88);
                v200 = 16;
              }
              else
              {
                v199 = &v341;
                if ( *(_BYTE *)v96 == 60 )
                  v199 = &v340;
                v200 = 4;
              }
              v207 = ipc_dispatch_method_thunk_invoke(
                       (__int64)&qword_FFFFFFFF83DE4050,
                       v96[1],
                       v200,
                       (__int64)v199,
                       (__int64)&v344);
              v102 = 0;
              if ( v207 != 0 )
              {
                v80 = v331;
                _R8 = 262;
                if ( v99 != 2
                  || (LODWORD(_RSI) = qword_FFFFFFFF83DE4068,
                      v207 = 1,
                      LODWORD(v11) = *((_DWORD *)v96 + 1),
                      v93 = (unsigned __int64)(unsigned int)v344 << 6,
                      (_DWORD)v11 == *(_DWORD *)(qword_FFFFFFFF83DE4068 + v93)) )
                {
                  v337 = v344;
                  v102 = v207;
                }
                goto LABEL_609;
              }
LABEL_608:
              v80 = v331;
              _R8 = 262;
              goto LABEL_609;
            case 0x3D:
              v102 = 1;
              if ( v295 != 0 || (_DWORD)v299 == 0 )
                goto LABEL_609;
              if ( v327 == 0 )
              {
                is_self_segment_present_in_list = sce_sbl_authmgr_is_self_segment_present_in_list(v341);
                v80 = v331;
                _R8 = 262;
                if ( is_self_segment_present_in_list != 0 )
                {
                  if ( v315 != 0 )
                  {
                    v142 = *(unsigned __int8 *)(v97 + 84);
                    v143 = v341;
                    v144 = *(_QWORD *)(v326 + 32);
LABEL_410:
                    v102 = ipfw_check_in_addr_is_local(v143, v144, v142);
                    goto LABEL_608;
                  }
LABEL_525:
                  v142 = *(unsigned __int8 *)(v97 + 84);
                  v225 = v298;
                  v226 = *(_QWORD *)(v326 + 32);
LABEL_559:
                  v102 = ipfw_check_in6_addr_is_local(v225, v226, v142);
                  goto LABEL_608;
                }
              }
              if ( v315 != 0 )
                goto LABEL_609;
              if ( (unsigned int)in6_addr_is_reserved_nonlocal(v298) != 0 )
                goto LABEL_525;
              goto LABEL_608;
            case 0x3F:
              if ( *(_QWORD *)(v326 + 40) == 0
                || (v203 = sys_callout_list_find_by_key(v326, 0, 2069, nullptr)) == nullptr
                || v203 == (__int64 *)-24LL
                || (v102 = 1, *((_DWORD *)v203 + 8) == 0) )
              {
                v204 = kmem_alloc_event_node_set(0, 2069, 24, 0x101u);
                v102 = 1;
                if ( v204 != 0 )
                {
                  *(_QWORD *)v204 = *(_QWORD *)(v326 + 40);
                  *(_QWORD *)(v326 + 40) = v204;
                  LODWORD(v11) = (_DWORD)v323;
                  *(_DWORD *)(v204 + 32) = *((_DWORD *)v96 + 1);
                  *(_QWORD *)(v204 + 24) = v323;
                }
              }
              goto LABEL_608;
            case 0x40:
              v102 = 0;
              if ( (*(_BYTE *)v97 & 0x20) != 0 && (*(_DWORD *)(v97 + 20) & 0x30000000) == 0x20000000 )
                v102 = (v96[1] & ((*(int *)(v97 + 20) >> 31) + 2)) != 0;
              goto LABEL_609;
            case 0x41:
              v102 = 0;
              if ( !v329 )
                goto LABEL_609;
              if ( v315 != 0 )
              {
                v187 = (4 * *v323) & 0x3C;
              }
              else
              {
                v187 = v299;
                if ( *((_WORD *)v323 + 2) == 0 )
                  goto LABEL_609;
              }
              v227 = v80 - v187 - ((v316[12] >> 2) & 0xFFFFFFFC);
              if ( v99 == 1 )
              {
                v102 = 0;
                v211 = v96[1] == (unsigned __int16)v227;
LABEL_466:
                LOBYTE(v102) = v211;
                v99 = 1;
              }
              else if ( (*((_BYTE *)v96 + 1) & 0x3F) != 0 )
              {
                v228 = v96 + 3;
                LODWORD(v11) = *((_BYTE *)v96 + 1) & 0x3F;
                do
                {
                  v102 = 0;
                  if ( (unsigned __int16)v227 >= *(v228 - 1) )
                    v102 = (unsigned __int16)v227 <= *v228;
                  if ( v102 != 0 )
                    break;
                  v228 += 2;
                  v109 = (unsigned int)v11 <= 2;
                  LODWORD(v11) = v11 - 1;
                }
                while ( !v109 );
              }
              else
              {
LABEL_148:
                v102 = *((_BYTE *)v96 + 1) & 0x3F;
              }
              goto LABEL_609;
            case 0x42:
              if ( v315 != 0 )
                goto LABEL_499;
              v146 = v298;
              goto LABEL_368;
            case 0x43:
LABEL_270:
              if ( v315 != 0 )
                goto LABEL_499;
              v148 = v298;
              goto LABEL_272;
            case 0x44:
            case 0x47:
              if ( v315 != 0 )
                goto LABEL_499;
              v102 = 0;
              if ( v99 < 2 )
                goto LABEL_609;
              v104 = v99 - 1;
              v105 = (unsigned __int8 *)(v96 + 16);
              do
              {
                v106 = v298;
                if ( *(_BYTE *)v96 != 68 )
                  v106 = v288;
                v107 = *(_QWORD *)v106;
                v345 = *((_QWORD *)v106 + 1);
                v344 = v107;
                v344 = *(_QWORD *)(v105 - 12) & v107;
                v345 &= *(_QWORD *)(v105 - 4);
                v108 = bcmp(v105 - 28, &v344, 16);
                if ( v108 == 0 )
                  break;
                v105 += 32;
                v109 = v104 <= 8;
                v104 -= 8;
              }
              while ( !v109 );
              v97 = v328;
              v102 = v108 == 0;
              goto LABEL_608;
            case 0x45:
              if ( v315 != 0 )
                goto LABEL_499;
              v146 = v288;
LABEL_368:
              v180 = bcmp(v146, v96 + 2, 16);
              v80 = v331;
              _R8 = 262;
              v102 = v180 == 0;
              goto LABEL_609;
            case 0x46:
LABEL_257:
              if ( v315 != 0 )
                goto LABEL_499;
              v148 = v288;
LABEL_272:
              is_sctp_flag_match = ipfw_ip6_ext_hdr_is_sctp_flag_match(v148);
              v80 = v331;
              _R8 = 262;
              goto LABEL_273;
            case 0x48:
              if ( v315 != 0 )
                goto LABEL_499;
              v11 = 0;
              while ( *(_DWORD *)(v97 + 120) != *(_DWORD *)&v96[2 * v11 + 2] )
              {
                ++v11;
                v102 = 0;
                if ( v96[1] + 1LL == v11 )
                  goto LABEL_609;
              }
LABEL_217:
              v102 = 1;
              goto LABEL_609;
            case 0x49:
              v102 = 0;
              if ( v311 != 0 )
              {
                v139 = *v316;
                if ( v139 <= 0xC9 )
                  v102 = (*(_DWORD *)&v96[2 * (v139 >> 5) + 2] >> v139) & 1;
              }
              goto LABEL_609;
            case 0x4A:
              if ( v315 != 0 )
                goto LABEL_499;
              v102 = ((unsigned __int16)v324 & v96[1]) != 0;
              goto LABEL_609;
            case 0x4B:
              v102 = v297;
              goto LABEL_609;
            case 0x4C:
            case 0x4D:
              LODWORD(v11) = v307 + 1;
              *(_DWORD *)(v97 + 16) = dword_FFFFFFFF83DE4058;
              *(_DWORD *)(v97 + 4) = v307 + 1;
              *(_DWORD *)(v97 + 12) = *(_DWORD *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 20LL) + 1;
              *(_DWORD *)(v97 + 8) = *(unsigned __int16 *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307) + 4LL);
              *(_BYTE *)v97 |= 0x20u;
              v110 = v96[1];
              if ( v96[1] == 0 )
                v110 = *(_DWORD *)(qword_FFFFFFFF83DE4068 + ((unsigned __int64)(unsigned int)v337 << 6) + 12);
              *(_DWORD *)(v97 + 20) = v110;
              if ( dword_FFFFFFFF827976A0 != 0 )
                *(_DWORD *)(v97 + 20) = v110 | 0x40000000;
              v121 = *(_BYTE *)v96 == 76;
              v338 = 1;
              v111 = !v121 + 5;
              goto LABEL_293;
            case 0x4E:
              v102 = v296;
              goto LABEL_609;
            case 0x4F:
LABEL_225:
              v11 = v326;
              goto LABEL_226;
            case 0x50:
              v201 = v96[1];
              if ( v96[1] == 0 )
                v201 = *(_DWORD *)(qword_FFFFFFFF83DE4068 + ((unsigned __int64)(unsigned int)v337 << 6));
              v102 = 0;
              v202 = sys_callout_list_find_by_key(v326, 1148380143, v201, nullptr);
              if ( *((char *)v96 + 1) < 0 )
              {
                v97 = v328;
                if ( v202 != nullptr )
                  sys_callout_list_remove_and_invoke(v326, v202);
                goto LABEL_608;
              }
              v80 = v331;
              v102 = 1;
              _R8 = 262;
              if ( v202 != nullptr )
              {
LABEL_430:
                v97 = v328;
                goto LABEL_609;
              }
              v102 = 1;
              v229 = (_QWORD *)kmem_alloc_event_node_set(1148380143, v201, 0, 1u);
              if ( v229 != nullptr )
              {
                LODWORD(v11) = v326;
                v97 = v328;
                *v229 = *(_QWORD *)(v326 + 40);
                *(_QWORD *)(v326 + 40) = v229;
                goto LABEL_608;
              }
              goto LABEL_607;
            case 0x51:
              LODWORD(v11) = v96[1];
              if ( v96[1] != 0 )
              {
                if ( v99 == 1 )
                  goto LABEL_198;
              }
              else
              {
                LODWORD(v11) = *(_DWORD *)(qword_FFFFFFFF83DE4068 + ((unsigned __int64)(unsigned int)v337 << 6));
                if ( v99 == 1 )
                {
LABEL_198:
                  v99 = 1;
                  v102 = sys_callout_list_find_by_key(v326, 1148380143, v11, nullptr) != nullptr;
                  goto LABEL_608;
                }
              }
              v80 = v331;
              _R8 = 262;
              v217 = *(__int64 **)(v326 + 40);
              if ( v217 != nullptr )
              {
                do
                {
                  v102 = 0;
                  if ( *((_DWORD *)v217 + 3) == 1148380143 && (*((_BYTE *)v96 + 1) & 0x3F) != 0 )
                  {
                    LODWORD(v11) = *((unsigned __int16 *)v217 + 4);
                    _RSI = (__int64)(v96 + 3);
                    v93 = *((_BYTE *)v96 + 1) & 0x3F;
                    do
                    {
                      v102 = 0;
                      if ( (unsigned __int16)v11 >= *(_WORD *)(_RSI - 2) )
                        v102 = (unsigned __int16)v11 <= *(_WORD *)_RSI;
                      if ( v102 != 0 )
                        break;
                      _RSI += 4;
                      v109 = (int)v93 <= 2;
                      v93 = (unsigned int)(v93 - 1);
                    }
                    while ( !v109 );
                  }
                  if ( v102 != 0 )
                    break;
                  v217 = (__int64 *)*v217;
                }
                while ( v217 != nullptr );
              }
              else
              {
LABEL_499:
                v102 = 0;
              }
              goto LABEL_609;
            case 0x52:
              __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
              __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80 + 8, v294);
              if ( qword_FFFFFFFF82B0C340 != *(_DWORD *)(v318 + 16) )
                *(_DWORD *)(v318 + 16) = qword_FFFFFFFF82B0C340;
              LOWORD(v128) = v96[1];
              LODWORD(v11) = v326;
              if ( (_WORD)v128 == 0 )
                v128 = *(_DWORD *)(qword_FFFFFFFF83DE4068 + ((unsigned __int64)(unsigned int)v337 << 6) + 16);
              v129 = v128 & 0x7FFF;
              v102 = 0;
              if ( v129 >= dword_FFFFFFFF81CF99A0 )
                LOWORD(v129) = 0;
              v95 = 0;
              *(_WORD *)(v326 + 64) = v129;
              *(_BYTE *)(v97 + 84) = v129;
              goto LABEL_609;
            case 0x53:
              LOWORD(v161) = *(unsigned __int8 *)(v97 + 84);
LABEL_347:
              v102 = v96[1] == (unsigned __int16)v161;
              goto LABEL_609;
            case 0x54:
              v102 = 0;
              if ( v315 == 0 )
                goto LABEL_609;
              v173 = *(_QWORD *)(v97 + 32);
              if ( v290 == 6 )
              {
                v93 = (unsigned __int64)qword_FFFFFFFF83C74F20;
              }
              else if ( v302 == 17 )
              {
                v93 = (unsigned __int64)qword_FFFFFFFF83E32D90;
              }
              else
              {
                if ( v302 != 136 )
                  goto LABEL_609;
                v93 = (unsigned __int64)qword_FFFFFFFF83E32E80;
              }
              if ( v173 == 0 )
              {
                locked = in_pcblookup_hash_locked_default(v93, v341, v283, v340, v284, 2, 0);
                if ( locked != 0 )
                {
                  v337 = *(_DWORD *)(*(_QWORD *)(locked + 88) + 876LL);
                  v102 = v337 != 0;
                  rw_runlock_hard((volatile signed __int64 *)(locked + 384), 0, 0, (unsigned int)v337);
                }
                goto LABEL_608;
              }
              v233 = *(_QWORD *)(v173 + 88);
              if ( v233 != 0 )
              {
                is_sctp_flag_match = *(_DWORD *)(v233 + 876);
                v337 = is_sctp_flag_match;
LABEL_273:
                v102 = is_sctp_flag_match != 0;
              }
              goto LABEL_609;
            case 0x55:
              v130 = (__int64 *)(v326 + 40);
              v131 = (_QWORD *)(v326 + 40);
              while ( 1 )
              {
                v131 = (_QWORD *)*v131;
                if ( v131 == nullptr )
                  break;
                if ( *((_DWORD *)v131 + 3) == 1308397630 )
                  goto LABEL_460;
              }
              v131 = nullptr;
              if ( (v11 & 0x80u) == 0LL )
              {
                v209 = (_QWORD *)kmem_alloc_event_node_set(1308397630, 0, 32, 1u);
                if ( v209 != nullptr )
                {
                  _RCX = *v130;
                  v131 = v209;
                  *v209 = *v130;
                  *v130 = (__int64)v209;
                }
                v80 = v331;
                _R8 = 262;
              }
LABEL_460:
              if ( *((char *)v96 + 1) < 0 )
              {
                v102 = 0;
                if ( v131 == nullptr || *((_WORD *)v131 + 4) == 0 )
                  goto LABEL_508;
LABEL_502:
                __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
                __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80 + 8, v294);
                if ( qword_FFFFFFFF82B0C340 != *(_DWORD *)(v318 + 16) )
                  *(_DWORD *)(v318 + 16) = qword_FFFFFFFF82B0C340;
                if ( *((char *)v96 + 1) < 0 )
                {
                  v232 = *((_DWORD *)v131 + 2) - 1;
                  *((_WORD *)v131 + 4) = v232;
                  v136 = ipfw_rule_bsearch(
                           &qword_FFFFFFFF83DE4050,
                           (unsigned __int16)(*((_WORD *)v131 + v232 + 12) + 1),
                           0);
                  v80 = v331;
                  _R8 = 262;
                }
                else
                {
                  v218 = *((unsigned __int16 *)v131 + 4);
                  *((_WORD *)v131 + v218 + 12) = *(_WORD *)(v318 + 4);
                  *((_WORD *)v131 + 4) = v218 + 1;
                  v219 = v96[1];
                  if ( v219 == 0 )
                  {
                    v220 = *(_WORD *)(qword_FFFFFFFF83DE4068 + ((__int64)v337 << 6) + 10);
LABEL_577:
                    if ( qword_FFFFFFFF83DE4070 != 0 )
                    {
                      v136 = *(_DWORD *)(qword_FFFFFFFF83DE4070 + 4LL * v220);
                    }
                    else
                    {
                      v136 = ipfw_rule_bsearch(&qword_FFFFFFFF83DE4050, v220, 0);
                      v80 = v331;
                      _R8 = 262;
                    }
                    if ( v219 != 0 )
                    {
                      *(_DWORD *)(v318 + 24) = dword_FFFFFFFF83DE4058;
                      *(_DWORD *)(v318 + 28) = v136;
                    }
                    goto LABEL_587;
                  }
                  v220 = v96[1];
                  if ( *(_DWORD *)(v318 + 24) != dword_FFFFFFFF83DE4058 )
                    goto LABEL_577;
                  v136 = *(_DWORD *)(v318 + 28);
                }
LABEL_587:
                v97 = v328;
                v221 = qword_FFFFFFFF83DE4050;
                v222 = dword_FFFFFFFF83DE405C - 1;
                if ( v136 < dword_FFFFFFFF83DE405C - 1 )
                {
                  LODWORD(v11) = dword_FFFFFFFF83DE40E0;
                  v223 = v328;
                  v224 = v80;
                  _RSI = v222 - (__int64)v136;
                  v93 = 0;
                  while ( _bittest(
                            (const int *)&v11,
                            *(unsigned __int8 *)(*(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v136 + 8 * v93) + 6LL)) )
                  {
                    if ( _RSI == ++v93 )
                    {
LABEL_591:
                      v136 = v222;
                      goto LABEL_593;
                    }
                  }
LABEL_592:
                  v136 += v93;
LABEL_593:
                  v80 = v224;
                  _R8 = 262;
                  v97 = v223;
                }
LABEL_594:
                v307 = v136;
                v99 = 0;
                v242 = *(_QWORD *)(v221 + 8LL * v136);
                v95 = *(unsigned __int16 *)(v242 + 2);
                v318 = v242;
                v96 = (unsigned __int16 *)(v242 + 48);
                v98 = false;
LABEL_119:
                _RCX = v99;
                v95 -= v99;
                v96 += 2 * v99;
                if ( v95 <= 0 )
                  goto LABEL_112;
                continue;
              }
              if ( v131 != nullptr && *((_WORD *)v131 + 4) < 0x10u )
                goto LABEL_502;
              v102 = 0;
              j_kprintf_va_log_hdmi_entry(
                (unsigned int)"ipfw: call stack error, go to next rule\n",
                _RSI,
                v11,
                _RCX,
                262,
                (_WORD)v80);
              v80 = v331;
              _R8 = 262;
LABEL_508:
              v97 = v328;
              v95 = 0;
LABEL_609:
              LODWORD(_RCX) = *((unsigned __int8 *)v96 + 1);
              v246 = v102 == 0;
              if ( (_RCX & 0x80u) == 0LL )
                v246 = v102;
              if ( v246 )
              {
                v98 = (_RCX & 0x40) != 0;
                goto LABEL_119;
              }
              v98 = false;
              if ( (_RCX & 0x40) != 0 )
                goto LABEL_119;
LABEL_112:
              if ( v338 == 0 )
              {
                v83 = dword_FFFFFFFF83DE405C;
                v94 = v307;
                v93 = v97;
                v88 = v80;
                goto LABEL_114;
              }
              v253 = *(_QWORD *)(qword_FFFFFFFF83DE4050 + 8LL * v307);
              __addgsqword(*(_QWORD *)(v253 + 8) - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
              __addgsqword(*(_QWORD *)(v253 + 8) - (unsigned int)qword_FFFFFFFF83E08F80 + 8, v294);
              if ( qword_FFFFFFFF82B0C340 != *(_DWORD *)(v253 + 16) )
                *(_DWORD *)(v253 + 16) = qword_FFFFFFFF82B0C340;
              v6 = v321;
LABEL_629:
              _RDI = v343;
              if ( v343 != 0 )
                apic_release_resource_refcount(v343);
LABEL_631:
              if ( qword_FFFFFFFF83B5C310 != v346 )
                cpumode_stack_overflow_panic(_RDI);
              return v6;
            case 0x56:
              if ( (*(_DWORD *)v97 & 1) != 0 )
                goto LABEL_499;
              if ( v291 == (unsigned __int16 *)v318 && LOWORD(v339[0]) != 1 )
                goto LABEL_375;
              v132 = (unsigned __int8 *)(v96 + 2);
              v133 = *(_DWORD *)v97 | 0x10;
              goto LABEL_374;
            case 0x57:
              if ( v327 != 0 )
              {
                if ( v315 != 0 )
                  goto LABEL_499;
                v140 = (v323[1] >> 6) | (4 * *v323) & 0x3F;
              }
              else
              {
                v140 = v323[1] >> 2;
              }
              v212 = 1 << v140;
              if ( v140 < 0x20u )
                v102 = *((_DWORD *)v96 + 1) & v212;
              else
                v102 = *((_DWORD *)v96 + 2) & v212;
              goto LABEL_609;
            case 0x58:
              v205 = v96[1];
              if ( (_WORD)v205 == 0 )
                v205 = *(unsigned __int8 *)(qword_FFFFFFFF83DE4068 + ((unsigned __int64)(unsigned int)v337 << 6) + 28);
              v93 = (unsigned __int64)v323;
              if ( v327 != 0 )
              {
                if ( v315 != 0 )
                  goto LABEL_294;
                LODWORD(_RSI) = v205;
                LOBYTE(_RSI) = *v323 & 0xF0 | ((unsigned __int8)v205 >> 2) & 0xF;
                v206 = v323[1] & 0x3F | ((_BYTE)v205 << 6);
                *v323 = _RSI;
                v323[1] = v206;
              }
              else
              {
                v214 = *(_WORD *)v323;
                v215 = ~*(_WORD *)v323;
                v323[1] = HIBYTE(*(_WORD *)v323) & 3 | (4 * v205);
                v216 = -2 - (v214 + *((_WORD *)v323 + 5));
                LODWORD(_RSI) = v216 < v215;
                *((_WORD *)v323 + 5) = ~(_RSI
                                       + ((unsigned __int16)(_RSI + *(_WORD *)v323 + v216) < *(_WORD *)v323)
                                       + *(_WORD *)v323
                                       + v216);
              }
LABEL_480:
              LODWORD(v11) = v318;
              v102 = 0;
              __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
              __addgsqword(*(_QWORD *)(v318 + 8) - (_QWORD)qword_FFFFFFFF83E08F80 + 8, v294);
              if ( qword_FFFFFFFF82B0C340 == *(_DWORD *)(v318 + 16) )
              {
LABEL_481:
                v95 = 0;
              }
              else
              {
                v95 = 0;
                *(_DWORD *)(v318 + 16) = qword_FFFFFFFF82B0C340;
              }
              goto LABEL_609;
            case 0x59:
              LODWORD(v344) = 0;
              v168 = ipc_dispatch_method_thunk_invoke((__int64)&qword_FFFFFFFF83DE4050, v96[1], 0, v287, (__int64)&v344);
              if ( v99 == 2 )
              {
                v11 = (unsigned __int64)(unsigned int)v344 << 6;
                v102 = *((_DWORD *)v96 + 1) == *(_DWORD *)(qword_FFFFFFFF83DE4068 + v11);
              }
              else
              {
                v102 = v168;
              }
              v80 = v331;
              _R8 = 262;
              if ( v102 != 0 )
                v337 = v344;
              goto LABEL_609;
            case 0x5A:
              v167 = pslink_dispatch_service_op((__int64)&qword_FFFFFFFF83DE4050, v97, (__int64)v96, (__int64)&v338);
              if ( (v167 | v338) != 0 )
              {
                v321 = v167;
                v102 = 0;
                v95 = 0;
              }
              else
              {
                LODWORD(v11) = v318;
                __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80, 1u);
                __addgsqword(*(_QWORD *)(v318 + 8) - (unsigned int)qword_FFFFFFFF83E08F80 + 8, v294);
                if ( qword_FFFFFFFF82B0C340 != *(_DWORD *)(v318 + 16) )
                  *(_DWORD *)(v318 + 16) = qword_FFFFFFFF82B0C340;
                v339[0] = 3;
                v102 = 0;
                v95 = 0;
                v321 = 0;
              }
              goto LABEL_608;
            case 0x5D:
              goto LABEL_294;
            case 0x5E:
              v102 = 0;
              if ( v290 != 6 || (*(_BYTE *)(v97 + 86) & 2) == 0 || v316 == nullptr )
                goto LABEL_609;
              v183 = v299 + 4 * ((*((_DWORD *)v316 + 3) >> 4) & 0xF);
              v184 = v326;
              if ( *(_DWORD *)(v326 + 24) < v183 )
              {
                v184 = mbuf_prepend_reserve(v326, v183, v11, v299, 262, (unsigned __int16)v80);
                *(_QWORD *)(v97 + 64) = v184;
                if ( v184 == 0 )
                  goto LABEL_93;
              }
              v326 = v184;
              v323 = *(unsigned __int8 **)(v184 + 16);
              v316 = &v323[(unsigned int)v299];
              v185 = ipfw_ip_opts_scan_flags((__int64)v316, (__int64)&v344);
              v80 = v331;
              _R8 = 262;
              v102 = 0;
              if ( (v185 & 1) != 0 )
              {
                v102 = v99;
                if ( v99 != 0 )
                {
                  if ( v99 == 1 )
                  {
                    v102 = v96[1] == (unsigned __int16)v344;
                  }
                  else
                  {
                    v244 = v96 + 3;
                    LODWORD(v11) = v99;
                    do
                    {
                      v102 = 0;
                      if ( (unsigned __int16)v344 >= *(v244 - 1) )
                        v102 = (unsigned __int16)v344 <= *v244;
                      if ( v102 != 0 )
                        break;
                      v244 += 2;
                      v109 = (unsigned int)v11 <= 2;
                      LODWORD(v11) = v11 - 1;
                    }
                    while ( !v109 );
                  }
                }
              }
              goto LABEL_609;
            default:
              dump_write_crash_context_and_walk(v93, _RSI, v11, v101, 262, v80);
              dump_enter_cpu_save_msr_state_ex(
                (__int64)&def_FFFFFFFF80B81E80,
                *(unsigned __int8 *)v96,
                v269,
                v270,
                v271,
                v272);
              tailq_bad_link_panic_fmt(
                15,
                (__int64)"-- unknown opcode %d\n",
                *(unsigned __int8 *)v96,
                v273,
                v274,
                v275,
                (char)v276);
          }
        }
      default:
        if ( dword_FFFFFFFF83DE40D8 != 0 )
        {
          v36 = v11;
          v37 = v14;
          j_kprintf_va_log_hdmi_entry(
            (unsigned int)"IPFW2: IPV6 - Unknown Extension Header(%d), ext_hd=%x\n",
            (unsigned __int8)v13,
            (unsigned __int16)v324,
            v14,
            _R8,
            _R9);
          v14 = v37;
          v11 = v36;
        }
        if ( dword_FFFFFFFF83DE40DC != 0 )
          goto LABEL_651;
        if ( *(_DWORD *)(v11 + 24) < (int)v14 + 2 )
        {
          v38 = v14;
          v39 = mbuf_prepend_reserve(v11, (int)v14 + 2, v11, v14, _R8, _R9);
          LODWORD(v14) = v38;
          v11 = v39;
          *(_QWORD *)(_RBX + 64) = v39;
          if ( v39 == 0 )
            goto LABEL_93;
        }
        v21 = (unsigned __int16 *)(*(_QWORD *)(v11 + 16) + (unsigned int)v14);
LABEL_69:
        v29 = v14;
        goto LABEL_82;
    }
  }
}


//########## 0xffffffff80c5e240 unionfs_subr_make_upper_copy ##########
// direct callees w/ cred-ish names:
__int64 __fastcall unionfs_subr_make_upper_copy(_DWORD *a1, __int64 a2, __int64 *a3, __int64 a4, __int64 a5)
{
  unsigned int v5; // r15d
  __int64 v6; // r12
  __int64 v8; // r15
  __int64 v9; // r14
  __int64 v10; // rcx
  int v11; // r8d
  int v12; // r9d
  __int64 v13; // rdx
  __int64 v14; // rcx
  __int64 v15; // r8
  __int64 v16; // r9
  __int64 v17; // rax
  unsigned int node; // eax
  __int64 v19; // rcx
  __int64 v20; // r8
  __int64 v21; // r9
  __int64 v23; // rdx
  __int64 v24; // [rsp+0h] [rbp-240h]
  __int64 v25; // [rsp+0h] [rbp-240h]
  __int64 v30; // [rsp+28h] [rbp-218h] BYREF
  char v31[9]; // [rsp+30h] [rbp-210h] BYREF
  char v32; // [rsp+39h] [rbp-207h]
  char *v33; // [rsp+48h] [rbp-1F8h]
  unsigned __int64 v34; // [rsp+58h] [rbp-1E8h]
  _BYTE v35[168]; // [rsp+90h] [rbp-1B0h] BYREF
  _QWORD v36[21]; // [rsp+138h] [rbp-108h] BYREF
  unsigned __int64 v37; // [rsp+1E0h] [rbp-60h] BYREF
  char **v38; // [rsp+1E8h] [rbp-58h] BYREF
  unsigned __int64 v39; // [rsp+1F0h] [rbp-50h]
  unsigned __int64 *v40; // [rsp+1F8h] [rbp-48h]
  char *v41; // [rsp+200h] [rbp-40h]
  _QWORD *v42; // [rsp+208h] [rbp-38h]
  __int64 v43; // [rsp+210h] [rbp-30h]

  v5 = 17;
  v43 = qword_FFFFFFFF83B5C310;
  if ( a3[1] == 0 )
  {
    v6 = *a3;
    v37 = 0;
    v24 = *(_QWORD *)(a4 + 24);
    v8 = uidinfo_find_or_alloc(0);
    v9 = cr_groups_duplicate_new(*(_QWORD *)(a4 + 24));
    uidinfo_proccnt_reserve(*(_QWORD *)(v9 + 40), 1u, 0, v10, v11, v12);
    apic_replace_resource_cred_fast(v9, v8);
    apic_replace_resource_cred(v9, v8);
    apic_set_resource_flags(v9, 0);
    uifree(v8);
    *(_QWORD *)(a4 + 24) = v9;
    kmem_bzero_small_buf(v31, 0x60u, v13, v14, v15, v16, v24);
    v17 = *(_QWORD *)(a4 + 24);
    v36[0] = &off_FFFFFFFF81D1B3F8;
    v36[1] = v6;
    v36[2] = v35;
    v36[3] = v17;
    node = vfs_dispatch_hook_slot12_invoke(
             *(_QWORD **)(v6 + 8),
             (__int64)v36,
             (__int64)v35,
             (__int64)&off_FFFFFFFF81D1B3F8);
    if ( node != 0
      || (node = unionfs_subr_lookup_create_node(
                   a2,
                   (__int64)&v37,
                   a4,
                   (__int64)v31,
                   a5,
                   *(char **)(a4 + 48),
                   *(_DWORD *)(a4 + 56),
                   1)) != 0 )
    {
      v5 = node;
    }
    else
    {
      if ( v37 != 0 )
      {
        if ( a2 == v37 )
          vnode_put_lock_shared(v37);
        else
          vnode_put_lock_exclusive(v37);
        v5 = 17;
      }
      else
      {
        v5 = vfs_vnode_unlock_release_ref(a2, &v30, 4097, v19);
        if ( v5 == 0 )
        {
          unionfs_node_attr_copy(a1, (__int64)v35, (__int64)v36, a5, v20, v21);
          v38 = &off_FFFFFFFF81D1C848;
          v39 = a2;
          v40 = &v37;
          v41 = v31;
          v42 = v36;
          v5 = eventfilter_dispatch_slot26_handler(*(_QWORD **)(a2 + 8), (__int64)&v38, v23, (__int64)v31);
          if ( v5 == 0 )
          {
            unionfs_node_update(a3, v37);
            LODWORD(v36[0]) = 0;
            v38 = &off_FFFFFFFF81D1B578;
            v39 = v37;
            v40 = v36;
            v41 = v33;
            vfs_dispatch_hook_slot13(*(_QWORD **)(v37 + 8), (__int64)&v38, (__int64)&off_FFFFFFFF81D1B578, (__int64)v33);
          }
          vfs_vn_finished_write(v30);
        }
      }
      if ( (v32 & 4) != 0 )
      {
        uma_magazine_free_bucket_canary_check(qword_FFFFFFFF839115E0, v34, 0);
        v32 &= ~4u;
      }
    }
    *(_QWORD *)(a4 + 24) = v25;
    uidinfo_proccnt_reserve(*(_QWORD *)(v9 + 40), 0xFFFFFFFF, 0, v19, v20, v21);
    apic_release_resource_refcount(v9);
  }
  if ( qword_FFFFFFFF83B5C310 != v43 )
    cpumode_stack_overflow_panic((__int64)a1);
  return v5;
}


//########## 0xffffffff80cc7450 buf_free ##########
// direct callees w/ cred-ish names:
void __fastcall buf_free(__int64 a1, int a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  char v6; // al
  __int64 v7; // rbx
  volatile signed __int64 *v9; // r15
  int v10; // edx
  _QWORD *v11; // rcx
  int v12; // esi
  __int64 v13; // r8
  __int64 v14; // r9
  __int64 v15; // rdi
  __int64 v16; // rdi
  void (__fastcall *v17)(__int64); // r15
  __int64 v18; // r15
  __int64 v19; // rax
  __int64 v20; // rcx
  int v21; // edx
  __int64 v22; // rcx
  int v23; // esi
  int v24; // r8d
  int v25; // r9d
  __int64 v26; // rdx
  __int64 v27; // rcx
  __int64 v28; // r8
  __int64 v29; // r9
  char v30; // [rsp-8h] [rbp-20h]

  v30 = v6;
  v7 = *(_QWORD *)(a1 + 392);
  if ( *(int *)(a1 + 104) < 0 )
  {
    v9 = (volatile signed __int64 *)(v7 + (*(unsigned __int16 *)(a1 + 100) << 6) + 600);
    mtx_lock_sleep_try_then_sleep(v9, 0, 0);
    bufqueue_remove_freelist_buf(a1, v12, v10, v11, v13, v14);
    mtx_unlock_flags_internal(v9, 0, 0);
  }
  if ( (*(_BYTE *)(a1 + 96) & 2) != 0 )
  {
    dump_write_crash_context_and_walk(a1, a2, a3, a4, a5, a6);
    dump_enter_cpu_save_msr_state((__int64)&loc_FFFFFFFF80CC75FE, v23, v21, v22, v24, v25);
    tailq_bad_link_panic_fmt(23, (__int64)"losing buffer 1", v26, v27, v28, v29, v30);
  }
  v15 = *(_QWORD *)(a1 + 208);
  if ( v15 != 0 )
  {
    apic_release_resource_refcount(v15);
    *(_QWORD *)(a1 + 208) = 0;
  }
  v16 = *(_QWORD *)(a1 + 216);
  if ( v16 != 0 )
  {
    apic_release_resource_refcount(v16);
    *(_QWORD *)(a1 + 216) = 0;
  }
  if ( *(_QWORD *)(a1 + 328) != 0 )
  {
    v17 = (void (__fastcall *)(__int64))qword_FFFFFFFF83E36FF8;
    if ( qword_FFFFFFFF83E36FF8 != 0 )
    {
      if ( __ROR8__((char *)j_stub_noop_ee59d0 - qword_FFFFFFFF83E36FF8, 3) > 0x8CAu )
        cfi_check_fail_report((__int64)qword_FFFFFFFF82AC75A0, qword_FFFFFFFF83E36FF8, a3, a4);
      v17(a1);
    }
  }
  if ( *(_DWORD *)(a1 + 172) != 0 )
  {
    v18 = *(_QWORD *)(a1 + 392);
    vmem_free_fast((__int64)qword_FFFFFFFF83907880, *(_QWORD *)(a1 + 184), *(int *)(a1 + 172));
    _InterlockedSub64((volatile signed __int64 *)(v18 + 32), *(int *)(a1 + 172));
    _InterlockedAdd((volatile signed __int32 *)(v18 + 88), 1u);
    v19 = qword_FFFFFFFF83E36FC0;
    *(_QWORD *)(a1 + 184) = qword_FFFFFFFF83E36FC0;
    *(_QWORD *)(a1 + 24) = v19;
    *(_DWORD *)(a1 + 172) = 0;
  }
  _lockmgr_args(a1 + 112, 0x100000, 0, 0, 0, 0, 0, 0);
  bufqueue_remove_free_buf_to_queue(a1, 1u);
  _InterlockedAdd((volatile signed __int32 *)(v7 + 144), 1u);
  if ( *(_DWORD *)(v7 + 468) != 0 )
  {
    rw_rlock_hard(v7 + 344, 0);
    v20 = 0;
    if ( _InterlockedCompareExchange((volatile signed __int32 *)(v7 + 468), 0, 1) == 1 )
      sx_xlock_sig_or_panic(v7 + 468);
    rw_runlock_hard((volatile signed __int64 *)(v7 + 344), 0, 0, v20);
  }
}


//########## 0xffffffff80da7f60 aiomtx_request_submit_setup ##########
// direct callees w/ cred-ish names:
__int64 __fastcall aiomtx_request_submit_setup(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 v5; // r13
  __int64 v6; // rax
  unsigned __int64 v7; // rcx
  __int64 v8; // rdx
  __int64 v9; // rcx
  unsigned __int64 v10; // r12
  __int64 v11; // rdx
  __int64 v12; // rcx
  unsigned __int64 v13; // r15
  __int64 v14; // rdx
  __int64 v15; // rcx
  char *v16; // r14
  __int64 v17; // rdx
  unsigned __int64 v18; // rcx
  int v19; // eax
  __int64 v20; // rdx
  __int64 v21; // rcx
  int v22; // r13d
  __int64 v23; // rdi
  unsigned __int64 v25; // r13
  __int64 v26; // rdx
  __int64 v27; // rcx
  __int64 v28; // r8
  __int64 v29; // r9
  __int64 v30; // r8
  __int64 v31; // r9
  unsigned int v32; // r14d
  _QWORD *v33; // rax
  int file_exclusive; // eax
  _QWORD *v35; // rax
  unsigned __int64 v36; // rax
  unsigned __int64 v37; // r14
  _QWORD *v38; // rax
  __int64 v39; // rdx
  __int64 v40; // rcx
  unsigned __int64 v41; // rdx
  int v42; // r14d
  __int64 v43; // rdi
  __int64 v44; // rdx
  __int64 v45; // rcx
  __int64 v46; // rdx
  __int64 v47; // rcx
  __int64 v48; // r8
  __int64 v49; // r9
  __int16 v50; // r15
  unsigned int v51; // r14d
  __int64 v52; // r8
  __int64 v53; // r9
  __int64 v54; // r14
  __int64 v55; // rdx
  __int64 v56; // rcx
  __int64 v57; // rdx
  __int64 v58; // r8
  __int64 v59; // r9
  __int64 v60; // rcx
  __int64 v61; // rdx
  __int64 v62; // rcx
  unsigned __int64 v63; // rdi
  __int64 (__fastcall *v64)(__int64, __int64, int, int, int, int); // r14
  int v65; // eax
  __int64 v66; // rdx
  __int64 v67; // r8
  __int64 v68; // r9
  __int64 *v69; // rcx
  __int64 *v70; // rcx
  unsigned __int64 v71; // r15
  char v72; // [rsp+0h] [rbp-A0h]
  char v73; // [rsp+0h] [rbp-A0h]
  _QWORD *v74; // [rsp+8h] [rbp-98h]
  int v75; // [rsp+10h] [rbp-90h]
  __int64 v76; // [rsp+18h] [rbp-88h]
  __int64 v77; // [rsp+20h] [rbp-80h]
  __int64 v78; // [rsp+28h] [rbp-78h]
  unsigned __int64 v79; // [rsp+30h] [rbp-70h]
  __int64 v80; // [rsp+38h] [rbp-68h] BYREF
  __int16 v81; // [rsp+40h] [rbp-60h]
  __int16 v82; // [rsp+42h] [rbp-5Eh]
  unsigned __int64 v83; // [rsp+48h] [rbp-58h]
  __int64 v84; // [rsp+50h] [rbp-50h]
  unsigned __int64 v85; // [rsp+58h] [rbp-48h] BYREF
  _QWORD v86[2]; // [rsp+60h] [rbp-40h] BYREF
  __int64 v87; // [rsp+70h] [rbp-30h]

  v75 = a3;
  v87 = qword_FFFFFFFF83B5C310;
  v5 = *(_QWORD *)(a1 + 8);
  v6 = *(_QWORD *)(v5 + 912);
  if ( v6 == 0 )
  {
    aiomtx_attach_init_port(*(_QWORD *)(a1 + 8));
    v6 = *(_QWORD *)(v5 + 912);
  }
  v77 = v6;
  v7 = __ROR8__((char *)j_pm_event_queue_pending_check - (char *)j_placeholder_dab650, 3);
  if ( v7 > 0x53 )
    cfi_check_fail_report((__int64)qword_FFFFFFFF82E31330, (__int64)j_placeholder_dab650, a3, v7);
  j_placeholder_dab650(a2, -1);
  v10 = __ROR8__((char *)j_pm_event_queue_pending_check - (char *)j_placeholder_dab660, 3);
  if ( v10 > 0x53 )
    cfi_check_fail_report((__int64)qword_FFFFFFFF82E31350, (__int64)j_placeholder_dab660, v8, v9);
  j_placeholder_dab660(a2, 0);
  v13 = __ROR8__((char *)j_pm_event_queue_pending_check - (char *)j_placeholder_dab670, 3);
  if ( v13 > 0x53 )
    cfi_check_fail_report((__int64)qword_FFFFFFFF82E31370, (__int64)j_placeholder_dab670, v11, v12);
  j_placeholder_dab670(a2, -1);
  if ( dword_FFFFFFFF83F91404 < dword_FFFFFFFF82E31390 )
  {
    v15 = v77;
    if ( *(_DWORD *)(v77 + 48) < *(_DWORD *)(v77 + 44) )
    {
      v76 = v5;
      v78 = a1;
      v16 = umem_magazine_cache_alloc_slow(qword_FFFFFFFF83F91408, 0, 258);
      v74 = v16 + 112;
      knlist_init_default((__int64)(v16 + 112), (__int64 *)v77);
      v18 = __ROR8__((char *)j_nvme_ns_get_geometry_info - (char *)j_placeholder_dab5f0, 3);
      if ( v18 > 0x3A5 )
        cfi_check_fail_report((__int64)qword_FFFFFFFF82E313C0, (__int64)j_placeholder_dab5f0, v17, v18);
      v19 = j_placeholder_dab5f0(a2, v16 + 168);
      if ( v19 != 0 )
      {
        v22 = v19;
        if ( v10 > 0x53 )
          cfi_check_fail_report((__int64)qword_FFFFFFFF82E313E0, (__int64)j_placeholder_dab660, v20, v21);
        j_placeholder_dab660(a2, v22);
        uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83F91408, (unsigned __int64)v16, 0);
        goto LABEL_20;
      }
      v25 = *((_QWORD *)v16 + 24);
      if ( v25 > taskqueue_get_max_threads_rw() )
      {
LABEL_23:
        uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83F91408, (unsigned __int64)v16, 0);
        v22 = 22;
        goto LABEL_20;
      }
      switch ( *((_DWORD *)v16 + 62) )
      {
        case 0:
        case 3:
          break;
        case 1:
        case 4:
          if ( (unsigned int)(*((_DWORD *)v16 + 63) - 1) >= 0x80 )
            goto LABEL_23;
          break;
        default:
          if ( v10 > 0x53 )
            cfi_check_fail_report((__int64)qword_FFFFFFFF82E31400, (__int64)j_placeholder_dab660, v26, v27);
          j_placeholder_dab660(a2, 22);
          goto LABEL_23;
      }
      kmem_bzero_small_buf(v16 + 328, 0x70u, v26, v27, v28, v29, v72);
      *((_QWORD *)v16 + 13) = a2;
      v79 = (unsigned __int64)v16;
      *((_DWORD *)v16 + 54) = v75;
      v32 = *((_DWORD *)v16 + 42);
      switch ( v75 )
      {
        case 1:
          v33 = hdmi_icc_build_msg_ex(0, v86, 0x20000000000000ELL, 0, v30, v31, v73);
          file_exclusive = fd_table_get_file_exclusive(v78, v32, (__int64)v33, &v85);
          goto LABEL_36;
        case 2:
          v38 = hdmi_icc_build_msg_ex(0, v86, 0x20000000000000DLL, 0, v30, v31, v73);
          file_exclusive = fd_table_get_file_shared(v78, v32, (__int64)v38, &v85);
LABEL_36:
          v22 = file_exclusive;
          if ( file_exclusive != 0 )
            goto LABEL_37;
          goto LABEL_39;
        case 3:
          v35 = hdmi_icc_build_msg_ex(0, v86, 0x200000000000100LL, 0, v30, v31, v73);
          v22 = fdesc_fget_wrapper(v78, v32, (__int64)v35, (__int64)&v85);
          if ( v22 != 0 )
          {
LABEL_37:
            uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83F91408, v79, 0);
            if ( v10 > 0x53 )
              cfi_check_fail_report((__int64)qword_FFFFFFFF82E31420, (__int64)j_placeholder_dab660, v39, v40);
LABEL_57:
            j_placeholder_dab660(a2, v22);
            goto LABEL_20;
          }
          v36 = v85;
          v37 = v79;
          if ( *(_QWORD *)(v85 + 24) == 0 )
          {
LABEL_51:
            v22 = 22;
            goto LABEL_52;
          }
LABEL_41:
          *(_QWORD *)(v37 + 88) = v36;
          mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF83F91428, 0, 0);
          v41 = v37;
          v42 = qword_FFFFFFFF83F91430;
          v43 = qword_FFFFFFFF83F91438++;
          ++qword_FFFFFFFF83F91430;
          *(_QWORD *)(v41 + 440) = v43;
          mtx_unlock_flags_internal(&qword_FFFFFFFF83F91428, 0, 0);
          if ( v13 > 0x53 )
            cfi_check_fail_report((__int64)qword_FFFFFFFF82E31440, (__int64)j_placeholder_dab670, v44, v45);
          v22 = 22;
          if ( (unsigned int)j_placeholder_dab670(a2, v42) != 0 )
            goto LABEL_52;
          *(_QWORD *)(v79 + 240) = v42;
          if ( *(_DWORD *)(v79 + 248) == 3 )
          {
            v50 = *(_WORD *)(v79 + 264);
            if ( (v50 & 0xFF4F) != 0 )
              goto LABEL_52;
            v51 = *(_DWORD *)(v79 + 252);
            kmem_bzero_small_buf((char *)&v80, 0x20u, v46, v47, v48, v49, v73);
            v80 = *(_QWORD *)(v79 + 104);
            v81 = -3;
            v82 = v50 | 0x2005;
            v83 = v79;
            v84 = *(_QWORD *)(v79 + 256);
            v22 = kqueue_fd_knote_lookup_and_call(v51, &v80, v78, 1u, v52, v53);
            if ( v22 != 0 )
              goto LABEL_52;
          }
          if ( v10 > 0x53 )
            cfi_check_fail_report((__int64)qword_FFFFFFFF82E31460, (__int64)j_placeholder_dab660, v46, v47);
          j_placeholder_dab660(a2, 36);
          v54 = v79;
          *(_QWORD *)(v79 + 232) = 36;
          *(_QWORD *)(v79 + 72) = v76;
          *(_QWORD *)(v79 + 80) = crhold(*(_QWORD *)(v78 + 320));
          *(_DWORD *)(v79 + 48) = 1;
          *(_QWORD *)(v79 + 96) = 0;
          if ( v75 == 4 )
          {
            aio_job_submit_locked(v79, (__int64)j_aio_job_run_fileops);
          }
          else
          {
            v63 = v85;
            v64 = *(__int64 (__fastcall **)(__int64, __int64, int, int, int, int))(*(_QWORD *)(v85 + 8) + 112LL);
            if ( v64 != nullptr )
            {
              if ( __ROR8__((char *)j_nvme_ns_get_geometry_info - (char *)v64, 3) > 0x3A5u )
              {
                v71 = v85;
                cfi_check_fail_report((__int64)qword_FFFFFFFF82E315F0, (__int64)v64, v55, v56);
                v63 = v71;
              }
              v65 = ((__int64 (__fastcall *)(unsigned __int64, unsigned __int64))v64)(v63, v79);
            }
            else
            {
              v65 = aio_job_physio_setup(v85, v79);
            }
            v54 = v79;
            v22 = v65;
            if ( v65 != 0 )
            {
              apic_release_resource_refcount(*(_QWORD *)(v79 + 80));
LABEL_52:
              knlist_cleardel(v74, __readgsqword(0), 0, 1);
              if ( v85 != 0 )
              {
                v60 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)(v85 + 40), 0xFFFFFFFF);
                if ( (_DWORD)v60 == 1 )
                  fdesc_release_last_ref(v85, v78, v57, v60, v58, v59);
              }
              uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83F91408, v79, 0);
              if ( v10 > 0x53 )
                cfi_check_fail_report((__int64)qword_FFFFFFFF82E31480, (__int64)j_placeholder_dab660, v61, v62);
              goto LABEL_57;
            }
          }
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v77 + 24), 0, 0);
          *(_BYTE *)(v54 + 48) &= ~1u;
          *(_QWORD *)(v54 + 32) = 0;
          v69 = *(__int64 **)(v77 + 72);
          *(_QWORD *)(v54 + 40) = v69;
          *v69 = v54;
          *(_QWORD *)(v77 + 72) = v54 + 32;
          ++*(_DWORD *)(v77 + 48);
          _InterlockedAdd(&dword_FFFFFFFF83F91404, 1u);
          if ( (*(_BYTE *)(v54 + 48) & 0x20) != 0 )
          {
            aiomtx_list_insert_request_tail(v76, v54, v66, (__int64)v69, v67, v68);
          }
          else
          {
            *(_QWORD *)(v54 + 16) = 0;
            v70 = *(__int64 **)(v77 + 120);
            *(_QWORD *)(v54 + 24) = v70;
            *v70 = v54;
            *(_QWORD *)(v77 + 120) = v54 + 16;
          }
          v22 = 0;
          mtx_unlock_flags_internal((volatile signed __int64 *)(v77 + 24), 0, 0);
          goto LABEL_20;
        case 4:
          v85 = 0;
LABEL_39:
          v37 = v79;
          if ( *(_QWORD *)(v79 + 176) == -1 )
            goto LABEL_51;
          v36 = v85;
          goto LABEL_41;
      }
    }
  }
  if ( v10 > 0x53 )
    cfi_check_fail_report((__int64)qword_FFFFFFFF82E313A0, (__int64)j_placeholder_dab660, v14, v15);
  j_placeholder_dab660(a2, 35);
  v22 = 35;
LABEL_20:
  if ( qword_FFFFFFFF83B5C310 != v87 )
    cpumode_stack_overflow_panic(v23);
  return (unsigned int)v22;
}


//########## 0xffffffff80daa1f0 aio_job_unlink_plist_allist_lioj ##########
// direct callees w/ cred-ish names:
__int64 __fastcall aio_job_unlink_plist_allist_lioj(_QWORD *a1, int a2, int a3, _QWORD *a4, __int64 a5, __int64 a6)
{
  char v6; // al
  __int64 v7; // r15
  __int64 v9; // r14
  __int64 v10; // rax
  _QWORD *v11; // r12
  _QWORD **v12; // rax
  _QWORD *v13; // rcx
  __int64 v14; // rax
  _QWORD **v15; // rax
  _QWORD *v16; // rcx
  unsigned __int64 v17; // r12
  __int64 v19; // rax
  _QWORD *v20; // rax
  unsigned __int64 v21; // r12
  volatile signed __int64 *v22; // r15
  volatile signed __int64 *v23; // r14
  __int64 v24; // rdx
  __int64 v25; // r8
  __int64 v26; // r9
  __int64 v27; // rax
  __int64 v28; // rcx
  __int64 v30; // r9
  __int64 *v31; // rcx
  const char *v32; // rsi
  int v33; // edi
  __int64 v34; // r8
  _QWORD *v35; // rdx
  _QWORD *v36; // rcx
  const char *v37; // rsi
  int v38; // edi
  __int64 v39; // r8
  _QWORD *v40; // rdx
  __int64 v41; // r9
  char v42; // [rsp-8h] [rbp-30h]

  v42 = v6;
  v7 = a1[9];
  v9 = *(_QWORD *)(v7 + 912);
  _InterlockedSub(&dword_FFFFFFFF83F91404, 1u);
  --*(_DWORD *)(v9 + 48);
  v10 = a1[2];
  if ( v10 != 0 )
  {
    v11 = a1 + 2;
    if ( *(_QWORD **)(v10 + 24) != a1 + 2 )
    {
      dump_write_crash_context_and_walk((__int64)a1, a2, a3, (__int64)a4, a5, a6);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF80DAA48C,
        (__int64)a1,
        a1[2],
        *(_QWORD *)(a1[2] + 24LL),
        (__int64)(a1 + 2));
      v36 = (_QWORD *)a1[2];
      v37 = "Bad link in \"plist\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p";
      v38 = 3;
      v39 = v36[3];
LABEL_32:
      v40 = a1;
      v41 = (__int64)v11;
      goto LABEL_33;
    }
    a4 = (_QWORD *)a1[3];
    if ( (_QWORD *)*a4 == a1 )
    {
      *(_QWORD *)(v10 + 24) = a4;
      goto LABEL_7;
    }
LABEL_26:
    dump_write_crash_context_and_walk((__int64)a1, a2, a3, (__int64)a4, a5, a6);
    dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF80DAA425, (__int64)a1, a1[3], *(_QWORD *)a1[3]);
    v31 = (__int64 *)a1[3];
    v32 = "Bad link in \"plist\", elm != prev->next, elm=%p prev=%p prev->next=%p";
    v33 = 7;
LABEL_28:
    v34 = *v31;
    v35 = a1;
    goto LABEL_29;
  }
  v12 = (_QWORD **)a1[3];
  if ( *v12 != a1 )
    goto LABEL_26;
  *(_QWORD *)(v9 + 88) = v12;
LABEL_7:
  v13 = (_QWORD *)a1[3];
  *v13 = a1[2];
  v14 = a1[4];
  if ( v14 == 0 )
  {
    v15 = (_QWORD **)a1[5];
    if ( *v15 == a1 )
    {
      *(_QWORD *)(v9 + 72) = v15;
      goto LABEL_13;
    }
    goto LABEL_27;
  }
  v11 = a1 + 4;
  if ( *(_QWORD **)(v14 + 40) != a1 + 4 )
  {
    dump_write_crash_context_and_walk((__int64)a1, a2, a3, (__int64)v13, a5, a6);
    dbg_claim_dump_and_store_ctx_arg5(
      (__int64)&loc_FFFFFFFF80DAA4C1,
      (__int64)a1,
      a1[4],
      *(_QWORD *)(a1[4] + 40LL),
      (__int64)(a1 + 4));
    v36 = (_QWORD *)a1[4];
    v37 = "Bad link in \"allist\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p";
    v38 = 11;
    v39 = v36[5];
    goto LABEL_32;
  }
  v13 = (_QWORD *)a1[5];
  if ( (_QWORD *)*v13 != a1 )
  {
LABEL_27:
    dump_write_crash_context_and_walk((__int64)a1, a2, a3, (__int64)v13, a5, a6);
    dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF80DAA452, (__int64)a1, a1[5], *(_QWORD *)a1[5]);
    v31 = (__int64 *)a1[5];
    v32 = "Bad link in \"allist\", elm != prev->next, elm=%p prev=%p prev->next=%p";
    v33 = 15;
    goto LABEL_28;
  }
  *(_QWORD *)(v14 + 40) = v13;
LABEL_13:
  v16 = (_QWORD *)a1[5];
  *v16 = a1[4];
  v17 = a1[12];
  if ( v17 != 0 )
  {
    --*(_DWORD *)(v17 + 8);
    if ( (*(_DWORD *)(v17 + 4))-- == 1 )
    {
      v19 = *(_QWORD *)(v17 + 96);
      if ( v19 == 0 )
      {
        v20 = *(_QWORD **)(v17 + 104);
        if ( *v20 == v17 )
        {
          *(_QWORD *)(v9 + 104) = v20;
          goto LABEL_21;
        }
        goto LABEL_34;
      }
      if ( *(_QWORD *)(v19 + 104) == v17 + 96 )
      {
        v16 = *(_QWORD **)(v17 + 104);
        if ( *v16 == v17 )
        {
          *(_QWORD *)(v19 + 104) = v16;
LABEL_21:
          **(_QWORD **)(v17 + 104) = *(_QWORD *)(v17 + 96);
          knlist_cleardel((_QWORD *)(v17 + 112), __readgsqword(0), 1, 1);
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v7 + 328), 0, 0);
          ksi_link_remove((_QWORD *)(v17 + 168));
          mtx_unlock_flags_internal((volatile signed __int64 *)(v7 + 328), 0, 0);
          uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83F914D8, v17, 0);
          goto LABEL_22;
        }
LABEL_34:
        dump_write_crash_context_and_walk((__int64)a1, a2, a3, (__int64)v16, a5, a6);
        dbg_claim_dump_and_store_ctx_arg4(
          (__int64)&loc_FFFFFFFF80DAA503,
          v17,
          *(_QWORD *)(v17 + 104),
          **(_QWORD **)(v17 + 104));
        v31 = *(__int64 **)(v17 + 104);
        v32 = "Bad link in \"lioj_list\", elm != prev->next, elm=%p prev=%p prev->next=%p";
        v33 = 23;
        v35 = (_QWORD *)v17;
        v34 = *v31;
LABEL_29:
        tailq_bad_link_panic_fmt(v33, (__int64)v32, (__int64)v35, (__int64)v31, v34, v30, v42);
      }
      dump_write_crash_context_and_walk((__int64)a1, a2, a3, (__int64)v16, a5, a6);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF80DAA53B,
        v17,
        *(_QWORD *)(v17 + 96),
        *(_QWORD *)(*(_QWORD *)(v17 + 96) + 104LL),
        v17 + 96);
      v36 = *(_QWORD **)(v17 + 96);
      v37 = "Bad link in \"lioj_list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p";
      v38 = 19;
      v40 = (_QWORD *)v17;
      v41 = v17 + 96;
      v39 = v36[13];
LABEL_33:
      tailq_bad_link_panic_fmt(v38, (__int64)v37, (__int64)v40, (__int64)v36, v39, v41, v42);
    }
  }
LABEL_22:
  v21 = __readgsqword(0);
  knlist_cleardel(a1 + 14, v21, 1, 1);
  v22 = (volatile signed __int64 *)(v7 + 328);
  mtx_lock_sleep_try_then_sleep(v22, 0, 0);
  ksi_link_remove(a1 + 41);
  mtx_unlock_flags_internal(v22, 0, 0);
  v23 = (volatile signed __int64 *)(v9 + 24);
  mtx_unlock_flags_internal(v23, 0, 0);
  v27 = a1[11];
  if ( v27 != 0 )
  {
    v28 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)(v27 + 40), 0xFFFFFFFF);
    if ( (_DWORD)v28 == 1 )
      fdesc_release_last_ref(a1[11], v21, v24, v28, v25, v26);
  }
  apic_release_resource_refcount(a1[10]);
  uma_magazine_free_bucket_canary_check(qword_FFFFFFFF83F91408, (unsigned __int64)a1, 0);
  return mtx_lock_sleep_try_then_sleep(v23, 0, 0);
}


//########## 0xffffffff80dbbbc0 thread_list_drain_and_free ##########
// direct callees w/ cred-ish names:
__int64 thread_list_drain_and_free()
{
  _QWORD *v0; // rbx
  __int64 result; // rax
  _QWORD *v2; // r14
  __int64 v3; // rdi
  __int64 v4; // rdi

  if ( qword_FFFFFFFF82E32160 != 0 )
  {
    spin_lock_hard_wait_timeout(&qword_FFFFFFFF83FC30B8);
    v0 = (_QWORD *)qword_FFFFFFFF82E32160;
    if ( qword_FFFFFFFF82E32160 != 0 )
    {
      qword_FFFFFFFF82E32160 = 0;
      off_FFFFFFFF82E32168 = &qword_FFFFFFFF82E32160;
      spin_unlock_fast_path(&qword_FFFFFFFF83FC30B8, 0, 0);
      do
      {
        v2 = (_QWORD *)v0[6];
        v3 = v0[40];
        if ( v3 != 0 )
          apic_release_resource_refcount(v3);
        v4 = v0[41];
        if ( v4 != 0 )
          resource_release_limit_object(v4);
        result = thread_free_resources((unsigned __int64)v0);
        v0 = v2;
      }
      while ( v2 != nullptr );
    }
    else
    {
      return spin_unlock_fast_path(&qword_FFFFFFFF83FC30B8, 0, 0);
    }
  }
  return result;
}


//########## 0xffffffff80dbbc80 thread_cred_release ##########
// direct callees w/ cred-ish names:
__int64 __fastcall thread_cred_release(__int64 a1)
{
  __int64 v2; // rdi
  __int64 result; // rax
  __int64 v4; // rdi

  v2 = *(_QWORD *)(a1 + 320);
  if ( v2 != 0 )
    result = apic_release_resource_refcount(v2);
  v4 = *(_QWORD *)(a1 + 328);
  if ( v4 != 0 )
    return resource_release_limit_object(v4);
  return result;
}


//########## 0xffffffff80dbbf50 thread_sync_cred_from_proc ##########
// direct callees w/ cred-ish names:
int __fastcall thread_sync_cred_from_proc(__int64 a1)
{
  __int64 v1; // r13
  __int64 v3; // rbx
  __int64 v4; // rdi
  __int64 v5; // r12
  __int64 v6; // rdi
  int result; // eax

  v1 = *(_QWORD *)(a1 + 8);
  v3 = 0;
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v1 + 328), 0, 0);
  v4 = *(_QWORD *)(v1 + 64);
  if ( *(_QWORD *)(a1 + 320) != v4 )
  {
    v3 = *(_QWORD *)(a1 + 320);
    *(_QWORD *)(a1 + 320) = crhold(v4);
  }
  v5 = *(_QWORD *)(a1 + 328);
  v6 = *(_QWORD *)(v1 + 96);
  if ( v5 == v6 )
    v5 = 0;
  else
    *(_QWORD *)(a1 + 328) = proc_refcount_acquire(v6);
  *(_DWORD *)(a1 + 1048) = *(_DWORD *)(v1 + 524);
  result = mtx_unlock_flags_internal((volatile signed __int64 *)(v1 + 328), 0, 0);
  if ( v3 != 0 )
    result = apic_release_resource_refcount(v3);
  if ( v5 != 0 )
    return resource_release_limit_object(v5);
  return result;
}


//########## 0xffffffff80dbc480 thread_cleanup_release_resources ##########
// direct callees w/ cred-ish names:
__int64 __fastcall thread_cleanup_release_resources(__int64 a1)
{
  __int64 *v1; // rbx
  __int64 v2; // rdi
  __int64 v3; // rdi

  v1 = *(__int64 **)(a1 + 16);
  mtx_lock_spin_hard_wait_acquire(v1);
  spin_unlock_fast_path((_QWORD *)(*v1 + 24), 0, 0);
  cpuset_rel(v1[12]);
  v1[12] = 0;
  gc_ring_free_ring_buffer((__int64)v1);
  v2 = v1[40];
  if ( v2 != 0 )
    apic_release_resource_refcount(v2);
  v3 = v1[41];
  if ( v3 != 0 )
    resource_release_limit_object(v3);
  return thread_list_drain_and_free();
}


//########## 0xffffffff80e14a90 proc_reap_remove_from_lists ##########
// direct callees w/ cred-ish names:
void __fastcall proc_reap_remove_from_lists(__int64 a1, unsigned __int64 a2, int *a3, char a4)
{
  char v4; // al
  __int64 v5; // r14
  int v9; // eax
  int v10; // eax
  __int64 v11; // r8
  __int64 v12; // r9
  int v13; // edx
  _QWORD *v14; // rcx
  __int64 v15; // rdi
  int v16; // esi
  __int64 v17; // r8
  __int64 v18; // r9
  __int64 v19; // rax
  unsigned __int64 v20; // rcx
  unsigned __int64 *v21; // rax
  volatile signed __int64 *v22; // rdi
  int v23; // ecx
  int v24; // ecx
  __int64 *v25; // rax
  __int64 v26; // r12
  __int64 v27; // rdx
  _QWORD *v28; // rcx
  __int64 v29; // rdi
  int v30; // esi
  __int64 v31; // r8
  __int64 v32; // r9
  __int64 v33; // rax
  __int64 v34; // r13
  __int64 v35; // rcx
  __int64 *v36; // rax
  int v37; // edx
  _QWORD *v38; // rcx
  __int64 v39; // rdi
  int v40; // esi
  __int64 v41; // r8
  __int64 v42; // r9
  __int64 v43; // rax
  __int64 v44; // rcx
  _QWORD *v45; // rax
  int v46; // edx
  __int64 v47; // rcx
  int v48; // esi
  __int64 v49; // r8
  __int64 v50; // r9
  unsigned __int64 v51; // rcx
  __int64 v52; // r8
  __int64 v53; // r9
  __int64 v54; // rcx
  int v55; // r8d
  int v56; // r9d
  unsigned __int64 v57; // rax
  __int64 v58; // rcx
  unsigned __int64 v59; // rcx
  __int64 v60; // r8
  __int64 v61; // r9
  __int64 v62; // r9
  __int64 *v63; // rcx
  const char *v64; // rsi
  int v65; // edi
  __int64 v66; // rcx
  const char *v67; // rsi
  int v68; // edi
  __int64 v69; // rdx
  __int64 v70; // r9
  __int64 v71; // r8
  char v72; // [rsp-8h] [rbp-30h]

  v72 = v4;
  v5 = *(_QWORD *)(a1 + 8);
  spin_unlock_fast_path((_QWORD *)(a2 + 56), 0, 0);
  if ( a3 != nullptr )
  {
    v9 = *(_DWORD *)(a2 + 2608) | (unsigned __int16)((unsigned __int16)*(_DWORD *)(a2 + 2604) << 8);
    *a3 = v9;
    if ( (~*(_BYTE *)(a2 + 1376) & 9) == 0 )
      *a3 = v9 | 0x80;
  }
  if ( (a4 & 8) != 0 )
  {
    v22 = (volatile signed __int64 *)(a2 + 328);
LABEL_39:
    mtx_unlock_flags_internal(v22, 0, 0);
    sx_xunlock((__int64)qword_FFFFFFFF837C9E60, 0, 0, v59, v60, v61);
    return;
  }
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v5 + 328), 0, 0);
  ksi_link_remove(*(_QWORD **)(a2 + 432));
  mtx_unlock_flags_internal((volatile signed __int64 *)(v5 + 328), 0, 0);
  v10 = *(_DWORD *)(a2 + 504);
  if ( v10 != 0 && v10 != *(_DWORD *)(*(_QWORD *)(a2 + 224) + 188LL) )
  {
    mtx_unlock_flags_internal((volatile signed __int64 *)(a2 + 328), 0, 0);
    v23 = *(_DWORD *)(a2 + 968);
    if ( (v23 & 1) != 0 )
    {
      v57 = a2;
      if ( (v23 & 2) == 0 )
      {
        v57 = a2;
        do
        {
          v58 = *(_QWORD *)(v57 + 3128);
          v57 = v58 - 3120;
        }
        while ( (*(_BYTE *)(v58 - 2152) & 2) == 0 );
      }
      v26 = *(_QWORD *)(v57 + 3128) - 3136LL;
    }
    else
    {
      v24 = *(_DWORD *)(a2 + 504);
      v25 = (__int64 *)(a2 + 224);
      if ( v24 != 0 && *(_DWORD *)(*v25 + 188) != v24 )
        v25 = &qword_FFFFFFFF837C8750;
      v26 = *v25;
    }
    mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v26 + 328), 0, 0);
    mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a2 + 328), 0, 0);
    proc_p_sibling_unlink(a2, v26);
    *(_DWORD *)(a2 + 504) = 0;
    mtx_unlock_flags_internal((volatile signed __int64 *)(a2 + 328), 0, 0);
    proc_signal_all_thread_wrapper(v26, 0x14u, *(_QWORD *)(a2 + 432));
    sx_xlock_sig_or_panic(v26);
    sce_sbl_socket_buffer_reset_count_release(a2 + 3056, 0);
    v22 = (volatile signed __int64 *)(v26 + 328);
    goto LABEL_39;
  }
  *(_DWORD *)(a2 + 504) = 0;
  mtx_unlock_flags_internal((volatile signed __int64 *)(a2 + 328), 0, 0);
  sx_xlock((__int64)qword_FFFFFFFF837C9E80, 0, 0, 0, v11, v12);
  v19 = *(_QWORD *)a2;
  if ( *(_QWORD *)a2 != 0 )
  {
    if ( *(_QWORD *)(v19 + 8) != a2 )
    {
      dump_write_crash_context_and_walk(v15, v16, v13, (__int64)v14, v17, v18);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF80E14FB5,
        a2,
        *(_QWORD *)a2,
        *(_QWORD *)(*(_QWORD *)a2 + 8LL),
        a2);
      v66 = *(_QWORD *)a2;
      v67 = "Bad link in \"p_list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p";
      v68 = 55;
      v69 = a2;
      v70 = a2;
      v71 = *(_QWORD *)(*(_QWORD *)a2 + 8LL);
      goto LABEL_48;
    }
    v14 = *(_QWORD **)(a2 + 8);
    if ( *v14 == a2 )
    {
      *(_QWORD *)(v19 + 8) = v14;
      v20 = *(_QWORD *)a2;
      v21 = *(unsigned __int64 **)(a2 + 8);
      goto LABEL_19;
    }
LABEL_40:
    dump_write_crash_context_and_walk(v15, v16, v13, (__int64)v14, v17, v18);
    dbg_claim_dump_and_store_ctx_arg4((__int64)&loc_FFFFFFFF80E14F15, a2, *(_QWORD *)(a2 + 8), **(_QWORD **)(a2 + 8));
    v63 = *(__int64 **)(a2 + 8);
    v64 = "Bad link in \"p_list\", elm != prev->next, elm=%p elm->prev=%p *elm->prev=%p";
    v65 = 59;
    goto LABEL_43;
  }
  v21 = *(unsigned __int64 **)(a2 + 8);
  if ( *v21 != a2 )
    goto LABEL_40;
  v20 = 0;
LABEL_19:
  *v21 = v20;
  sx_xunlock((__int64)qword_FFFFFFFF837C9E80, 0, 0, v20, v17, v18);
  v33 = *(_QWORD *)(a2 + 232);
  if ( v33 != 0 )
  {
    v34 = a2 + 232;
    if ( *(_QWORD *)(v33 + 240) != a2 + 232 )
    {
      dump_write_crash_context_and_walk(v29, v30, v27, (__int64)v28, v31, v32);
      dbg_claim_dump_and_store_ctx_arg5(
        (__int64)&loc_FFFFFFFF80E14FF1,
        a2,
        *(_QWORD *)(a2 + 232),
        *(_QWORD *)(*(_QWORD *)(a2 + 232) + 240LL),
        a2 + 232);
      v66 = *(_QWORD *)(a2 + 232);
      v67 = "Bad link in \"p_sibling\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p";
      v68 = 63;
      v71 = *(_QWORD *)(v66 + 240);
LABEL_47:
      v69 = a2;
      v70 = v34;
LABEL_48:
      tailq_bad_link_panic_fmt(v68, (__int64)v67, v69, v66, v71, v70, v72);
    }
    v28 = *(_QWORD **)(a2 + 240);
    if ( *v28 == a2 )
    {
      *(_QWORD *)(v33 + 240) = v28;
      v35 = *(_QWORD *)(a2 + 232);
      v36 = *(__int64 **)(a2 + 240);
      goto LABEL_25;
    }
LABEL_41:
    dump_write_crash_context_and_walk(v29, v30, v27, (__int64)v28, v31, v32);
    dbg_claim_dump_and_store_ctx_arg4(
      (__int64)&loc_FFFFFFFF80E14F42,
      a2,
      *(_QWORD *)(a2 + 240),
      **(_QWORD **)(a2 + 240));
    v63 = *(__int64 **)(a2 + 240);
    v64 = "Bad link in \"p_sibling\", elm != prev->next, elm=%p elm->prev=%p *elm->prev=%p";
    v65 = 67;
    goto LABEL_43;
  }
  v36 = *(__int64 **)(a2 + 240);
  if ( *v36 != a2 )
    goto LABEL_41;
  v35 = 0;
LABEL_25:
  *v36 = v35;
  reaper_abandon_children(a2, 1, v27, v35, v31, v32);
  v43 = *(_QWORD *)(a2 + 272);
  if ( v43 == 0 )
  {
    v45 = *(_QWORD **)(a2 + 280);
    if ( *v45 == a2 )
    {
      v44 = 0;
      goto LABEL_31;
    }
    goto LABEL_42;
  }
  v34 = a2 + 272;
  if ( *(_QWORD *)(v43 + 280) != a2 + 272 )
  {
    dump_write_crash_context_and_walk(v39, v40, v37, (__int64)v38, v41, v42);
    dbg_claim_dump_and_store_ctx_arg5(
      (__int64)&loc_FFFFFFFF80E15032,
      a2,
      *(_QWORD *)(a2 + 272),
      *(_QWORD *)(*(_QWORD *)(a2 + 272) + 280LL),
      a2 + 272);
    v66 = *(_QWORD *)(a2 + 272);
    v67 = "Bad link in \"p_reapsibling\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p";
    v68 = 71;
    v71 = *(_QWORD *)(v66 + 280);
    goto LABEL_47;
  }
  v38 = *(_QWORD **)(a2 + 280);
  if ( *v38 != a2 )
  {
LABEL_42:
    dump_write_crash_context_and_walk(v39, v40, v37, (__int64)v38, v41, v42);
    dbg_claim_dump_and_store_ctx_arg4(
      (__int64)&loc_FFFFFFFF80E14F75,
      a2,
      *(_QWORD *)(a2 + 280),
      **(_QWORD **)(a2 + 280));
    v63 = *(__int64 **)(a2 + 280);
    v64 = "Bad link in \"p_reapsibling\", elm != prev->next, elm=%p elm->prev=%p *elm->prev=%p";
    v65 = 75;
LABEL_43:
    tailq_bad_link_panic_fmt(v65, (__int64)v64, a2, (__int64)v63, *v63, v62, v72);
  }
  *(_QWORD *)(v43 + 280) = v38;
  v44 = *(_QWORD *)(a2 + 272);
  v45 = *(_QWORD **)(a2 + 280);
LABEL_31:
  *v45 = v44;
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a2 + 328), 0, 0);
  proc_p_orphan_unlink(a2, v48, v46, v47, v49, v50);
  mtx_unlock_flags_internal((volatile signed __int64 *)(a2 + 328), 0, 0);
  proc_pglist_remove(a2);
  if ( *(_QWORD *)(a2 + 960) != 0 )
    fpdfs_node_release_unlocked(a2);
  sx_xunlock((__int64)qword_FFFFFFFF837C9E60, 0, 0, v51, v52, v53);
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a2 + 328), 0, 0);
  knlist_destroy_51cae0(*(_QWORD *)(a2 + 2880));
  *(_QWORD *)(a2 + 2880) = 0;
  mtx_unlock_flags_internal((volatile signed __int64 *)(a2 + 328), 0, 0);
  *(_QWORD *)(a2 + 2604) = 0;
  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v5 + 328), 0, 0);
  ruadd(*(_QWORD *)(v5 + 88), v5 + 760, a2 + 560, a2 + 704);
  mtx_unlock_flags_internal((volatile signed __int64 *)(v5 + 328), 0, 0);
  uidinfo_proccnt_reserve(*(_QWORD *)(*(_QWORD *)(a2 + 64) + 40LL), 0xFFFFFFFF, 0, v54, v55, v56);
  apic_release_resource_refcount(*(_QWORD *)(a2 + 64));
  proc_set_cred(a2, 0);
  kern_proc_vmmap_entry_release(*(volatile signed __int32 **)(a2 + 2576));
  *(_QWORD *)(a2 + 2576) = 0;
  ksi_release_ref(*(_QWORD *)(a2 + 168));
  *(_QWORD *)(a2 + 168) = 0;
  thread_cleanup_release_resources(a2);
  vm_vmspace_exitfree_wrapper(a2);
  seqc_noop_return_zero_a(a2 + 3108);
  uma_magazine_free_bucket_canary_check(qword_FFFFFFFF837C9E50, a2, 0);
  _InterlockedAdd(&dword_FFFFFFFF82E49C50, 0xFFFFFFFF);
}


//########## 0xffffffff80e297e0 vfs_export ##########
// direct callees w/ cred-ish names:
__int64 __fastcall vfs_export(__int64 a1, __int64 a2)
{
  unsigned int v2; // r13d
  int v5; // r12d
  __int64 v6; // rcx
  __int64 v7; // rsi
  __int64 v8; // r8
  __int64 v9; // r9
  unsigned __int64 v10; // r14
  int v11; // eax
  __int64 v12; // r13
  __int64 v13; // rdx
  __int64 v14; // rcx
  __int64 (__fastcall *v15)(); // r12
  __int64 v16; // rcx
  __int64 v17; // r13
  __int64 v18; // rdx
  __int64 v19; // rcx
  __int64 (__fastcall *v20)(); // r12
  __int64 v21; // rcx
  __int64 v22; // rdi
  __int64 v23; // rax
  __int64 v24; // rdx
  const char *v25; // rsi
  __int64 v26; // rdi
  __int64 v27; // rcx
  __int64 v29; // rax
  int v30; // ecx
  int v31; // r8d
  int v32; // r9d
  int v33; // ecx
  int v34; // r8d
  int v35; // r9d
  __int64 v36; // rax
  __int64 v37; // r13
  unsigned __int64 v38; // r12
  unsigned __int64 v39; // r14
  __int64 v40; // rcx
  __int64 v41; // r8
  __int64 v42; // r9
  __int64 v43; // rcx
  __int64 v44; // r8
  __int64 v45; // r9
  unsigned int v46; // eax
  __int64 v47; // rcx
  __int64 v48; // r8
  __int64 v49; // r9
  unsigned __int64 v50; // rdi
  __int64 v51; // rdx
  unsigned __int8 v52; // al
  unsigned __int64 v53; // rdi
  char *v54; // r14
  unsigned int v55; // eax
  unsigned __int8 v56; // al
  int v57; // eax
  __int64 v58; // r13
  __int64 *v59; // rdi
  int v60; // esi
  __int64 v61; // rdx
  __int64 v62; // rcx
  __int64 (__fastcall *v63)(unsigned __int8 *, char *, __int64, unsigned __int64); // r12
  __int64 v64; // r12
  __int64 v65; // rcx
  __int64 v66; // rdx
  __int64 v67; // rcx
  __int64 v68; // r8
  __int64 v69; // r9
  __int64 v70; // rax
  int v71; // ecx
  int v72; // r8d
  int v73; // r9d
  int v74; // ecx
  int v75; // r8d
  int v76; // r9d
  char v77; // [rsp+0h] [rbp-50h]
  char v78; // [rsp+0h] [rbp-50h]
  char *v79; // [rsp+8h] [rbp-48h]
  unsigned __int64 v80; // [rsp+10h] [rbp-40h]
  unsigned __int8 *v81; // [rsp+18h] [rbp-38h]
  unsigned __int64 v82; // [rsp+20h] [rbp-30h]
  unsigned __int64 v83; // [rsp+20h] [rbp-30h]

  v2 = 22;
  if ( *(_DWORD *)(a2 + 136) <= 4u )
  {
    v5 = a1 + 736;
    v2 = 0;
    _lockmgr_args(a1 + 736, 0x80000, 0, 0, 0, 0, 0, 0);
    v10 = *(_QWORD *)(a1 + 688);
    v11 = *(_DWORD *)a2;
    if ( (*(_DWORD *)a2 & 0x20000) != 0 )
    {
      if ( v10 == 0 )
      {
        v2 = 2;
        goto LABEL_31;
      }
      v82 = *(_QWORD *)(a1 + 688);
      if ( (*(_BYTE *)(a1 + 155) & 0x20) != 0 )
      {
        if ( dword_FFFFFFFF837CA318 != 0 )
        {
          dword_FFFFFFFF837CA318 = 0;
          if ( qword_FFFFFFFF837CA340 != 0 )
          {
            free_large_block(qword_FFFFFFFF837CA340, (__int64)&qword_FFFFFFFF82E3CB40);
            qword_FFFFFFFF837CA340 = 0;
          }
        }
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 24), 0, 0);
        *(_BYTE *)(a1 + 155) &= ~0x20u;
        mtx_unlock_flags_internal((volatile signed __int64 *)(a1 + 24), 0, 0);
        v10 = v82;
      }
      v12 = *(_QWORD *)(v10 + 136);
      if ( v12 != 0 )
      {
        rw_wlock_hard((volatile signed __int64 *)(v12 + 240), 0, 0);
        v15 = *(__int64 (__fastcall **)())(v12 + 48);
        if ( __ROR8__((char *)j_stub_return_6_ec3970 - (char *)v15, 3) > 0xBEu )
          cfi_check_fail_report((__int64)qword_FFFFFFFF82E39FC0, *(_QWORD *)(v12 + 48), v13, v14);
        ((void (__fastcall *)(__int64, void *, __int64))v15)(v12, &sub_FFFFFFFF8046F2D8, v12);
        rw_wunlock_cookie((volatile signed __int64 *)(v12 + 240), 0, 0, v16);
        rw_destroy(v12 + 240);
        rn_freehead_destroy((__int64 *)(v10 + 136));
        v10 = v82;
      }
      v17 = *(_QWORD *)(v10 + 144);
      if ( v17 != 0 )
      {
        rw_wlock_hard((volatile signed __int64 *)(v17 + 240), 0, 0);
        v20 = *(__int64 (__fastcall **)())(v17 + 48);
        if ( __ROR8__((char *)j_stub_return_6_ec3970 - (char *)v20, 3) > 0xBEu )
          cfi_check_fail_report((__int64)qword_FFFFFFFF82E39FC0, *(_QWORD *)(v17 + 48), v18, v19);
        ((void (__fastcall *)(__int64, void *, __int64))v20)(v17, &sub_FFFFFFFF8046F2D8, v17);
        rw_wunlock_cookie((volatile signed __int64 *)(v17 + 240), 0, 0, v21);
        rw_destroy(v17 + 240);
        rn_freehead_destroy((__int64 *)(v10 + 144));
        v10 = v82;
      }
      v22 = *(_QWORD *)(v10 + 104);
      if ( v22 != 0 )
        apic_release_resource_refcount(v22);
      *(_QWORD *)(a1 + 688) = 0;
      free_large_block(v10, (__int64)&qword_FFFFFFFF81D28F50);
      v2 = 0;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 24), 0, 0);
      *(_BYTE *)(a1 + 153) &= 0xFCu;
      mtx_unlock_flags_internal((volatile signed __int64 *)(a1 + 24), 0, 0);
      v5 = a1 + 736;
      if ( (*(_BYTE *)(a2 + 1) & 1) == 0 )
        goto LABEL_31;
    }
    else
    {
      if ( (v11 & 0x100) == 0 )
        goto LABEL_31;
      if ( v10 != 0 )
      {
        if ( (v11 & 0x20000000) == 0 )
        {
LABEL_27:
          v24 = *(unsigned int *)(a2 + 8);
          if ( (_DWORD)v24 != 0 )
          {
            v25 = "ex_anon.cr_version: %d != %d";
            v26 = a1;
            v27 = 0;
LABEL_29:
            vfs_opt_get_errmsg_option(v26, (__int64)v25, v24, v27, v8, v9, v77);
            v2 = 22;
            goto LABEL_31;
          }
          v24 = *(unsigned __int8 *)(a2 + 104);
          if ( *(_BYTE *)(a2 + 104) == 0 )
          {
            if ( (*(_BYTE *)(a1 + 153) & 2) != 0 )
            {
              vfs_opt_get_errmsg_option(a1, (__int64)"MNT_DEFEXPORTED already set for mount %p", a1, v6, v8, v9, v77);
              v2 = 1;
              goto LABEL_31;
            }
            *(_DWORD *)(v10 + 96) = *(_DWORD *)a2;
            v29 = apic_alloc_resource_table();
            *(_QWORD *)(v10 + 104) = v29;
            v30 = *(_DWORD *)(a2 + 12);
            *(_DWORD *)(v29 + 4) = v30;
            cr_groups_set_sorted_unique(*(_QWORD *)(v10 + 104), *(__int16 *)(a2 + 16), (char *)(a2 + 20), v30, v31, v32);
            *(_QWORD *)(*(_QWORD *)(v10 + 104) + 48LL) = qword_FFFFFFFF82E36FE0;
            proc_refcount_acquire_e15a40(*(_QWORD *)(*(_QWORD *)(v10 + 104) + 48LL));
            *(_DWORD *)(v10 + 112) = *(_DWORD *)(a2 + 136);
            bcopy_overlap_safe((char *)(a2 + 140), (char *)(v10 + 116), 0x14u, v33, v34, v35, v77);
            mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 24), 0, 0);
            *(_BYTE *)(a1 + 153) |= 2u;
            mtx_unlock_flags_internal((volatile signed __int64 *)(a1 + 24), 0, 0);
            goto LABEL_38;
          }
          if ( (unsigned __int8)v24 >= 0xE1u )
          {
            v25 = "ex_addrlen %d is greater than %d";
            v26 = a1;
            v27 = 224;
            goto LABEL_29;
          }
          v83 = v10;
          v36 = malloc(
                  *(unsigned __int8 *)(a2 + 104) + (unsigned __int64)*(unsigned __int8 *)(a2 + 120) + 136,
                  (__int64)&qword_FFFFFFFF82E39FA0,
                  0x102u);
          v37 = *(_QWORD *)(a2 + 96);
          v38 = *(unsigned __int8 *)(a2 + 104);
          v39 = v36;
          sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v40, v41, v42);
          v46 = uaccess_copyin_user_buf(v37, (char *)(v39 + 136), v38, v43, v44, v45, v77);
          if ( v46 != 0 )
          {
            v2 = v46;
            v5 = a1 + 736;
            v50 = v39;
LABEL_68:
            free_large_block(v50, (__int64)&qword_FFFFFFFF82E39FA0);
            goto LABEL_31;
          }
          v51 = *(unsigned __int8 *)(v39 + 137);
          v81 = (unsigned __int8 *)(v39 + 136);
          if ( (unsigned __int8)(v51 - 43) <= 0xD5u )
          {
            vfs_opt_get_errmsg_option(a1, (__int64)"Invalid saddr->sa_family: %d", v51, v47, v48, v49, v78);
            v50 = v39;
            v2 = 22;
LABEL_44:
            v5 = a1 + 736;
            goto LABEL_68;
          }
          v52 = *(_BYTE *)(a2 + 104);
          v5 = a1 + 736;
          v80 = v39;
          if ( *v81 > v52 )
            *v81 = v52;
          v53 = v83;
          if ( *(_BYTE *)(a2 + 120) != 0 )
          {
            v54 = (char *)&v81[v52];
            v55 = copyin_pager_swap_commit(
                    *(_QWORD *)(a2 + 112),
                    v54,
                    *(unsigned __int8 *)(a2 + 120),
                    (__int64)v81,
                    v48,
                    v49,
                    v78);
            if ( v55 != 0 )
            {
              v50 = v80;
              v2 = v55;
              goto LABEL_68;
            }
            v56 = *(_BYTE *)(a2 + 120);
            if ( (unsigned __int8)*v54 > v56 )
              *v54 = v56;
            v53 = v83;
          }
          else
          {
            v54 = nullptr;
          }
          v57 = *(unsigned __int8 *)(v80 + 137);
          if ( v57 == 28 )
          {
            v58 = *(_QWORD *)(v53 + 144);
            v79 = v54;
            if ( v58 == 0 )
            {
              v59 = (__int64 *)(v53 + 144);
              v60 = 64;
              goto LABEL_60;
            }
          }
          else
          {
            if ( v57 != 2 )
              goto LABEL_67;
            v58 = *(_QWORD *)(v53 + 136);
            v79 = v54;
            if ( v58 == 0 )
            {
              v59 = (__int64 *)(v53 + 136);
              v60 = 32;
LABEL_60:
              v58 = radix_node_head_create(v59, v60);
              if ( v58 != 0 )
                goto LABEL_61;
              LOBYTE(v57) = *(_BYTE *)(v80 + 137);
LABEL_67:
              vfs_opt_get_errmsg_option(
                a1,
                (__int64)"%s %s %d",
                (__int64)"Unable to initialize radix node head ",
                (__int64)"for address family",
                (unsigned __int8)v57,
                v49,
                v78);
              v50 = v80;
              v2 = 55;
              goto LABEL_68;
            }
          }
LABEL_61:
          rw_wlock_hard((volatile signed __int64 *)(v58 + 240), 0, 0);
          v63 = *(__int64 (__fastcall **)(unsigned __int8 *, char *, __int64, unsigned __int64))(v58 + 24);
          if ( __ROR8__((char *)j_rn_addroute_mask_aware - (char *)v63, 3) > 2u )
            cfi_check_fail_report((__int64)qword_FFFFFFFF82E3A000, *(_QWORD *)(v58 + 24), v61, v62);
          v64 = v63(v81, v79, v58, v80);
          rw_wunlock_cookie((volatile signed __int64 *)(v58 + 240), 0, 0, v65);
          if ( v80 != v64 )
          {
            vfs_opt_get_errmsg_option(
              a1,
              (__int64)"netcred already exists for given addr/mask",
              v66,
              v67,
              v68,
              v69,
              v78);
            v50 = v80;
            v2 = 1;
            goto LABEL_44;
          }
          *(_DWORD *)(v80 + 96) = *(_DWORD *)a2;
          v70 = apic_alloc_resource_table();
          *(_QWORD *)(v80 + 104) = v70;
          v71 = *(_DWORD *)(a2 + 12);
          *(_DWORD *)(v70 + 4) = v71;
          cr_groups_set_sorted_unique(*(_QWORD *)(v80 + 104), *(__int16 *)(a2 + 16), (char *)(a2 + 20), v71, v72, v73);
          *(_QWORD *)(*(_QWORD *)(v80 + 104) + 48LL) = qword_FFFFFFFF82E36FE0;
          proc_refcount_acquire_e15a40(*(_QWORD *)(*(_QWORD *)(v80 + 104) + 48LL));
          *(_DWORD *)(v80 + 112) = *(_DWORD *)(a2 + 136);
          bcopy_overlap_safe((char *)(a2 + 140), (char *)(v80 + 116), 0x14u, v74, v75, v76, v78);
          v5 = a1 + 736;
LABEL_38:
          v2 = 0;
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 24), 0, 0);
          *(_BYTE *)(a1 + 153) |= 1u;
          mtx_unlock_flags_internal((volatile signed __int64 *)(a1 + 24), 0, 0);
          goto LABEL_31;
        }
        goto LABEL_25;
      }
    }
    v23 = malloc(0x98u, (__int64)&qword_FFFFFFFF81D28F50, 0x102u);
    *(_QWORD *)(a1 + 688) = v23;
    v10 = v23;
    if ( (*(_DWORD *)a2 & 0x20000000) == 0 )
      goto LABEL_27;
LABEL_25:
    v2 = smi_cl45_transfer_e29f20(a1, v7, a2, v6, v8, v9);
    if ( v2 == 0 )
    {
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(a1 + 24), 0, 0);
      *(_BYTE *)(a1 + 155) |= 0x20u;
      mtx_unlock_flags_internal((volatile signed __int64 *)(a1 + 24), 0, 0);
      goto LABEL_27;
    }
LABEL_31:
    _lockmgr_args(v5, 0x100000, 0, 0, 0, 0, 0, 0);
    hash_table_remove_matching_entries(*(_QWORD **)(a1 + 168), (__int64)"export");
    hash_table_remove_matching_entries(*(_QWORD **)(a1 + 160), (__int64)"export");
  }
  return v2;
}


//########## 0xffffffff80edeb10 proc_fork_create_child ##########
// direct callees w/ cred-ish names:
__int64 __fastcall proc_fork_create_child(__int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  __int64 result; // rax
  unsigned int v7; // r15d
  int v8; // ebx
  int v9; // r14d
  __int64 *v10; // rax
  _QWORD *v11; // rcx
  __int64 v12; // r12
  int v13; // ebx
  unsigned int v14; // eax
  unsigned int v15; // r14d
  __int64 *v16; // r12
  unsigned __int64 v17; // rcx
  __int64 v18; // r8
  __int64 v19; // r9
  char *v20; // rax
  __int64 v21; // rbx
  _DWORD *v22; // rcx
  __int64 v23; // r14
  int v24; // r12d
  __int64 v25; // r12
  unsigned int v26; // r15d
  unsigned int v27; // r15d
  char *v28; // rax
  __int64 v29; // rdx
  __int64 v30; // rsi
  __int64 v31; // rbx
  __int64 v32; // rax
  __int64 v33; // rax
  __int64 v34; // r8
  __int64 v35; // r9
  int v36; // eax
  int v37; // r8d
  int v38; // r9d
  __int64 v39; // rcx
  unsigned __int64 entry_locked; // rdx
  __int64 v41; // r14
  __int64 v42; // rcx
  __int64 v43; // r8
  __int64 v44; // r9
  unsigned __int64 v45; // rcx
  __int64 v46; // r8
  __int64 v47; // r9
  __int64 v48; // rdx
  __int64 v49; // r8
  __int64 v50; // r9
  __int64 v51; // rcx
  __int64 v53; // [rsp+10h] [rbp-50h]
  char *v54; // [rsp+10h] [rbp-50h]
  __int64 v55; // [rsp+10h] [rbp-50h]
  __int64 v56; // [rsp+18h] [rbp-48h]
  __int64 v57; // [rsp+18h] [rbp-48h]
  __int64 v58; // [rsp+20h] [rbp-40h] BYREF
  unsigned __int64 v59; // [rsp+28h] [rbp-38h] BYREF
  __int64 v60; // [rsp+30h] [rbp-30h]

  v60 = qword_FFFFFFFF83B5C310;
  result = 22;
  v7 = *(_DWORD *)a2;
  if ( (*(_DWORD *)a2 & 0x60008F8B) != 0 )
    goto LABEL_2;
  LOBYTE(a5) = (v7 & 0x80000) == 0;
  v8 = *(_DWORD *)a2 & 0x1004;
  if ( v8 == 4100
    || ((unsigned __int8)a5 & ((v7 & 0xFF00000) != 0)) != 0
    || (((v7 & 0xFF00000) >= 0x8000001) & (unsigned __int8)(v7 >> 19)) != 0 )
  {
    goto LABEL_2;
  }
  v9 = *(_DWORD *)(a2 + 4);
  if ( (v7 & 0x10000000) != 0 )
  {
    if ( (v7 & 0x10) == 0 || *(_QWORD *)(a2 + 24) == 0 || *(_DWORD *)(a2 + 32) > 3u )
      goto LABEL_2;
    v10 = (__int64 *)(a1 + 8);
LABEL_15:
    v12 = *v10;
    v59 = 0;
    v13 = _InterlockedIncrement(&dword_FFFFFFFF82E49C50);
    v56 = a1;
    if ( v13 >= dword_FFFFFFFF83B6043C - 10 )
    {
      if ( (unsigned int)gbase_ioctl_dispatch_request(*(_QWORD *)(a1 + 320), 4) != 0 || v13 >= dword_FFFFFFFF83B6043C )
        goto LABEL_23;
    }
    else if ( v13 >= dword_FFFFFFFF83B6043C )
    {
LABEL_23:
      sx_xlock((__int64)qword_FFFFFFFF837C9E80, 0, 0, 0, a5, a6);
      if ( (unsigned int)ratelimit_check_and_inc(qword_FFFFFFFF84051CA8, &dword_FFFFFFFF84051CA4, 1) != 0 )
        j_kprintf_va_log_hdmi_entry(
          (unsigned int)"maxproc limit exceeded by uid %u (pid %d); see tuning(7) and login.conf(5)\n",
          *(_DWORD *)(*(_QWORD *)(v56 + 320) + 8LL),
          *(_DWORD *)(v12 + 188),
          v17,
          v18,
          v19);
      v16 = nullptr;
      sx_xunlock((__int64)qword_FFFFFFFF837C9E80, 0, 0, v17, v18, v19);
      v15 = 35;
      goto LABEL_64;
    }
    if ( (v7 & 0x10000000) != 0 )
    {
      v14 = procdesc_falloc(v56, &v59, *(_QWORD *)(a2 + 24), *(unsigned int *)(a2 + 32), *(_QWORD *)(a2 + 40));
      if ( v14 != 0 )
      {
        v15 = v14;
        v16 = nullptr;
        goto LABEL_64;
      }
    }
    v53 = v12;
    v58 = 0;
    if ( v9 == 0 )
      v9 = dword_FFFFFFFF81D13F98;
    v20 = umem_magazine_cache_alloc_slow(qword_FFFFFFFF837C9E50, 0, 2);
    v21 = *((_QWORD *)v20 + 2);
    v16 = (__int64 *)v20;
    if ( v21 != 0 )
    {
      j_cpumode_cmc_thread_release(0, *((_QWORD *)v20 + 2));
      if ( *(_QWORD *)(v21 + 1136) == 0 )
        goto LABEL_32;
      if ( *(_DWORD *)(v21 + 1144) != v9 )
      {
        vm_thread_kstack_cache_free(v21);
LABEL_32:
        if ( (unsigned int)thread_cpuset_check_and_bind(v21, v9) == 0 )
          goto LABEL_54;
      }
    }
    else
    {
      v28 = thread_alloc_checked(v9);
      if ( v28 == (char *)-1LL )
      {
        v15 = 1;
        v31 = 0;
        goto LABEL_62;
      }
      v21 = (__int64)v28;
      if ( v28 == nullptr )
        goto LABEL_54;
      thread_ctx_init_with_callout((__int64)v16, (__int64)v28);
    }
    if ( (v7 & 0x20) != 0 )
    {
      v55 = 0;
LABEL_56:
      v32 = crhold(*(_QWORD *)(v56 + 320));
      cr_set_loginclass((__int64)v16, v32);
      v33 = knlist_alloc(v16 + 38);
      v16[360] = v33;
      knlist_init_locks(v33, v16 + 38, nullptr, nullptr, nullptr, nullptr);
      v16[378] = 0;
      v16[379] = (__int64)(v16 + 378);
      sx_slock((__int64)qword_FFFFFFFF837C9E60, 0);
      sx_xlock((__int64)qword_FFFFFFFF837C9E80, 0, 0, 0, v34, v35);
      v36 = gbase_ioctl_dispatch_request(*(_QWORD *)(v56 + 320), 160);
      v39 = *(_QWORD *)(v56 + 320);
      entry_locked = 0;
      v41 = *(_QWORD *)(v39 + 40);
      if ( v36 != 0 )
        entry_locked = plimit_get_entry_locked(v56, 7);
      if ( (unsigned int)uidinfo_proccnt_reserve(v41, 1u, entry_locked, v39, v37, v38) != 0 )
      {
        proc_fork_create(v56, (int *)a2, (__int64)v16, v21, v55, v59);
        result = 0;
        goto LABEL_2;
      }
      sx_sunlock((__int64)qword_FFFFFFFF837C9E60, 0, 0, v42, v43, v44);
      sx_xunlock((__int64)qword_FFFFFFFF837C9E80, 0, 0, v45, v46, v47);
      v31 = v55;
      v15 = 35;
LABEL_62:
      apic_release_resource_refcount(v16[8]);
      v16[8] = 0;
      if ( v31 == 0 )
        goto LABEL_64;
      goto LABEL_63;
    }
    v55 = vmspace_fork(*(_QWORD *)(v53 + 512), &v58);
    if ( v55 != 0 )
    {
      if ( (unsigned int)swap_reserve(v58, v30, v29) == 0 )
      {
        swap_reserve_release_locked(v58);
        v31 = v55;
        v15 = 12;
LABEL_63:
        vmspace_free(v31);
LABEL_64:
        uma_magazine_free_bucket_canary_check(qword_FFFFFFFF837C9E50, (unsigned __int64)v16, 0);
        if ( ((v7 >> 28) & (v59 != 0)) == 1 )
        {
          mp4t_fdl_release_slot(v56, v59, **(_DWORD **)(a2 + 24));
          v51 = (unsigned int)_InterlockedExchangeAdd((volatile signed __int32 *)(v59 + 40), 0xFFFFFFFF);
          if ( (_DWORD)v51 == 1 )
            fdesc_release_last_ref(v59, v56, v48, v51, v49, v50);
        }
        _InterlockedAdd(&dword_FFFFFFFF82E49C50, 0xFFFFFFFF);
        pause_sbt_usec_wait((__int64)"fork", qword_FFFFFFFF83B603D0 * (dword_FFFFFFFF83B60440 / 2), 0, 0x100u);
        result = v15;
        goto LABEL_2;
      }
      goto LABEL_56;
    }
LABEL_54:
    v15 = 12;
    goto LABEL_64;
  }
  v10 = (__int64 *)(a1 + 8);
  if ( (v7 & 0x10) != 0 )
    goto LABEL_15;
  v11 = *(_QWORD **)(a2 + 16);
  if ( v11 != nullptr )
  {
    *v11 = 0;
  }
  else
  {
    v22 = *(_DWORD **)(a2 + 8);
    if ( v22 != nullptr )
      *v22 = 0;
  }
  v23 = *v10;
  if ( (v7 & 0x1004) == 0
    || (*(_DWORD *)(v23 + 176) & 0x280) != 0x80
    || (v57 = a1,
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v23 + 328), 0, 0),
        v24 = thread_suspend_check_sched_mode(v23, 2u),
        mtx_unlock_flags_internal((volatile signed __int64 *)(v23 + 328), 0, 0),
        a1 = v57,
        result = 0xFFFFFFFFLL,
        v24 == 0) )
  {
    v25 = a1;
    result = vm_fault_proc_setup_check(a1, 0, 0, 0, v7);
    if ( (_DWORD)result == 0 )
    {
      if ( (v7 & 0x1000) != 0 )
      {
        v54 = filedesc_copy_table(*(_QWORD *)(*(_QWORD *)(v25 + 8) + 72LL), 0);
        mp4t_fdl_dump_process_info(v25);
        result = 0;
        *(_QWORD *)(v23 + 72) = v54;
      }
      if ( (v7 & 4) != 0 )
      {
        v26 = result;
        filedesc_replace_fdtable_shared(v25);
        result = v26;
      }
    }
    if ( v8 != 0 && (*(_DWORD *)(v23 + 176) & 0x280) == 0x80 )
    {
      v27 = result;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v23 + 328), 0, 0);
      thread_proc_set_suspend_state(v23, 2);
      mtx_unlock_flags_internal((volatile signed __int64 *)(v23 + 328), 0, 0);
      result = v27;
    }
  }
LABEL_2:
  if ( qword_FFFFFFFF83B5C310 != v60 )
    cpumode_stack_overflow_panic(a1);
  return result;
}


