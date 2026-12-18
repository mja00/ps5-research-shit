// containing fn entry 0xffffffff8051abc0
// anchor 0xffffffff8051abc0 (kq_helper_abc0)


void FUN_ffffffff8051abc0(long param_1)

{
  long lVar1;
  long *plVar2;
  uint uVar3;
  
  lVar1 = *(long *)(param_1 + 0x28);
  *(undefined8 *)(param_1 + 0x18) = 0;
  plVar2 = *(long **)(lVar1 + 0x40);
  *(long **)(param_1 + 0x20) = plVar2;
  *plVar2 = param_1;
  *(long *)(lVar1 + 0x40) = param_1 + 0x18;
  *(byte *)(param_1 + 0x50) = *(byte *)(param_1 + 0x50) | 2;
  *(int *)(lVar1 + 0x48) = *(int *)(lVar1 + 0x48) + 1;
  uVar3 = *(uint *)(lVar1 + 0xb0);
  if ((uVar3 & 2) != 0) {
    *(uint *)(lVar1 + 0xb0) = uVar3 & 0xfffffffd;
    FUN_ffffffff80e329b0(lVar1);
    uVar3 = *(uint *)(lVar1 + 0xb0);
  }
  if ((uVar3 & 1) != 0) {
    FUN_ffffffff806f8240(lVar1 + 0x50,0x58);
    uVar3 = *(uint *)(lVar1 + 0xb0);
    if (*(long *)(lVar1 + 0x50) == 0) {
      uVar3 = uVar3 & 0xfffffffe;
      *(uint *)(lVar1 + 0xb0) = uVar3;
    }
  }
  if ((*(long *)(lVar1 + 0x60) != 0) && ((uVar3 & 0x20) == 0)) {
    FUN_ffffffff806f39e0(DAT_ffffffff830a9258,lVar1 + 0xd0);
    uVar3 = *(uint *)(lVar1 + 0xb0) | 0x20;
    *(uint *)(lVar1 + 0xb0) = uVar3;
  }
  if ((uVar3 & 8) == 0) {
    return;
  }
  FUN_ffffffff8076b150(lVar1 + 0xa0,0x17,0);
  return;
}

