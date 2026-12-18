// containing fn entry 0xffffffff8051cd20
// anchor 0xffffffff8051cd20 (knlist_helper_cd20)


void FUN_ffffffff8051cd20(long *param_1,long param_2)

{
  int *piVar1;
  ulong uVar2;
  code *pcVar3;
  long *plVar4;
  long *plVar5;
  int iVar6;
  long *plVar7;
  long lVar8;
  undefined8 uVar9;
  
  lVar8 = param_1[5];
  FUN_ffffffff806cf8d0(lVar8 + 0x18,0,0,0);
  uVar2 = param_1[6];
  if (*(int *)param_1[0xd] == 0) {
    plVar7 = (long *)(((uVar2 >> 8 ^ uVar2) & *(ulong *)(lVar8 + 0xc0)) * 8 + *(long *)(lVar8 + 200)
                     );
  }
  else {
    plVar7 = (long *)(uVar2 * 8 + *(long *)(lVar8 + 0xb8));
  }
  plVar5 = (long *)*plVar7;
  if ((long *)*plVar7 != (long *)0x0) {
    while (plVar4 = plVar5, plVar4 != param_1) {
      plVar7 = plVar4;
      plVar5 = (long *)*plVar4;
    }
    *plVar7 = *plVar4;
  }
  if ((*(byte *)(param_1 + 10) & 2) != 0) {
    FUN_ffffffff80520110(param_1);
  }
  if (*(long *)(lVar8 + 0x120) != 0) {
    if (param_2 == 0) {
      uVar9 = 0;
    }
    else {
      uVar9 = *(undefined8 *)(param_2 + 8);
    }
    iVar6 = FUN_ffffffff807af990(*(long *)(lVar8 + 0x120),0xe,1,uVar9);
    if (iVar6 != 0) {
      FUN_ffffffff80a01050();
      FUN_ffffffff80a00f10(0xffffffff8051ceb0);
      FUN_ffffffff80ec8050(0x43,"knote bg return failed.\n");
                    /* WARNING: Does not return */
      pcVar3 = (code *)invalidInstructionException();
      (*pcVar3)();
    }
  }
  if ((*(uint *)(lVar8 + 0xb0) & 4) != 0) {
    *(uint *)(lVar8 + 0xb0) = *(uint *)(lVar8 + 0xb0) & 0xfffffffb;
    FUN_ffffffff80e329b0(lVar8);
  }
  FUN_ffffffff806cfe70(lVar8 + 0x18,0,0,0);
  if (*(int *)param_1[0xd] != 0) {
    LOCK();
    piVar1 = (int *)(param_1[0xc] + 0x28);
    iVar6 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar6 == 1) {
      FUN_ffffffff80939110(param_1[0xc],param_2);
    }
    param_1[0xc] = 0;
  }
  if ((0xffffffdd < (int)(short)param_1[7] - 1U) &&
     (lVar8 = (long)~(int)(short)param_1[7] * 0x10, *(int *)(&DAT_ffffffff81cd98d8 + lVar8) == 0)) {
    FUN_ffffffff806cf8d0(&DAT_ffffffff830a9230,0,0,0);
    *(int *)(&DAT_ffffffff81cd98dc + lVar8) = *(int *)(&DAT_ffffffff81cd98dc + lVar8) + -1;
    FUN_ffffffff806cfe70(&DAT_ffffffff830a9230,0,0,0);
  }
  param_1[0xd] = 0;
  FUN_ffffffff80644f20(DAT_ffffffff830a92d8,param_1,0);
  return;
}

