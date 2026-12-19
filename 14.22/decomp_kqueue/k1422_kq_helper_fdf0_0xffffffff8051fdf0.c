// containing fn entry 0xffffffff8051fdf0
// anchor 0xffffffff8051fdf0 (kq_helper_fdf0)


undefined8 FUN_ffffffff8051fdf0(long param_1,int *param_2,int param_3,int param_4)

{
  code *pcVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  int iVar6;
  undefined8 local_40;
  long local_38;
  
  local_38 = DAT_ffffffff83b5c310;
  if (*param_2 == 0) {
    if (*(long *)(param_1 + 0xc0) == 0) {
      lVar4 = FUN_ffffffff80e670f0(0x40,&DAT_ffffffff81cd94b0,&local_40);
      if (lVar4 == 0) goto LAB_ffffffff8051ff3b;
      FUN_ffffffff806cf8d0(param_1 + 0x18,0,0,0);
      if (*(long *)(param_1 + 0xc0) == 0) {
        *(long *)(param_1 + 200) = lVar4;
        *(undefined8 *)(param_1 + 0xc0) = local_40;
        lVar4 = 0;
      }
      goto LAB_ffffffff8051ff71;
    }
LAB_ffffffff8051fee0:
    lVar4 = 0;
  }
  else {
    if (param_3 < *(int *)(param_1 + 0xb4)) goto LAB_ffffffff8051fee0;
    iVar6 = *(int *)(param_1 + 0xb4) + -0x100;
    do {
      iVar6 = iVar6 + 0x100;
    } while (iVar6 <= param_3);
    lVar3 = FUN_ffffffff80e34bd0((long)iVar6 << 3,&DAT_ffffffff81cd94b0,2 - (uint)(param_4 == 0));
    if (lVar3 == 0) {
LAB_ffffffff8051ff3b:
      uVar5 = 0xc;
      goto LAB_ffffffff8051ff8d;
    }
    FUN_ffffffff806cf8d0(param_1 + 0x18,0,0,0);
    iVar2 = *(int *)(param_1 + 0xb4);
    lVar4 = lVar3;
    if (iVar2 <= param_3) {
      if (*(long *)(param_1 + 0xb8) == 0) {
        lVar4 = 0;
      }
      else {
        FUN_ffffffff80461810(*(long *)(param_1 + 0xb8),lVar3,(long)iVar2 << 3);
        lVar4 = *(long *)(param_1 + 0xb8);
        *(undefined8 *)(param_1 + 0xb8) = 0;
        iVar2 = *(int *)(param_1 + 0xb4);
      }
      FUN_ffffffff80460c20(lVar3 + (long)iVar2 * 8,(long)(iVar6 - iVar2) << 3);
      *(int *)(param_1 + 0xb4) = iVar6;
      *(long *)(param_1 + 0xb8) = lVar3;
    }
LAB_ffffffff8051ff71:
    FUN_ffffffff806cfe70(param_1 + 0x18,0,0,0);
  }
  FUN_ffffffff80e34e80(lVar4,&DAT_ffffffff81cd94b0);
  uVar5 = 0;
LAB_ffffffff8051ff8d:
  if (DAT_ffffffff83b5c310 != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar5;
}

