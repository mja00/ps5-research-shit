// containing fn entry 0xffffffff8051ffb0
// anchor 0xffffffff8051ffb0 (kq_helper_ffb0)


undefined8 FUN_ffffffff8051ffb0(undefined8 *param_1,long param_2)

{
  code *pcVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  long *in_GS_OFFSET;
  
  if ((*(long *)(param_2 + 0x120) != 0) &&
     (iVar2 = FUN_ffffffff807af540
                        (*(long *)(param_2 + 0x120),0xe,1,*(undefined8 *)(*in_GS_OFFSET + 8)),
     iVar2 != 0)) {
    return 0x23;
  }
  if (*(int *)param_1[0xd] == 0) {
    if (*(long *)(param_2 + 200) == 0) {
      if (*(long *)(param_2 + 0x120) == 0) {
        return 0xc;
      }
      iVar2 = FUN_ffffffff807af990
                        (*(long *)(param_2 + 0x120),0xe,1,*(undefined8 *)(*in_GS_OFFSET + 8));
      if (iVar2 == 0) {
        return 0xc;
      }
      FUN_ffffffff80a01050();
      FUN_ffffffff80a00f10(0xffffffff805200e7);
      uVar4 = 0x3f;
      goto LAB_ffffffff80520104;
    }
    puVar3 = (undefined8 *)
             (*(long *)(param_2 + 200) +
             (((ulong)param_1[6] >> 8 ^ param_1[6]) & *(ulong *)(param_2 + 0xc0)) * 8);
  }
  else {
    if ((ulong)(long)*(int *)(param_2 + 0xb4) <= (ulong)param_1[6]) {
      if (*(long *)(param_2 + 0x120) == 0) {
        return 0xc;
      }
      iVar2 = FUN_ffffffff807af990
                        (*(long *)(param_2 + 0x120),0xe,1,*(undefined8 *)(*in_GS_OFFSET + 8));
      if (iVar2 == 0) {
        return 0xc;
      }
      FUN_ffffffff80a01050();
      FUN_ffffffff80a00f10(0xffffffff8052008b);
      uVar4 = 0x3b;
LAB_ffffffff80520104:
      FUN_ffffffff80ec8050(uVar4,"knote bg return failed.\n");
                    /* WARNING: Does not return */
      pcVar1 = (code *)invalidInstructionException();
      (*pcVar1)();
    }
    puVar3 = (undefined8 *)(param_1[6] * 8 + *(long *)(param_2 + 0xb8));
  }
  *param_1 = *puVar3;
  *puVar3 = param_1;
  return 0;
}

