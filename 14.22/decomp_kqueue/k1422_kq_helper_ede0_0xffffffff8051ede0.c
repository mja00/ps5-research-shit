// containing fn entry 0xffffffff8051ede0
// anchor 0xffffffff8051ede0 (kq_helper_ede0)


long FUN_ffffffff8051ede0(long param_1)

{
  long lVar1;
  code *pcVar2;
  
  lVar1 = *(long *)(param_1 + 0x10);
  if (lVar1 != 0) {
    pcVar2 = *(code **)(lVar1 + 8);
    if (0x8ca < ((ulong)((long)&LAB_ffffffff8046d260 + -(long)pcVar2) >> 3 | -(long)pcVar2 << 0x3d))
    {
      FUN_ffffffff80658740(&DAT_ffffffff81cd9890,pcVar2);
    }
    (*pcVar2)(*(undefined8 *)(lVar1 + 0x28));
  }
  return lVar1;
}

