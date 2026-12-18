// containing fn entry 0xffffffff8051ac90
// anchor 0xffffffff8051ac90 (kqueue_register_modify)


/* WARNING: Removing unreachable block (ram,0xffffffff8051b01a) */
/* WARNING: Removing unreachable block (ram,0xffffffff8051b029) */
/* WARNING: Removing unreachable block (ram,0xffffffff8051b036) */
/* WARNING: Removing unreachable block (ram,0xffffffff8051b06d) */
/* WARNING: Removing unreachable block (ram,0xffffffff8051b07c) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_ffffffff8051ac90(long param_1,ulong *param_2,long param_3,int param_4)

{
  undefined **ppuVar1;
  int iVar2;
  int *piVar3;
  ulong uVar4;
  ulong uVar5;
  code *pcVar6;
  bool bVar7;
  int iVar8;
  uint uVar9;
  long lVar10;
  long lVar11;
  undefined8 uVar12;
  long *plVar13;
  long *plVar14;
  uint uVar15;
  undefined8 *puVar16;
  bool bVar17;
  bool bVar18;
  undefined8 *local_68;
  undefined1 local_48 [16];
  long local_38;
  
  iVar8 = 0x16;
  local_38 = DAT_ffffffff83b5c310;
  if (((~*(ushort *)((long)param_2 + 10) & 0xc) != 0) && (0xffffffdd < (int)(short)param_2[1] - 1U))
  {
    lVar10 = (long)~(int)(short)param_2[1];
    lVar11 = lVar10 * 0x10;
    ppuVar1 = &PTR_DAT_ffffffff81cd98d0 + lVar10 * 2;
    if (*(int *)(&DAT_ffffffff81cd98d8 + lVar11) == 0) {
      FUN_ffffffff806cf8d0(&DAT_ffffffff830a9230,0,0,0);
      *(int *)(&DAT_ffffffff81cd98dc + lVar11) = *(int *)(&DAT_ffffffff81cd98dc + lVar11) + 1;
      if (*ppuVar1 == (undefined *)0x0) {
        *ppuVar1 = &DAT_ffffffff81cd92f8;
      }
      FUN_ffffffff806cfe70(&DAT_ffffffff830a9230,0,0,0);
    }
    piVar3 = (int *)*ppuVar1;
    if (piVar3 != (int *)0x0) {
      if ((*(byte *)((long)param_2 + 10) & 1) == 0) {
        local_68 = (undefined8 *)0x0;
      }
      else {
        local_68 = (undefined8 *)
                   FUN_ffffffff806446e0(DAT_ffffffff830a92d8,0,0x102 - (uint)(param_4 == 0));
      }
      plVar13 = (undefined8 *)0x0;
      lVar10 = param_1 + 0x18;
      do {
        while (*piVar3 == 0) {
          if ((*(byte *)((long)param_2 + 10) & 1) != 0) {
            FUN_ffffffff8051fdf0(param_1,piVar3,*param_2,param_4);
          }
          FUN_ffffffff806cf8d0(lVar10,0,0,0);
          if ((((short)param_2[1] == -5) && ((*(byte *)((long)param_2 + 0xb) & 0x60) != 0)) ||
             (*(ulong *)(param_1 + 0xc0) == 0)) {
            bVar17 = false;
LAB_ffffffff8051af9e:
            if (plVar13 == (undefined8 *)0x0) {
LAB_ffffffff8051b0ec:
              if ((*(byte *)((long)param_2 + 10) & 1) == 0) {
                bVar7 = false;
                FUN_ffffffff806cfe70(lVar10,0,0,0);
                iVar8 = 2;
              }
              else if (local_68 == (undefined8 *)0x0) {
                local_68 = (undefined8 *)0x0;
                FUN_ffffffff806cfe70(lVar10,0,0,0);
                iVar8 = 0xc;
                bVar7 = false;
              }
              else {
                local_68[0xc] = 0;
                local_68[5] = param_1;
                local_68[0xd] = piVar3;
                *(undefined4 *)((long)local_68 + 0x54) = *(undefined4 *)((long)param_2 + 0xc);
                local_68[0xb] = param_2[2];
                *(undefined4 *)((long)param_2 + 0xc) = 0;
                param_2[2] = 0;
                local_68[7] = param_2[1];
                uVar4 = *param_2;
                uVar5 = param_2[3];
                local_68[8] = 0;
                local_68[9] = uVar5;
                local_68[6] = uVar4;
                *(ushort *)((long)local_68 + 0x3a) = *(ushort *)((long)local_68 + 0x3a) & 0xfef0;
                *(undefined4 *)(local_68 + 10) = 0x18;
                *(uint *)(local_68 + 10) = ((*(ushort *)((long)param_2 + 10) & 8) >> 3) * 4 + 0x18;
                iVar8 = FUN_ffffffff8051ffb0(local_68);
                FUN_ffffffff806cfe70(lVar10,0,0,0);
                if (iVar8 == 0) {
                  pcVar6 = *(code **)((int *)local_68[0xd] + 2);
                  if (0x703 < ((ulong)((long)&LAB_ffffffff804688a8 + -(long)pcVar6) >> 3 |
                              -(long)pcVar6 << 0x3d)) {
                    FUN_ffffffff80658740(&DAT_ffffffff81cd9c00,pcVar6);
                  }
                  iVar8 = (*pcVar6)(local_68);
                  if (iVar8 == 0) {
                    plVar14 = (long *)FUN_ffffffff8051ede0(local_68);
                    bVar7 = true;
                    puVar16 = (undefined8 *)0x0;
                    goto LAB_ffffffff8051b417;
                  }
                  FUN_ffffffff8051cd20(local_68,param_3);
                  bVar7 = true;
                  local_68 = (undefined8 *)0x0;
                }
                else {
                  bVar7 = true;
                  if (*(int *)local_68[0xd] != 0) {
                    LOCK();
                    piVar3 = (int *)(local_68[0xc] + 0x28);
                    iVar2 = *piVar3;
                    *piVar3 = *piVar3 + -1;
                    UNLOCK();
                    if (iVar2 == 1) {
                      FUN_ffffffff80939110(local_68[0xc],param_3);
                    }
                    local_68[0xc] = 0;
                  }
                }
              }
LAB_ffffffff8051b555:
              if (bVar17) {
                FUN_ffffffff806cfe70(&DAT_ffffffff830a9288,0,0,0);
                FUN_ffffffff80e798b0(*(long *)(*(long *)(param_3 + 8) + 0x48) + 0x40,0,0);
              }
              goto LAB_ffffffff8051b064;
            }
LAB_ffffffff8051afa7:
            uVar9 = *(uint *)(plVar13 + 10);
            if ((uVar9 & 0x10) == 0) goto LAB_ffffffff8051b2b4;
            if (bVar17) {
              FUN_ffffffff806cfe70(&DAT_ffffffff830a9288,0,0,0);
              FUN_ffffffff80e798b0(*(long *)(*(long *)(param_3 + 8) + 0x48) + 0x40,0,0);
            }
          }
          else {
            uVar4 = *param_2;
            bVar17 = false;
            plVar13 = *(long **)(*(long *)(param_1 + 200) +
                                ((uVar4 >> 8 ^ uVar4) & *(ulong *)(param_1 + 0xc0)) * 8);
            while( true ) {
              if (plVar13 == (undefined8 *)0x0) goto LAB_ffffffff8051b0ec;
              if ((uVar4 == plVar13[6]) && ((short)param_2[1] == *(short *)(plVar13 + 7))) break;
              plVar13 = (long *)*plVar13;
            }
            uVar9 = *(uint *)(plVar13 + 10);
            if ((uVar9 & 0x10) == 0) {
              bVar17 = false;
LAB_ffffffff8051b2b4:
              if ((*(ushort *)((long)param_2 + 10) & 2) == 0) {
                uVar15 = uVar9;
                if ((*(ushort *)((long)param_2 + 10) & 0x100) != 0) {
                  *(byte *)((long)plVar13 + 0x3a) = *(byte *)((long)plVar13 + 0x3a) | 0x10;
                  uVar15 = uVar9 | 1;
                  *(uint *)(plVar13 + 10) = uVar15;
                  if ((uVar9 & 6) == 0) {
                    FUN_ffffffff8051abc0(plVar13);
                    uVar15 = *(uint *)(plVar13 + 10);
                  }
                }
                uVar9 = uVar15 & 0xfffffeeb;
                if ((*(ushort *)((long)param_2 + 10) & 4) == 0) {
                  uVar9 = *(ushort *)((long)param_2 + 10) >> 1 & 4 | uVar15;
                }
                *(uint *)(plVar13 + 10) = uVar9 | 0x110;
                FUN_ffffffff806cfe70(lVar10,0,0,0);
                plVar14 = (long *)plVar13[2];
                if (plVar14 != (long *)0x0) {
                  pcVar6 = (code *)plVar14[1];
                  if (0x8ca < ((ulong)((long)&LAB_ffffffff8046d260 + -(long)pcVar6) >> 3 |
                              -(long)pcVar6 << 0x3d)) {
                    FUN_ffffffff80658740(&DAT_ffffffff81cd9890,pcVar6);
                  }
                  (*pcVar6)(plVar14[5]);
                }
                plVar13[9] = param_2[3];
                if ((*piVar3 == 0) && (pcVar6 = *(code **)(piVar3 + 8), pcVar6 != (code *)0x0)) {
                  if (0x11 < ((ulong)((long)&LAB_ffffffff80471318 + -(long)pcVar6) >> 3 |
                             -(long)pcVar6 << 0x3d)) {
                    FUN_ffffffff80658740(&DAT_ffffffff81cd9c40,pcVar6);
                  }
                  (*pcVar6)(plVar13,param_2,1);
                }
                else {
                  *(undefined4 *)((long)plVar13 + 0x54) = *(undefined4 *)((long)param_2 + 0xc);
                  plVar13[0xb] = param_2[2];
                }
                bVar7 = false;
                puVar16 = local_68;
                local_68 = plVar13;
LAB_ffffffff8051b417:
                if ((*(byte *)(local_68 + 10) & 4) == 0) {
                  pcVar6 = *(code **)(local_68[0xd] + 0x18);
                  if (0x53 < ((ulong)((long)&LAB_ffffffff80476c88 + -(long)pcVar6) >> 3 |
                             -(long)pcVar6 << 0x3d)) {
                    FUN_ffffffff80658740(&DAT_ffffffff81cd9c60,pcVar6);
                  }
                  iVar8 = (*pcVar6)(local_68,0);
                  FUN_ffffffff806cf8d0(lVar10,0,0,0);
                  uVar9 = *(uint *)(local_68 + 10);
                  if (iVar8 != 0) {
                    uVar9 = uVar9 | 1;
                    *(uint *)(local_68 + 10) = uVar9;
                  }
                }
                else {
                  FUN_ffffffff806cf8d0(lVar10,0,0,0);
                  uVar9 = *(uint *)(local_68 + 10);
                }
                if ((uVar9 & 7) == 1) {
                  FUN_ffffffff8051abc0(local_68);
                  uVar9 = *(uint *)(local_68 + 10);
                }
                *(uint *)(local_68 + 10) = uVar9 & 0xfffffeef;
                if (plVar14 != (long *)0x0) {
                  if ((int)plVar14[6] == 0) {
                    bVar18 = false;
                  }
                  else {
                    bVar18 = *plVar14 == 0;
                  }
                  pcVar6 = (code *)plVar14[2];
                  if (0x8ca < ((ulong)((long)&LAB_ffffffff8046d260 + -(long)pcVar6) >> 3 |
                              -(long)pcVar6 << 0x3d)) {
                    FUN_ffffffff80658740(&DAT_ffffffff81cd98b0,pcVar6);
                  }
                  (*pcVar6)(plVar14[5]);
                  if (bVar18) {
                    plVar14[2] = 0;
                    plVar14[1] = 0;
                    plVar14[5] = 0;
                    *plVar14 = 0;
                    FUN_ffffffff80e34e80(plVar14,&DAT_ffffffff81cd94b0);
                  }
                }
                if ((*(uint *)(param_1 + 0xb0) & 4) != 0) {
                  *(uint *)(param_1 + 0xb0) = *(uint *)(param_1 + 0xb0) & 0xfffffffb;
                  FUN_ffffffff80e329b0();
                }
                iVar8 = 0;
                FUN_ffffffff806cfe70(lVar10,0,0,0);
                local_68 = puVar16;
              }
              else {
                iVar8 = 0;
                *(uint *)(plVar13 + 10) = uVar9 | 0x10;
                FUN_ffffffff806cfe70(lVar10,0,0,0);
                if ((*(byte *)(plVar13 + 10) & 8) == 0) {
                  pcVar6 = *(code **)(plVar13[0xd] + 0x10);
                  if (0x8ca < ((ulong)((long)&LAB_ffffffff8046d260 + -(long)pcVar6) >> 3 |
                              -(long)pcVar6 << 0x3d)) {
                    FUN_ffffffff80658740(&DAT_ffffffff81cd9c20,pcVar6);
                  }
                  (*pcVar6)(plVar13);
                }
                FUN_ffffffff8051cd20(plVar13,param_3);
                bVar7 = false;
              }
              goto LAB_ffffffff8051b555;
            }
          }
          *(byte *)(param_1 + 0xb0) = *(byte *)(param_1 + 0xb0) | 4;
          FUN_ffffffff80e322f0(param_1,param_1,0x2058,"kqflxwt",0,0,0x100);
        }
        uVar4 = *param_2;
        if (0x7fffffff < uVar4) {
          iVar8 = 9;
          break;
        }
        uVar12 = FUN_ffffffff804c40c0(0,local_48,0x400000000000020,0);
        iVar8 = FUN_ffffffff8093a130(param_3,uVar4 & 0xffffffff,uVar12);
        if (iVar8 != 0) break;
        if (((*(byte *)((long)param_2 + 10) & 1) == 0) ||
           (iVar8 = FUN_ffffffff8051fdf0(param_1,piVar3,*param_2), iVar8 == 0)) {
          bVar17 = false;
          if (_DAT_00000020 == 5) {
            if (lRam0000000000000000 == param_1) {
              iVar8 = 0x16;
              break;
            }
            FUN_ffffffff80e78f30(*(long *)(*(long *)(param_3 + 8) + 0x48) + 0x40,0,0,0);
            FUN_ffffffff806cf8d0(&DAT_ffffffff830a9288,0,0,0);
            bVar17 = true;
          }
          FUN_ffffffff806cf8d0(lVar10,0,0,0);
          if ((ulong)(long)*(int *)(param_1 + 0xb4) <= *param_2) goto LAB_ffffffff8051af9e;
          plVar13 = (long *)(*param_2 * 8 + *(long *)(param_1 + 0xb8));
          do {
            plVar13 = (long *)*plVar13;
            if (plVar13 == (long *)0x0) goto LAB_ffffffff8051b0ec;
          } while ((short)param_2[1] != *(short *)(plVar13 + 7));
          goto LAB_ffffffff8051afa7;
        }
        LOCK();
        iVar8 = _DAT_00000028 + -1;
        UNLOCK();
        bVar17 = _DAT_00000028 == 1;
        _DAT_00000028 = iVar8;
        if (bVar17) {
          FUN_ffffffff80939110(0,param_3);
        }
        iVar8 = FUN_ffffffff8051fdf0(param_1,piVar3,*param_2);
      } while (iVar8 == 0);
      bVar7 = false;
LAB_ffffffff8051b064:
      FUN_ffffffff80644f20(DAT_ffffffff830a92d8,local_68,0);
      if ((!bVar7) && (*(int *)(&DAT_ffffffff81cd98d8 + lVar11) == 0)) {
        FUN_ffffffff806cf8d0(&DAT_ffffffff830a9230,0,0,0);
        *(int *)(&DAT_ffffffff81cd98dc + lVar11) = *(int *)(&DAT_ffffffff81cd98dc + lVar11) + -1;
        FUN_ffffffff806cfe70(&DAT_ffffffff830a9230,0,0,0);
      }
    }
  }
  if (DAT_ffffffff83b5c310 != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return iVar8;
}

