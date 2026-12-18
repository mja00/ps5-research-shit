//==== 0xffffffff80ecdbf0 dbg_thread_command_dispatch ====
// callers: 0xffffffff8046e1a8:j_dbg_thread_command_dispatch
__int64 __fastcall dbg_thread_command_dispatch(__int64 a1, unsigned int *a2, __int64 a3)
{
  __int64 *v3; // r9
  __int64 result; // rax
  __int64 v5; // rcx
  __int64 v6; // r8
  __int64 v7; // r14
  unsigned __int64 v8; // r15
  int v9; // r12d
  __int64 v10; // r13
  bool v11; // bl
  __int64 v12; // rcx
  __int64 v13; // r8
  __int64 v14; // r9
  int v15; // r12d
  __int64 v16; // r12
  __int64 v17; // rbx
  __int64 v18; // rdi
  int v19; // r15d
  __int64 v20; // rax
  unsigned int v21; // ecx
  __int64 v22; // r12
  int v23; // r15d
  __int64 v24; // rbx
  __int64 v25; // rdi
  __int64 v26; // rax
  volatile signed __int64 *v27; // rdi
  __int64 v28; // rbx
  __int64 v29; // rdx
  __int64 v30; // rcx
  __int64 v31; // rdi
  __int64 v32; // rsi
  __int64 v33; // r8
  __int64 v34; // r9
  __int64 v35; // rsi
  __int64 v36; // r14
  __int64 v38; // rdx
  __int64 v39; // rcx
  __int64 v40; // r8
  __int64 v41; // r9
  __int64 v42; // rcx
  __int64 v43; // r8
  __int64 v44; // r9
  __int64 v45; // r12
  _BOOL4 v46; // r15d
  __int64 v47; // rdi
  unsigned int v48; // r14d
  bool v49; // bl
  __int64 v51; // rcx
  __int64 v52; // r8
  __int64 v53; // r9
  __int64 v54; // r15
  int v56; // r14d
  __int64 v57; // r15
  __int64 v58; // rdi
  __int64 v59; // rax
  __int64 v60; // rbx
  __int64 v61; // rcx
  __int64 v62; // r8
  __int64 v63; // r9
  unsigned __int64 v64; // rdx
  int v65; // ecx
  __int64 v66; // r12
  volatile signed __int64 *v67; // rbx
  __int64 v68; // r12
  int v69; // r13d
  __int64 v70; // r14
  __int64 v71; // rax
  unsigned __int8 v72; // cf
  __int64 v73; // rbx
  __int64 v74; // rcx
  __int64 v75; // rbx
  __int64 v76; // rdx
  __int64 v77; // rcx
  __int64 v78; // rsi
  __int64 v79; // r8
  __int64 v80; // r9
  bool v81; // zf
  char *v82; // rbx
  __int64 v83; // rcx
  __int64 v84; // r8
  __int64 v85; // r9
  __int64 v86; // r8
  __int64 v87; // r9
  unsigned int v88; // eax
  _QWORD *v89; // rbx
  __int64 v90; // rcx
  __int64 v91; // r8
  __int64 v92; // r9
  __int64 v93; // rax
  __int64 v94; // r14
  __int64 v95; // r15
  volatile signed __int64 *v96; // rbx
  __int64 v97; // r14
  __int64 v98; // rcx
  int v99; // eax
  _QWORD *v100; // rbx
  __int64 v101; // rcx
  __int64 v102; // r8
  __int64 v103; // r9
  __int64 v104; // rdi
  __int64 v105; // rax
  __int64 v106; // r15
  char *v107; // r14
  __int64 v108; // rcx
  __int64 v109; // r8
  __int64 v110; // r9
  __int64 v111; // rcx
  __int64 v112; // r8
  __int64 v113; // r9
  __int64 v114; // rbx
  __int64 v115; // rcx
  __int64 v116; // r8
  __int64 v117; // r9
  __int64 v118; // rax
  __int64 v119; // rcx
  __int64 v120; // r8
  __int64 v121; // r9
  __int64 v122; // r12
  __int64 v123; // rbx
  unsigned __int64 v124; // r13
  __int64 v125; // rax
  __int64 v126; // r12
  __int64 v127; // rbx
  __int64 v128; // r8
  __int64 v129; // r9
  __int64 v130; // rcx
  __int64 v131; // r8
  __int64 v132; // r9
  __int64 v133; // r14
  __int64 v134; // r13
  char *v135; // r15
  __int64 v136; // rcx
  __int64 v137; // r8
  __int64 v138; // r9
  __int64 v139; // r8
  __int64 v140; // r9
  __int64 v141; // rax
  __int64 v142; // rbx
  __int64 v143; // r12
  __int64 v144; // r13
  unsigned int v145; // ebx
  __int64 v146; // rdx
  __int64 v147; // rcx
  __int64 v148; // r8
  __int64 v149; // r9
  __int64 v150; // rcx
  int v151; // eax
  __int64 v152; // rax
  __int64 v153; // rbx
  __int64 v154; // r14
  __int64 v156; // r12
  __int64 v157; // rbx
  __int64 v158; // rax
  __int64 v159; // rdi
  __int64 v160; // r15
  __int64 v161; // rcx
  __int64 v162; // r8
  __int64 v163; // r9
  __int64 v164; // rax
  unsigned int v165; // esi
  __int64 v166; // rbx
  __int64 v167; // rax
  __int64 v168; // r14
  __int64 v169; // rbx
  __int64 v170; // rdx
  __int64 v171; // rsi
  __int64 v172; // r8
  __int64 v173; // r9
  __int64 v174; // rcx
  _QWORD *v176; // r12
  __int64 v177; // rcx
  __int64 v178; // r8
  __int64 v179; // r9
  __int64 v180; // rcx
  __int64 v181; // r8
  __int64 v182; // rsi
  unsigned __int64 v183; // rdx
  unsigned __int64 v184; // rbx
  __int64 v185; // rax
  __int64 v186; // rcx
  __int64 v187; // r8
  unsigned __int64 v188; // r15
  int v189; // ecx
  int v190; // r8d
  __int64 v191; // rbx
  __int64 v192; // rcx
  __int64 v193; // r8
  __int64 v194; // r9
  char *v195; // r14
  __int64 v196; // rax
  __int64 v197; // rbx
  char *v198; // r13
  __int64 v199; // rcx
  __int64 v200; // r8
  __int64 v201; // r9
  __int64 v202; // rcx
  __int64 v203; // r8
  __int64 v204; // r9
  __int64 v205; // rax
  __int64 v206; // rcx
  __int64 v207; // r8
  __int64 v208; // r9
  __int64 v209; // r12
  unsigned int v210; // eax
  int v211; // r14d
  char *v212; // r15
  unsigned __int64 v213; // r14
  __int64 v214; // rcx
  __int64 v215; // r8
  __int64 v216; // r9
  __int64 v217; // r12
  __int64 v218; // r12
  __int64 file_wrapper; // rbx
  __int64 v220; // rax
  __int64 v221; // rdx
  __int64 v222; // rcx
  __int64 v223; // r8
  __int64 v224; // r9
  __int64 v225; // rbx
  __int64 v226; // rcx
  __int64 v227; // r8
  __int64 v228; // r9
  __int64 v229; // rcx
  __int64 v230; // r8
  __int64 v231; // r9
  bool v232; // r14
  __int64 v233; // rax
  __int64 v234; // rcx
  __int64 v235; // rax
  int v236; // ebx
  __int64 v237; // r14
  __int64 v238; // rdx
  __int64 v239; // r8
  __int64 v240; // rax
  __int64 v241; // rax
  __int64 v242; // rbx
  __int64 v243; // rax
  __int64 v244; // r14
  __int64 v245; // r15
  volatile signed __int64 *v246; // rbx
  __int64 v247; // rcx
  __int64 v248; // r8
  __int64 v249; // r9
  __int64 v250; // rdi
  int v251; // edx
  __int64 v252; // rdi
  __int64 v253; // r12
  _QWORD *v254; // r15
  _QWORD **v255; // rax
  _QWORD *v256; // rcx
  _QWORD *v257; // r8
  _QWORD *v258; // rcx
  __int64 v259; // rax
  _QWORD *v260; // rax
  int v261; // ecx
  unsigned __int64 v262; // rdi
  __int64 *v263; // rsi
  unsigned __int64 v264; // rdi
  volatile signed __int64 *v265; // r13
  __int64 v266; // rdi
  __int64 v267; // rbx
  volatile signed __int64 *v268; // rdi
  int v269; // ebx
  __int64 v270; // rcx
  __int64 v271; // r8
  __int64 v272; // r9
  int v273; // eax
  volatile signed __int64 *v274; // rbx
  unsigned __int64 v275; // rbx
  __int64 v276; // rax
  __int64 v277; // r15
  char *v278; // r14
  __int64 v279; // rcx
  __int64 v280; // r8
  __int64 v281; // r9
  __int64 v282; // rcx
  __int64 v283; // r8
  __int64 v284; // r9
  unsigned int v285; // eax
  unsigned int v286; // r15d
  __int64 v287; // r15
  volatile signed __int64 *v288; // r12
  __int64 v289; // r15
  __int64 v290; // r12
  int v291; // ebx
  unsigned int v292; // r15d
  char *v293; // r12
  __int64 v294; // rcx
  __int64 v295; // r8
  __int64 v296; // r9
  __int64 v297; // rax
  __int64 v298; // rbx
  volatile signed __int64 *v299; // rdi
  char *v300; // r13
  __int64 v301; // rdi
  __int64 v302; // r12
  __int64 v303; // rcx
  __int64 v304; // r8
  __int64 v305; // r9
  __int64 v306; // rdi
  int v307; // ecx
  int v308; // ecx
  _QWORD *v309; // rdx
  __int64 v310; // r15
  int v311; // eax
  __int64 v312; // rax
  unsigned __int64 v313; // r15
  __int64 v314; // r12
  char *v315; // r13
  __int64 v316; // rcx
  __int64 v317; // r8
  __int64 v318; // r9
  __int64 v319; // rcx
  __int64 v320; // r8
  __int64 v321; // r9
  int v322; // eax
  unsigned __int64 v323; // rdi
  _BOOL8 v324; // r13
  __int64 v325; // rdi
  __int64 v326; // r12
  __int64 v327; // rcx
  __int64 v328; // r8
  __int64 v329; // r9
  int v330; // eax
  __int64 v331; // rdi
  __int64 v332; // r12
  int v333; // eax
  __int64 v334; // r12
  __int64 v335; // rax
  __int64 v336; // r8
  unsigned __int64 v337; // r14
  __int64 v338; // rcx
  int v339; // edi
  __int64 v340; // r9
  __int64 v341; // r8
  __int64 v342; // r8
  volatile signed __int64 *v343; // r15
  __int64 v344; // r12
  int v345; // esi
  int v346; // r8d
  int v347; // r9d
  int v348; // eax
  int v349; // eax
  int v350; // ecx
  unsigned __int64 v351; // rdi
  volatile signed __int64 *v352; // rdi
  char v353; // [rsp+0h] [rbp-120h]
  char v354; // [rsp+0h] [rbp-120h]
  char v355; // [rsp+0h] [rbp-120h]
  char v356; // [rsp+0h] [rbp-120h]
  char v357; // [rsp+0h] [rbp-120h]
  char v358; // [rsp+0h] [rbp-120h]
  char v359; // [rsp+0h] [rbp-120h]
  char v360; // [rsp+0h] [rbp-120h]
  __int64 v361; // [rsp+8h] [rbp-118h]
  __int64 v362; // [rsp+8h] [rbp-118h]
  char *v363; // [rsp+8h] [rbp-118h]
  __int64 v364; // [rsp+8h] [rbp-118h]
  char *v365; // [rsp+8h] [rbp-118h]
  _BYTE *v366; // [rsp+10h] [rbp-110h] BYREF
  __int64 v367; // [rsp+18h] [rbp-108h]
  __int64 v368; // [rsp+20h] [rbp-100h]
  _BYTE v369[2]; // [rsp+2Eh] [rbp-F2h] BYREF
  _BYTE **v370; // [rsp+30h] [rbp-F0h] BYREF
  __int64 v371; // [rsp+38h] [rbp-E8h]
  char *v372; // [rsp+40h] [rbp-E0h]
  __int64 v373; // [rsp+48h] [rbp-D8h]
  __int64 v374; // [rsp+50h] [rbp-D0h]
  _QWORD v375[3]; // [rsp+58h] [rbp-C8h] BYREF
  char v376; // [rsp+70h] [rbp-B0h]
  char v377; // [rsp+77h] [rbp-A9h]
  __int64 v378; // [rsp+78h] [rbp-A8h]
  volatile signed __int64 *v379; // [rsp+80h] [rbp-A0h]
  volatile signed __int64 *v380; // [rsp+88h] [rbp-98h]
  __int64 v381; // [rsp+90h] [rbp-90h]
  __int64 v382; // [rsp+98h] [rbp-88h] BYREF
  int v383; // [rsp+A0h] [rbp-80h]
  __int64 v384; // [rsp+ACh] [rbp-74h] BYREF
  __int128 v385; // [rsp+B4h] [rbp-6Ch]
  __int64 v386; // [rsp+C4h] [rbp-5Ch]
  __int64 v387; // [rsp+CCh] [rbp-54h]
  __int64 v388; // [rsp+D4h] [rbp-4Ch]
  __int64 v389; // [rsp+DCh] [rbp-44h]
  int v390; // [rsp+E4h] [rbp-3Ch]
  __int64 v391; // [rsp+E8h] [rbp-38h] BYREF
  __int64 v392; // [rsp+F0h] [rbp-30h]
  __int64 savedregs; // [rsp+120h] [rbp+0h] BYREF

  v3 = &qword_FFFFFFFF83B5C310;
  v392 = qword_FFFFFFFF83B5C310;
  result = 78;
  v5 = *a2;
  v6 = a1;
  v7 = *((_QWORD *)a2 + 1);
  v8 = *((_QWORD *)a2 + 2);
  switch ( *a2 )
  {
    case 0u:
      v370 = *(_BYTE ***)(*(_QWORD *)(a1 + 8) + 1376LL);
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyout", 0, v5, a1, (__int64)&qword_FFFFFFFF83B5C310);
      result = uaccess_copyout_user_buf((char *)&v370, v7, 8u);
      goto LABEL_250;
    case 1u:
      v362 = a1;
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v5, a1, (__int64)&qword_FFFFFFFF83B5C310);
      result = uaccess_copyin_user_buf(v7, (char *)&v370, 0x48u, v119, v120, v121, v353);
      if ( (_DWORD)result == 0 )
      {
        v377 = 0;
        v122 = *(_QWORD *)(v362 + 8);
        mdbg_pevt_init_mtx_and_event(v122);
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v122 + 328), 0, 0);
        v123 = *(_QWORD *)(*(_QWORD *)(v122 + 1384) + 240LL);
        mtx_unlock_flags_internal((volatile signed __int64 *)(v122 + 328), 0, 0);
        if ( v123 == 0 )
        {
          v124 = malloc(0xD8u, (__int64)&qword_FFFFFFFF82E44A20, 0x102u);
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v122 + 328), 0, 0);
          v125 = *(_QWORD *)(v122 + 1384);
          if ( v125 != 0 && *(_QWORD *)(v125 + 240) == 0 )
          {
            *(_QWORD *)(v125 + 240) = v124;
            mtx_unlock_flags_internal((volatile signed __int64 *)(v122 + 328), 0, 0);
          }
          else
          {
            mtx_unlock_flags_internal((volatile signed __int64 *)(v122 + 328), 0, 0);
            free_large_block(v124, (__int64)&qword_FFFFFFFF82E44A20);
          }
        }
        if ( (unsigned int)strncmp_bounded_compare((__int64)"Sce.PSM:AppName", (__int64)v375, 16) != 0 )
        {
          if ( (unsigned int)strncmp_bounded_compare((__int64)"Sce.PSM:SdbInfo", (__int64)v375, 16) != 0 )
          {
            if ( (unsigned int)strncmp_bounded_compare((__int64)"Sce.PSM:LogArea", (__int64)v375, 16) != 0 )
            {
              if ( (unsigned int)strncmp_bounded_compare((__int64)"Sce.Debug:UserObjArray", (__int64)v375, 23) != 0 )
              {
                if ( (unsigned int)strncmp_bounded_compare((__int64)"Sce.Debug:Gnm", (__int64)v375, 14) != 0 )
                {
                  if ( (unsigned int)strncmp_bounded_compare((__int64)"Sce.Debug:Gn2", (__int64)v375, 14) != 0 )
                  {
                    if ( (unsigned int)strncmp_bounded_compare((__int64)"Sce.Debug:Gn3", (__int64)v375, 14) != 0 )
                    {
                      if ( (unsigned int)strncmp_bounded_compare((__int64)"Sce.Debug:Gn4", (__int64)v375, 14) != 0 )
                        v236 = 9
                             * ((unsigned int)strncmp_bounded_compare(
                                                (__int64)"Sce.Debug:KPNoverride",
                                                (__int64)v375,
                                                22) == 0);
                      else
                        v236 = 8;
                    }
                    else
                    {
                      v236 = 7;
                    }
                  }
                  else
                  {
                    v236 = 6;
                  }
                }
                else
                {
                  v236 = 5;
                }
              }
              else
              {
                v236 = 4;
              }
            }
            else
            {
              v236 = 3;
            }
          }
          else
          {
            v236 = 2;
          }
        }
        else
        {
          v236 = 1;
        }
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v362 + 8) + 328LL), 0, 0);
        v239 = 3;
        v240 = *(_QWORD *)(*(_QWORD *)(v362 + 8) + 1384LL);
        if ( v240 != 0 )
        {
          v241 = *(_QWORD *)(v240 + 240);
          if ( v241 != 0 )
          {
            switch ( v236 )
            {
              case 1:
                *(_BYTE *)(v241 + 212) |= 2u;
                *(_QWORD *)v241 = v371;
                *(_QWORD *)(v241 + 8) = v372;
                *(_QWORD *)(v241 + 16) = v373;
                *(_QWORD *)(v241 + 24) = v374;
                goto LABEL_245;
              case 2:
                *(_BYTE *)(v241 + 212) |= 4u;
                *(_QWORD *)(v241 + 32) = v371;
                *(_QWORD *)(v241 + 40) = v372;
                goto LABEL_245;
              case 3:
                *(_BYTE *)(v241 + 212) |= 8u;
                *(_QWORD *)(v241 + 48) = v371;
                *(_QWORD *)(v241 + 56) = v372;
                *(_QWORD *)(v241 + 64) = v373;
                *(_QWORD *)(v241 + 72) = v374;
                goto LABEL_245;
              case 4:
                *(_BYTE *)(v241 + 212) |= 0x10u;
                *(_QWORD *)(v241 + 80) = v371;
                *(_QWORD *)(v241 + 88) = v372;
                goto LABEL_245;
              case 5:
                *(_BYTE *)(v241 + 212) |= 0x20u;
                *(_QWORD *)(v241 + 96) = v371;
                *(_QWORD *)(v241 + 104) = v372;
                goto LABEL_245;
              case 6:
                *(_BYTE *)(v241 + 212) |= 0x40u;
                *(_QWORD *)(v241 + 112) = v371;
                *(_QWORD *)(v241 + 120) = v372;
                *(_QWORD *)(v241 + 128) = v373;
                *(_QWORD *)(v241 + 136) = v374;
                goto LABEL_245;
              case 7:
                *(_BYTE *)(v241 + 212) |= 0x80u;
                *(_QWORD *)(v241 + 144) = v371;
                *(_QWORD *)(v241 + 152) = v372;
                *(_QWORD *)(v241 + 160) = v373;
                *(_QWORD *)(v241 + 168) = v374;
                goto LABEL_245;
              case 8:
                *(_BYTE *)(v241 + 213) |= 1u;
                *(_QWORD *)(v241 + 176) = v371;
                *(_QWORD *)(v241 + 184) = v372;
                *(_QWORD *)(v241 + 192) = v373;
                *(_QWORD *)(v241 + 200) = v374;
                goto LABEL_245;
              case 9:
                *(_BYTE *)(v241 + 213) |= 2u;
                *(_DWORD *)(v241 + 208) = v371;
LABEL_245:
                v239 = 0;
                break;
              default:
                v239 = 22;
                break;
            }
          }
        }
        v242 = v239;
        mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v362 + 8) + 328LL), 0, 0);
        result = v242;
      }
      goto LABEL_250;
    case 3u:
      if ( qword_FFFFFFFF83B5C310 != v392 )
        goto LABEL_254;
      v35 = *((_QWORD *)a2 + 1);
      return mdbg_process_suspend_dispatch(a1, v35);
    case 4u:
      v74 = *(_QWORD *)(a1 + 8);
      result = 0;
      if ( v74 == 0 || (*(_BYTE *)(v74 + 1124) & 1) == 0 )
        goto LABEL_250;
      v75 = a1;
      if ( (unsigned int)dipsw_is_enabled(a1, (__int64)a2, a3, v74, a1, (__int64)&qword_FFFFFFFF83B5C310) != 0 )
        goto LABEL_124;
      v81 = !dipsw_is_mode_set(a1, v78, v76, v77, v79, v80);
      result = 0;
      if ( !v81 )
        goto LABEL_250;
      if ( qword_FFFFFFFF83B5C310 != v392 )
        goto LABEL_254;
      return mdbg_process_suspend_dispatch(v75, v7);
    case 7u:
      v82 = (char *)malloc(0x1000u, (__int64)&qword_FFFFFFFF82E3CB40, 2u);
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyinstr", 0, v83, v84, v85);
      if ( (unsigned int)copyinstr_user((char *)v7, v82, 0x1000u, nullptr, v86, v87, v353) == 0 )
      {
        v88 = icc_strnlen_bounded((__int64)v82, 4096);
        gsched_is_strlen_checked_sbl_copy(v82, v88);
      }
      free_large_block((unsigned __int64)v82, (__int64)&qword_FFFFFFFF82E3CB40);
      goto LABEL_124;
    case 8u:
      v143 = *(_QWORD *)(a1 + 8);
      v364 = a1;
      mdbg_pevt_init_mtx_and_event(v143);
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v143 + 328), 0, 0);
      v144 = *(_QWORD *)(v143 + 1384);
      v145 = 0;
      *(_QWORD *)(v364 + 1320) |= 0x100uLL;
      mtx_unlock_flags_internal((volatile signed __int64 *)(v143 + 328), 0, 0);
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v144 + 40), 0, 0);
      *(_DWORD *)(v144 + 148) = *(_DWORD *)(v364 + 156);
      if ( *(_DWORD *)(v144 + 136) == 0 )
      {
        *(_DWORD *)(v144 + 52) = 2;
        sce_sbl_socket_buffer_unlock_decref_release(v144);
        v145 = 0;
        v151 = eventhandler_invoke_handlers_wait(v144, v144 + 16, 0, v150);
        *(_DWORD *)(v144 + 52) = 1;
        if ( v151 != 0 )
          v145 = 4 * (*(_DWORD *)(v144 + 136) == 0);
      }
      v81 = *(_DWORD *)(v144 + 56) == 0;
      v152 = 22;
      *(_DWORD *)(v144 + 136) = 0;
      if ( v81 )
        v152 = v145;
      if ( (_DWORD)v152 != 0 )
      {
        v153 = v152;
        mtx_unlock_flags_internal((volatile signed __int64 *)(v144 + 40), 0, 0);
        result = v153;
      }
      else
      {
        v184 = 40;
        kmem_bzero_small_buf((char *)&v370, 0x28u, v146, v147, v148, v149, v353);
        v374 = *(_QWORD *)(v144 + 128);
        v373 = *(_QWORD *)(v144 + 120);
        v372 = *(char **)(v144 + 112);
        v185 = *(_QWORD *)(v144 + 96);
        v371 = *(_QWORD *)(v144 + 104);
        v370 = (_BYTE **)v185;
        mtx_unlock_flags_internal((volatile signed __int64 *)(v144 + 40), 0, 0);
        result = 14;
        if ( (v8 & 0x80000000) == 0LL )
        {
          v188 = v8 & 0x7FFFFFFF;
          if ( v188 < 0x28 )
            v184 = v188;
          sleepq_assert_sleepable_check(
            __readgsqword(0),
            (__int64)"copyout",
            0,
            v186,
            v187,
            (__int64)&qword_FFFFFFFF83B5C310);
          result = uaccess_copyout_user_buf((char *)&v370, v7, v184);
          if ( (_DWORD)result == 0 )
          {
            j_kprintf_va_log_hdmi_entry(
              (unsigned int)"mDBG: Debughandler starting(%d:%s)\n",
              *(_DWORD *)(v364 + 156),
              v364 + 660,
              v189,
              v190,
              (unsigned int)&qword_FFFFFFFF83B5C310);
LABEL_76:
            result = 0;
          }
        }
      }
      goto LABEL_250;
    case 9u:
      v66 = *(_QWORD *)(a1 + 8);
      v67 = (volatile signed __int64 *)(v66 + 328);
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v66 + 328), 0, 0);
      v361 = v66;
      v68 = *(_QWORD *)(v66 + 1384);
      if ( v68 != 0 )
      {
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v68 + 40), 0, 0);
        *(_BYTE *)(v68 + 100) |= 1u;
        *(_DWORD *)(v68 + 96) = v7;
        *(_DWORD *)(v68 + 136) = 1;
        if ( *(_DWORD *)(v68 + 52) == 2 )
          sce_sbl_socket_buffer_unlock_decref_release(v68);
        v69 = 0;
        mtx_unlock_flags_internal((volatile signed __int64 *)(v68 + 40), 0, 0);
        mtx_unlock_flags_internal(v67, 0, 0);
        v70 = __readgsqword(0);
        v371 = 1000000;
        v370 = nullptr;
        mtx_lock_sleep_try_then_sleep(v67, 0, 0);
        v71 = *(_QWORD *)(v361 + 16);
        if ( v71 == 0 )
        {
LABEL_51:
          mtx_unlock_flags_internal(v67, 0, 0);
          goto LABEL_52;
        }
        while ( 1 )
        {
          do
          {
            v72 = _bittest((const signed __int32 *)(v71 + 1320), 8u);
            v71 = *(_QWORD *)(v71 + 16);
            v69 += v72;
          }
          while ( v71 != 0 );
          mtx_unlock_flags_internal(v67, 0, 0);
          if ( v69 == 0 )
            break;
          while ( (unsigned int)sce_kernel_nanosleep_wait_timeout(v70, (unsigned __int64 *)&v370, (__int64 *)&v366) == 4 )
            ;
          v69 = 0;
          mtx_lock_sleep_try_then_sleep(v67, 0, 0);
          v71 = *(_QWORD *)(v361 + 16);
          if ( v71 == 0 )
            goto LABEL_51;
        }
LABEL_52:
        result = 0;
      }
      else
      {
        mtx_unlock_flags_internal(v67, 0, 0);
        result = 3;
      }
      goto LABEL_250;
    case 0xAu:
      if ( (*(_BYTE *)(a1 + 1321) & 1) != 0 )
      {
        if ( qword_FFFFFFFF83B5C310 == v392 )
          goto LABEL_140;
LABEL_254:
        cpumode_stack_overflow_panic(a1);
      }
      v73 = a1;
      if ( !ctx_flag_test_bit62(*(_QWORD *)(a1 + 320)) )
      {
        result = 1;
        goto LABEL_250;
      }
      if ( qword_FFFFFFFF83B5C310 != v392 )
        goto LABEL_254;
      a1 = v73;
LABEL_140:
      v182 = v7;
      v183 = v8;
      savedregs = (__int64)&savedregs;
      v244 = a1;
      v245 = v182;
      v246 = (volatile signed __int64 *)v183;
      v392 = qword_FFFFFFFF83B5C310;
      v391 = 0;
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v5, v6, (__int64)v3);
      result = uaccess_copyin_user_buf(v245, (char *)&v384, 0x3Cu, v247, v248, v249, v376);
      if ( (_DWORD)result != 0 )
        goto LABEL_256;
      v378 = *(_QWORD *)(v244 + 1320);
      if ( (v378 & 0x100) == 0 )
      {
        result = 1;
        if ( HIDWORD(v387) > 7 )
          goto LABEL_256;
        v251 = 184;
        if ( !_bittest(&v251, HIDWORD(v387)) )
          goto LABEL_256;
        if ( (HIDWORD(v387) & 0xFFFFFFFE) == 4 && HIDWORD(v385) == 0 )
        {
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
          v252 = *(_QWORD *)(v244 + 8);
          v253 = *(_QWORD *)(v252 + 1384);
          if ( v253 != 0 )
          {
            v254 = nullptr;
            mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v253 + 40), 0, 0);
            v255 = *(_QWORD ***)(v253 + 64);
            if ( v255 == nullptr )
              goto LABEL_278;
            v256 = (_QWORD *)(v253 + 64);
            v257 = *(_QWORD **)(v253 + 64);
            while ( 1 )
            {
              v254 = v257;
              v257 = (_QWORD *)*v257;
              if ( *(_QWORD *)((char *)v254 + 20) == *(_QWORD *)((char *)&v385 + 4)
                && *((_DWORD *)v254 + 11) == HIDWORD(v387)
                && *((_DWORD *)v254 + 4) == (_DWORD)v385 )
              {
                break;
              }
              if ( v257 == nullptr )
              {
                v254 = nullptr;
                goto LABEL_278;
              }
            }
            if ( v255 == v254 )
            {
              v260 = *v255;
              *v256 = v260;
              if ( v260 == nullptr )
              {
                *(_QWORD *)(v253 + 72) = v256;
                v311 = *(_DWORD *)(v253 + 248) - 1;
                *(_DWORD *)(v253 + 248) = v311;
                *(_DWORD *)(v253 + 48) = v311;
                goto LABEL_278;
              }
              v307 = *(_DWORD *)(v253 + 248) - 1;
              *(_DWORD *)(v253 + 248) = v307;
              *(_DWORD *)(v253 + 48) = v307;
            }
            else
            {
              do
              {
                v258 = v255;
                v255 = (_QWORD **)*v255;
              }
              while ( v255 != v254 );
              v259 = (__int64)*v255;
              *v258 = v259;
              if ( v259 == 0 )
                *(_QWORD *)(v253 + 72) = v258;
              v260 = *(_QWORD **)(v253 + 64);
              v261 = *(_DWORD *)(v253 + 248) - 1;
              *(_DWORD *)(v253 + 248) = v261;
              *(_DWORD *)(v253 + 48) = v261;
              if ( v260 == nullptr )
              {
LABEL_278:
                mtx_unlock_flags_internal((volatile signed __int64 *)(v253 + 40), 0, 0);
                mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
                if ( v254 != nullptr )
                {
                  v262 = v254[9];
                  if ( v262 != 0 )
                    free_large_block(v262, (__int64)&qword_FFFFFFFF82E44A90);
                  v263 = &qword_FFFFFFFF82E44A90;
                  v264 = (unsigned __int64)v254;
                  goto LABEL_282;
                }
                goto LABEL_283;
              }
            }
            v308 = 0;
            do
            {
              v309 = v260;
              v260 = (_QWORD *)*v260;
              *((_DWORD *)v309 + 2) = v308;
              if ( *((_DWORD *)v309 + 3) == 1 )
                *(_DWORD *)(v253 + 156) = v308;
              ++v308;
            }
            while ( v260 != nullptr );
            goto LABEL_278;
          }
          mtx_unlock_flags_internal((volatile signed __int64 *)(v252 + 328), 0, 0);
        }
      }
LABEL_283:
      v265 = v246;
      timecounter_get_nanotime_fast_ts(&v382);
      HIDWORD(v388) = v383;
      v389 = v382;
      v390 = 0;
      mdbg_pevt_init_mtx_and_event(*(_QWORD *)(v244 + 8));
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
      v266 = *(_QWORD *)(v244 + 8);
      v267 = *(_QWORD *)(v266 + 1384);
      if ( v267 != 0 )
      {
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v267 + 40), 0, 0);
        v268 = (volatile signed __int64 *)(v267 + 40);
        v269 = *(_DWORD *)(v267 + 48);
        mtx_unlock_flags_internal(v268, 0, 0);
        mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
        result = 28;
        if ( v269 > 256 )
          goto LABEL_256;
        v273 = HIDWORD(v387);
        v274 = v265;
        if ( SHIDWORD(v387) > 6 )
        {
          if ( HIDWORD(v387) != 7 )
          {
            if ( HIDWORD(v387) == 100 )
            {
              v275 = 4096;
              if ( HIDWORD(v385) < 0x1000 )
                v275 = HIDWORD(v385);
              v276 = malloc((unsigned int)(v275 + 1), (__int64)&qword_FFFFFFFF82E3CB40, 0x102u);
              v277 = *(_QWORD *)((char *)&v385 + 4);
              v278 = (char *)v276;
              sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v279, v280, v281);
              v285 = uaccess_copyin_user_buf(v277, v278, v275, v282, v283, v284, v376);
              if ( v285 != 0 )
              {
                v286 = v285;
                free_large_block((unsigned __int64)v278, (__int64)&qword_FFFFFFFF82E3CB40);
                result = v286;
                goto LABEL_256;
              }
              gsched_is_strlen_checked_sbl_copy(v278, (unsigned int)v275);
              v263 = &qword_FFFFFFFF82E3CB40;
              v264 = (unsigned __int64)v278;
LABEL_282:
              free_large_block(v264, (__int64)v263);
              result = 0;
              goto LABEL_256;
            }
LABEL_326:
            switch ( v273 )
            {
              case 1:
                v324 = false;
                mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
                v325 = *(_QWORD *)(v244 + 8);
                v326 = *(_QWORD *)(v325 + 1384);
                if ( v326 != 0 )
                {
                  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v326 + 40), 0, 0);
                  v324 = *(_DWORD *)(v326 + 156) != -1;
                  mtx_unlock_flags_internal((volatile signed __int64 *)(v326 + 40), 0, 0);
                  v325 = *(_QWORD *)(v244 + 8);
                }
                v381 = v324;
                v315 = nullptr;
                mtx_unlock_flags_internal((volatile signed __int64 *)(v325 + 328), 0, 0);
                v313 = 0;
                goto LABEL_344;
              case 3:
              case 4:
                v312 = malloc((unsigned int)(v387 + 1), (__int64)&qword_FFFFFFFF82E44A90, 0x102u);
                v313 = (unsigned int)v387;
                v314 = v386;
                v315 = (char *)v312;
                sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v316, v317, v318);
                v322 = uaccess_copyin_user_buf(v314, v315, v313, v319, v320, v321, v376);
                v391 = v322;
                if ( v322 != 0 )
                {
                  v323 = (unsigned __int64)v315;
                  goto LABEL_355;
                }
                LODWORD(v313) = v313 + 1;
                v381 = 0;
                if ( HIDWORD(v387) == 3
                  && !vfs_lookup_nameidata_check_path(v244, (unsigned __int64)v315, (unsigned int)v387) )
                {
                  free_large_block((unsigned __int64)v315, (__int64)&qword_FFFFFFFF82E44A90);
                  v315 = nullptr;
                  LODWORD(v313) = 0;
                  v381 = 1;
                }
                v390 = v313;
                v313 = (unsigned int)v313;
LABEL_344:
                if ( (_DWORD)v381 == 0 )
                  goto LABEL_345;
                goto LABEL_356;
              case 5:
              case 6:
                v391 = 0;
                v313 = 0;
                v315 = nullptr;
                goto LABEL_345;
              case 7:
                v313 = HIDWORD(v385);
                LODWORD(v381) = v385;
                v315 = (char *)malloc(HIDWORD(v385), (__int64)&qword_FFFFFFFF82E44A90, 0x102u);
                v330 = copyin_user_buffer_wrapper(*(__int64 *)((char *)&v385 + 4), v315, v313, v327, v328, v329, v376);
                v391 = v330;
                if ( v330 != 0 )
                  goto LABEL_339;
                mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
                v331 = *(_QWORD *)(v244 + 8);
                v332 = *(_QWORD *)(v331 + 1384);
                if ( v332 == 0 )
                  goto LABEL_338;
                v380 = (volatile signed __int64 *)(v332 + 40);
                mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v332 + 40), 0, 0);
                v333 = *(_DWORD *)(v332 + 488);
                if ( _bittest(&v333, v381) )
                {
                  mtx_unlock_flags_internal(v380, 0, 0);
                  v331 = *(_QWORD *)(v244 + 8);
LABEL_338:
                  mtx_unlock_flags_internal((volatile signed __int64 *)(v331 + 328), 0, 0);
LABEL_339:
                  free_large_block((unsigned __int64)v315, (__int64)&qword_FFFFFFFF82E44A90);
                }
                else
                {
                  v390 = v313;
                  v352 = v380;
                  *(_DWORD *)(v332 + 488) |= 1 << v381;
                  mtx_unlock_flags_internal(v352, 0, 0);
                  mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
LABEL_345:
                  v334 = *(_QWORD *)(v244 + 8);
                  v335 = malloc(0x58u, (__int64)&qword_FFFFFFFF82E44A90, 0x102u);
                  v336 = *((_QWORD *)&v385 + 1);
                  v337 = v335;
                  v338 = v385;
                  v339 = v390;
                  *(_QWORD *)(v335 + 8) = v384;
                  *(_QWORD *)(v335 + 24) = v336;
                  v340 = v386;
                  v341 = v387;
                  *(_QWORD *)(v335 + 16) = v338;
                  *(_DWORD *)(v335 + 64) = v339;
                  *(_QWORD *)(v335 + 32) = v340;
                  *(_QWORD *)(v335 + 40) = v341;
                  v342 = v389;
                  *(_QWORD *)(v335 + 48) = v388;
                  *(_QWORD *)(v335 + 56) = v342;
                  *(_QWORD *)(v335 + 72) = v315;
                  *(_QWORD *)(v335 + 80) = v313;
                  v343 = (volatile signed __int64 *)(v334 + 328);
                  mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v334 + 328), 0, 0);
                  v344 = *(_QWORD *)(v334 + 1384);
                  if ( v344 != 0 )
                  {
                    mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v344 + 40), 0, 0);
                    v348 = *(_DWORD *)(v344 + 48);
                    if ( *(_DWORD *)(v337 + 44) == 1 )
                      *(_DWORD *)(v344 + 156) = v348;
                    *(_DWORD *)(v337 + 8) = v348;
                    *(_QWORD *)v337 = 0;
                    v81 = (v378 & 0x100) == 0;
                    **(_QWORD **)(v344 + 72) = v337;
                    v349 = *(_DWORD *)(v344 + 48);
                    *(_QWORD *)(v344 + 72) = v337;
                    *(_DWORD *)(v344 + 48) = v349 + 1;
                    if ( v81 )
                    {
                      v350 = *(_DWORD *)(v344 + 248);
                      *(_DWORD *)(v344 + 248) = v350 + 1;
                      if ( v350 != v349 )
                      {
                        j_kprintf_va_log_hdmi_entry(
                          (unsigned int)"mDBG: Too many event descriptors.\n",
                          v345,
                          v350 + 1,
                          v350,
                          v346,
                          v347);
                        *(_DWORD *)(v344 + 248) = *(_DWORD *)(v344 + 48);
                      }
                    }
                    mtx_unlock_flags_internal((volatile signed __int64 *)(v344 + 40), 0, 0);
                    mtx_unlock_flags_internal(v343, 0, 0);
                  }
                  else
                  {
                    mtx_unlock_flags_internal(v343, 0, 0);
                    v351 = *(_QWORD *)(v337 + 72);
                    if ( v351 != 0 )
                      free_large_block(v351, (__int64)&qword_FFFFFFFF82E44A90);
                    v323 = v337;
LABEL_355:
                    free_large_block(v323, (__int64)&qword_FFFFFFFF82E44A90);
                  }
                }
LABEL_356:
                if ( v274 != nullptr )
                {
                  sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyout", 0, v270, v271, v272);
                  result = uaccess_copyout_user_buf((char *)&v391, (__int64)v274, 8u);
                }
                else
                {
                  result = 0;
                }
                break;
              default:
                v391 = 22;
                goto LABEL_356;
            }
            goto LABEL_256;
          }
          result = 22;
          if ( HIDWORD(v385) > 0x100 || (unsigned int)v385 > 0xF )
            goto LABEL_256;
LABEL_325:
          v273 = HIDWORD(v387);
          goto LABEL_326;
        }
        v270 = (unsigned int)(HIDWORD(v387) - 3);
        if ( (unsigned int)v270 < 2 )
        {
          result = 63;
          if ( (unsigned int)v387 > 0x10000 )
            goto LABEL_256;
          goto LABEL_325;
        }
        if ( HIDWORD(v387) != 1 )
          goto LABEL_326;
        v287 = *(_QWORD *)(v244 + 8);
        mdbg_pevt_init_mtx_and_event(v287);
        v288 = (volatile signed __int64 *)(v287 + 328);
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v287 + 328), 0, 0);
        v289 = *(_QWORD *)(v287 + 1384);
        mtx_unlock_flags_internal(v288, 0, 0);
        if ( *(_QWORD *)(v289 + 88) == 0 )
          *(_QWORD *)(v289 + 88) = malloc(0x80000u, (__int64)&qword_FFFFFFFF82E44A20, 0x102u);
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
        v266 = *(_QWORD *)(v244 + 8);
        v290 = *(_QWORD *)(v266 + 1384);
        if ( v290 != 0 )
        {
          v381 = v290 + 40;
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v290 + 40), 0, 0);
          v291 = 0x80000 - *(_DWORD *)(v290 + 80);
          mtx_unlock_flags_internal((volatile signed __int64 *)(v290 + 40), 0, 0);
          mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL), 0, 0);
          v292 = HIDWORD(v385);
          if ( (unsigned int)v291 < HIDWORD(v385) )
            v292 = v291;
          if ( v291 <= 0 )
          {
            v391 = 0;
            v274 = v265;
            goto LABEL_325;
          }
          v293 = (char *)malloc(v292, (__int64)&qword_FFFFFFFF82E3CB40, 0x102u);
          v297 = copyin_user_buffer_wrapper(*(__int64 *)((char *)&v385 + 4), v293, v292, v294, v295, v296, v376);
          if ( (_DWORD)v297 != 0 )
          {
            v298 = v297;
            free_large_block((unsigned __int64)v293, (__int64)&qword_FFFFFFFF82E3CB40);
            result = v298;
            goto LABEL_256;
          }
          v299 = (volatile signed __int64 *)(*(_QWORD *)(v244 + 8) + 328LL);
          v380 = v265;
          v300 = v293;
          mtx_lock_sleep_try_then_sleep(v299, 0, 0);
          v301 = *(_QWORD *)(v244 + 8);
          v302 = *(_QWORD *)(v301 + 1384);
          v381 = v302;
          if ( v302 != 0 )
          {
            v379 = (volatile signed __int64 *)(v302 + 40);
            mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v302 + 40), 0, 0);
            v306 = *(int *)(v302 + 80);
            if ( (int)(v306 + v292) < 524289 )
            {
              kmem_memcpy_buf((char *)(*(_QWORD *)(v302 + 88) + v306), v300, v292, v303, v304, v305, v376);
              v391 = v292;
              *(_DWORD *)(v302 + 80) += v292;
            }
            else
            {
              v391 = 0;
            }
            v274 = v380;
            v310 = 0;
            mtx_unlock_flags_internal(v379, 0, 0);
            v301 = *(_QWORD *)(v244 + 8);
          }
          else
          {
            v274 = v380;
            v310 = 22;
          }
          mtx_unlock_flags_internal((volatile signed __int64 *)(v301 + 328), 0, 0);
          free_large_block((unsigned __int64)v300, (__int64)&qword_FFFFFFFF82E3CB40);
          result = v310;
          if ( v381 != 0 )
            goto LABEL_325;
LABEL_256:
          if ( qword_FFFFFFFF83B5C310 != v392 )
            cpumode_stack_overflow_panic(v250);
          return result;
        }
      }
      mtx_unlock_flags_internal((volatile signed __int64 *)(v266 + 328), 0, 0);
      result = 22;
      goto LABEL_256;
    case 0xBu:
      mdbg_pevt_init_mtx_and_event(*(_QWORD *)(a1 + 8));
      goto LABEL_76;
    case 0xCu:
      v94 = *(_QWORD *)(a1 + 8);
      v95 = 0;
      v96 = (volatile signed __int64 *)(v94 + 328);
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v94 + 328), 0, 0);
      v97 = *(_QWORD *)(v94 + 1384);
      mtx_unlock_flags_internal(v96, 0, 0);
      if ( v97 != 0 )
      {
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v97 + 40), 0, 0);
        v99 = *(_DWORD *)(v97 + 52);
        switch ( v99 )
        {
          case 1:
            v210 = eventhandler_invoke_handlers_wait(v97, v97 + 16, 0, v98);
            v95 = 4;
            if ( v210 != -1 )
              v95 = v210;
            break;
          case 2:
LABEL_363:
            break;
          case 3:
            v95 = 3;
            break;
          default:
            v95 = 35;
            goto LABEL_363;
        }
        mtx_unlock_flags_internal((volatile signed __int64 *)(v97 + 40), 0, 0);
        result = v95;
      }
      else
      {
        result = 22;
      }
      goto LABEL_250;
    case 0xDu:
      v156 = a1;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(a1 + 8) + 328LL), 0, 0);
      v157 = *((_QWORD *)a2 + 1);
      v158 = *(_QWORD *)(v156 + 1320);
      v159 = *(_QWORD *)(v156 + 8);
      if ( (v158 & 0x100) != 0 && *(_DWORD *)(v159 + 876) == 0 )
        *(_QWORD *)(v156 + 1320) = v158 & 0xFFFFFFFFFFFFFDFFLL;
      v160 = *(_QWORD *)(v159 + 1384);
      if ( v160 != 0 )
      {
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v160 + 40), 0, 0);
        *(_BYTE *)(v160 + 100) &= ~1u;
        if ( v157 != 0 )
          *(_DWORD *)(v160 + 52) = 3;
        mtx_unlock_flags_internal((volatile signed __int64 *)(v160 + 40), 0, 0);
        v159 = *(_QWORD *)(v156 + 8);
      }
      mtx_unlock_flags_internal((volatile signed __int64 *)(v159 + 328), 0, 0);
      result = 0;
      goto LABEL_250;
    case 0xEu:
      if ( (unsigned int)return_zero_stub_first() != 0 )
      {
        mtx_lock_sleep_try_then_sleep(&qword_FFFFFFFF8404D748, 0, 0);
        v54 = (unsigned __int8)byte_FFFFFFFF8404D728;
        mtx_unlock_flags_internal(&qword_FFFFFFFF8404D748, 0, 0);
      }
      else
      {
        v54 = 0;
      }
      v370 = (_BYTE **)v54;
      v60 = *((_QWORD *)a2 + 1);
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyout", 0, v51, v52, v53);
      v64 = 8;
      goto LABEL_149;
    case 0xFu:
      v370 = *((_BYTE ***)a2 + 1);
      v10 = a1;
      v371 = 0;
      v15 = 0;
      goto LABEL_27;
    case 0x10u:
      result = 22;
      if ( v7 == 0 )
      {
        v168 = a1;
        v169 = 0;
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(a1 + 8) + 328LL), 0, 0);
        if ( v8 == 2 )
        {
          v174 = v168;
          *(_QWORD *)(*(_QWORD *)(v168 + 8) + 1376LL) |= 0x10000000uLL;
        }
        else
        {
          v169 = 22;
          v174 = v168;
          if ( v8 == 1 )
          {
            dbg_coredump_mode_upgrade(*(_QWORD *)(v168 + 8), v171, v170, v168, v172, v173);
            v174 = v168;
            v169 = 0;
          }
        }
        mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v174 + 8) + 328LL), 0, 0);
        result = v169;
      }
      goto LABEL_250;
    case 0x11u:
      result = 22;
      if ( v7 == 0 )
      {
        v100 = (_QWORD *)a1;
        sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v5, a1, (__int64)&qword_FFFFFFFF83B5C310);
        result = uaccess_copyin_user_buf(v8, (char *)&v370, 0x18u, v101, v102, v103, v353);
        if ( (_DWORD)result == 0 )
        {
          v104 = (__int64)v100;
          if ( v371 != 0 )
          {
            v105 = malloc(0x480u, (__int64)&qword_FFFFFFFF82E44A20, 0x102u);
            v106 = v371;
            v107 = (char *)v105;
            sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v108, v109, v110);
            if ( (unsigned int)uaccess_copyin_user_buf(v106, v107, 0x480u, v111, v112, v113, v354) != 0 )
            {
              free_large_block((unsigned __int64)v107, (__int64)&qword_FFFFFFFF82E44A20);
            }
            else
            {
              mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v100[1] + 328LL), 0, 0);
              v235 = (unsigned int)v370;
              *(_DWORD *)(v100[1] + 876LL) = (_DWORD)v370;
              v100[165] = (v100[165] & 0xFEFFFBFFLL) + (v235 << 32) + 1024;
              v100[175] = v107;
              v100[176] = 0;
              v100[177] = 0;
              v100[178] = 0;
              mtx_unlock_flags_internal((volatile signed __int64 *)(v100[1] + 328LL), 0, 0);
            }
            v104 = (__int64)v100;
          }
          result = mdbg_process_suspend_dispatch(v104, (unsigned int)v370);
        }
      }
      goto LABEL_250;
    case 0x12u:
      result = 22;
      if ( v7 == 0 )
      {
        v114 = a1;
        sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v5, a1, (__int64)&qword_FFFFFFFF83B5C310);
        result = uaccess_copyin_user_buf(v8, (char *)&v370, 0x18u, v115, v116, v117, v353);
        if ( (_DWORD)result == 0 )
        {
          if ( v371 != 0 )
          {
            mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v114 + 8) + 328LL), 0, 0);
            v118 = *(_QWORD *)(v114 + 1320);
            if ( (v118 & 0x400) != 0 )
            {
              v212 = *(char **)(v114 + 1400);
              v213 = *(_QWORD *)(v114 + 1408);
              *(_QWORD *)(v114 + 1320) = v118 & 0xFFFFFFFFFFFFFBFFLL;
              mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v114 + 8) + 328LL), 0, 0);
              if ( v212 != nullptr )
              {
                v217 = v371;
                sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyout", 0, v214, v215, v216);
                v218 = (unsigned int)uaccess_copyout_user_buf(v212, v217, 0x480u);
                free_large_block((unsigned __int64)v212, (__int64)&qword_FFFFFFFF82E44A20);
                *(_QWORD *)(v114 + 1400) = 0;
              }
              else
              {
                v218 = 2;
              }
              if ( v213 != 0 )
              {
                free_large_block(v213, (__int64)&qword_FFFFFFFF82E44A20);
                *(_QWORD *)(v114 + 1408) = 0;
                *(_BYTE *)(v114 + 1323) &= ~2u;
              }
              result = v218;
            }
            else
            {
              mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v114 + 8) + 328LL), 0, 0);
              result = 2;
            }
          }
          else
          {
            result = 14;
          }
        }
      }
      goto LABEL_250;
    case 0x13u:
      v166 = a1;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(a1 + 8) + 328LL), 0, 0);
      v167 = *(_QWORD *)(v166 + 1320);
      if ( (v167 & 0x100) != 0 )
        *(_QWORD *)(v166 + 1320) = v167 | 0x200;
      v27 = (volatile signed __int64 *)(*(_QWORD *)(v166 + 8) + 328LL);
      goto LABEL_123;
    case 0x14u:
      v154 = a1;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(a1 + 8) + 328LL), 0, 0);
      *(_BYTE *)(v154 + 1321) |= 8u;
      mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v154 + 8) + 328LL), 0, 0);
      result = 0;
      goto LABEL_250;
    case 0x15u:
      result = 22;
      if ( v8 == 0 )
      {
        result = 1;
        if ( (*(_BYTE *)(a1 + 1321) & 1) != 0 )
        {
          v16 = 0;
          v17 = a1;
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(a1 + 8) + 328LL), 0, 0);
          v18 = *(_QWORD *)(v17 + 8);
          v19 = 0;
          if ( (*(_BYTE *)(v18 + 1379) & 4) == 0 )
          {
            v20 = *(_QWORD *)(v18 + 1384);
            if ( v20 != 0 )
            {
              v21 = *(_DWORD *)(v20 + 144);
              if ( v21 == 0 )
                v21 = *(_DWORD *)(v18 + 876);
              v19 = *(_DWORD *)(v20 + 140);
              v16 = v21;
            }
            else
            {
              v16 = 0;
              v19 = 0;
            }
          }
          file_wrapper = 0;
          mtx_unlock_flags_internal((volatile signed __int64 *)(v18 + 328), 0, 0);
          v220 = tdfind(v19, -1);
          if ( v220 != 0 )
          {
            v225 = *(_QWORD *)(*(_QWORD *)(v220 + 1016) + 64LL);
            mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v220 + 8) + 328LL), 0, 0);
            file_wrapper = fd_get_file_wrapper(v225 + 16);
          }
          kmem_bzero_small_buf((char *)&v370, 0x70u, v221, v222, v223, v224, v353);
          v370 = (_BYTE **)file_wrapper;
          v371 = v16;
          sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyout", 0, v226, v227, v228);
          result = uaccess_copyout_user_buf((char *)&v370, v7, 0x70u);
        }
      }
      goto LABEL_250;
    case 0x17u:
      if ( qword_FFFFFFFF83B5C310 != v392 )
        goto LABEL_254;
      return mdbg_crash_test_dispatch(*((_QWORD *)a2 + 2));
    case 0x18u:
      if ( ctx_flag_test_bit62(*(_QWORD *)(a1 + 320)) )
      {
        a1 = *((_QWORD *)a2 + 1);
        if ( qword_FFFFFFFF83B5C310 == v392 )
          return dbg_copyout_thread_vtotal_info(a1, *((_QWORD *)a2 + 2));
        goto LABEL_254;
      }
      result = 1;
      goto LABEL_250;
    case 0x19u:
      v22 = a1;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(a1 + 8) + 328LL), 0, 0);
      v23 = j_ctx_desc_type_eq_0x4800000000000010(*(_QWORD *)(*(_QWORD *)(v22 + 8) + 64LL));
      mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v22 + 8) + 328LL), 0, 0);
      if ( v23 == 0 )
        goto LABEL_137;
      hdcp_proc_lock_and_exit_stop_alt();
      result = 0;
      goto LABEL_250;
    case 0x1Au:
      v56 = 0;
      v57 = a1;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(a1 + 8) + 328LL), 0, 0);
      v58 = *(_QWORD *)(v57 + 8);
      v59 = *(_QWORD *)(v58 + 1384);
      if ( v59 != 0 )
        v56 = *(_DWORD *)(v59 + 232);
      LODWORD(v370) = v56;
      mtx_unlock_flags_internal((volatile signed __int64 *)(v58 + 328), 0, 0);
      v60 = *((_QWORD *)a2 + 1);
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyout", 0, v61, v62, v63);
      v64 = 4;
LABEL_149:
      result = uaccess_copyout_user_buf((char *)&v370, v60, v64);
      goto LABEL_250;
    case 0x1Bu:
      v28 = a1;
      if ( (unsigned int)dipsw_is_enabled(a1, (__int64)a2, a3, v5, a1, (__int64)&qword_FFFFFFFF83B5C310) != 0
        || dipsw_is_mode_set(v31, v32, v29, v30, v33, v34) )
      {
        LODWORD(v35) = -1610480886;
        a1 = v28;
        if ( (*(_BYTE *)(v28 + 1321) & 1) != 0 )
        {
          if ( qword_FFFFFFFF83B5C310 != v392 )
            goto LABEL_254;
        }
        else
        {
          if ( qword_FFFFFFFF83B5C310 != v392 )
            goto LABEL_254;
          LODWORD(v35) = -1610448094;
        }
      }
      else
      {
        if ( qword_FFFFFFFF83B5C310 != v392 )
          goto LABEL_254;
        a1 = v28;
        LODWORD(v35) = -1610480886;
      }
      return mdbg_process_suspend_dispatch(a1, v35);
    case 0x1Cu:
      v89 = (_QWORD *)a1;
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v5, a1, (__int64)&qword_FFFFFFFF83B5C310);
      result = uaccess_copyin_user_buf(v8, (char *)&v370, 0x20u, v90, v91, v92, v353);
      if ( (_DWORD)result != 0 )
        goto LABEL_250;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v89[1] + 328LL), 0, 0);
      v93 = v89[165];
      if ( (v93 & 0x400) == 0 )
      {
        v89[165] = v93 | 0x1000000;
        v89[175] = v370;
        v89[176] = v371;
      }
      goto LABEL_119;
    case 0x1Du:
      v24 = a1;
      mdbg_pevt_init_mtx_and_event(*(_QWORD *)(a1 + 8));
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v24 + 8) + 328LL), 0, 0);
      v25 = *(_QWORD *)(v24 + 8);
      v26 = *(_QWORD *)(v25 + 1384);
      if ( v26 != 0 )
      {
        *(_DWORD *)(v26 + 236) = v7;
        v25 = *(_QWORD *)(v24 + 8);
      }
      v27 = (volatile signed __int64 *)(v25 + 328);
LABEL_123:
      mtx_unlock_flags_internal(v27, 0, 0);
LABEL_124:
      result = 0;
      goto LABEL_250;
    case 0x1Eu:
      result = 22;
      if ( v8 != 24 )
        goto LABEL_250;
      v176 = (_QWORD *)a1;
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v5, a1, (__int64)&qword_FFFFFFFF83B5C310);
      result = uaccess_copyin_user_buf(v7, (char *)&v366, 0x18u, v177, v178, v179, v353);
      if ( (_DWORD)result != 0 )
        goto LABEL_250;
      result = 22;
      if ( HIDWORD(v366) != 8 )
        goto LABEL_250;
      v191 = v368;
      sleepq_assert_sleepable_check(
        __readgsqword(0),
        (__int64)"copyin",
        0,
        v180,
        v181,
        (__int64)&qword_FFFFFFFF83B5C310);
      result = uaccess_copyin_user_buf(v191, (char *)&v370, 0x40u, v192, v193, v194, v358);
      if ( (_DWORD)result != 0 )
        goto LABEL_250;
      if ( v367 == 0 )
        goto LABEL_253;
      v195 = (char *)malloc(0x480u, (__int64)&qword_FFFFFFFF82E44A20, 0x102u);
      v196 = malloc(0x40u, (__int64)&qword_FFFFFFFF82E44A20, 0x102u);
      v197 = v367;
      v198 = (char *)v196;
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v199, v200, v201);
      v205 = uaccess_copyin_user_buf(v197, v195, 0x480u, v202, v203, v204, v359);
      if ( (_DWORD)v205 != 0
        || (_DWORD)(v205 = copyin_user_buffer_wrapper(v368, v198, 0x40u, v206, v207, v208, v360)) != 0 )
      {
        v209 = v205;
        free_large_block((unsigned __int64)v195, (__int64)&qword_FFFFFFFF82E44A20);
        free_large_block((unsigned __int64)v198, (__int64)&qword_FFFFFFFF82E44A20);
        result = v209;
      }
      else
      {
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v176[1] + 328LL), 0, 0);
        v243 = (unsigned int)v366;
        *(_DWORD *)(v176[1] + 876LL) = (_DWORD)v366;
        v176[165] = (v176[165] & 0xFCFFFBFFLL) + (v243 << 32) + 33555456;
        v176[175] = v195;
        v176[176] = v198;
        v176[177] = 0;
        v176[178] = 0;
        mtx_unlock_flags_internal((volatile signed __int64 *)(v176[1] + 328LL), 0, 0);
LABEL_253:
        result = mdbg_process_suspend_dispatch((__int64)v176, (unsigned int)v366);
      }
      goto LABEL_250;
    case 0x1Fu:
      if ( qword_FFFFFFFF83B5C310 != v392 )
        goto LABEL_254;
      return copyin_fpd_flip_buffer(a1, *((_QWORD *)a2 + 1), v8);
    case 0x20u:
      v45 = a1;
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(a1 + 8) + 328LL), 0, 0);
      v46 = ctx_desc_type_eq_0x4800000000000007(*(_QWORD *)(*(_QWORD *)(v45 + 8) + 64LL));
      mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v45 + 8) + 328LL), 0, 0);
      if ( v46 )
      {
        mdbg_process_set_suspend_status(v7);
        result = 0;
      }
      else
      {
LABEL_137:
        result = 0;
      }
      goto LABEL_250;
    case 0x21u:
      result = 22;
      if ( v7 == 0 )
      {
        v366 = v369;
        v367 = 2;
        v370 = &v366;
        LODWORD(v371) = 1;
        v372 = (char *)v8;
        v373 = 2;
        v374 = 1;
        v375[0] = a1;
        v65 = debug_rwmem_window_io(*(_QWORD *)(a1 + 8), (__int64 *)&v370);
        result = 14;
        if ( v65 == 0 )
        {
          result = 35;
          if ( (v369[0] ^ 0xCD | v369[1] ^ 0x41) != 0 )
            result = 0;
        }
      }
      goto LABEL_250;
    case 0x23u:
      v126 = *(_QWORD *)(a1 + 8);
      v127 = a1;
      kmem_bzero_small_buf((char *)&v370, 0x78u, a3, v5, a1, (__int64)&qword_FFFFFFFF83B5C310, v353);
      result = 22;
      if ( v8 - 16 < 0xFFFFFFFFFFFFFFF2LL )
        goto LABEL_250;
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v8 - 16, v128, v129);
      result = uaccess_copyin_user_buf(v7, (char *)&v370, 8 * v8, v130, v131, v132, v355);
      if ( (_DWORD)result != 0 )
        goto LABEL_250;
      v133 = (__int64)v370;
      v134 = v371;
      if ( v370 == (_BYTE **)1 && (unsigned __int64)(v371 - 3) < 2 )
      {
        v363 = v372;
        v366 = nullptr;
        v135 = (char *)malloc(0x1000u, (__int64)&qword_FFFFFFFF82E3CB40, 0x102u);
        sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyinstr", 0, v136, v137, v138);
        v141 = copyinstr_user(v363, v135, 0x1000u, &v366, v139, v140, v356);
        if ( (_DWORD)v141 != 0 )
        {
          v142 = v141;
          free_large_block((unsigned __int64)v135, (__int64)&qword_FFFFFFFF82E3CB40);
          result = v142;
          goto LABEL_250;
        }
        v365 = (char *)malloc((unsigned __int64)v366, (__int64)&qword_FFFFFFFF82E44A20, 0x102u);
        kmem_memcpy_buf(v365, v135, (unsigned __int64)v366, v229, v230, v231, v357);
        free_large_block((unsigned __int64)v135, (__int64)&qword_FFFFFFFF82E3CB40);
      }
      else
      {
        v365 = nullptr;
      }
      v232 = v133 != 1;
      mdbg_pevt_init_mtx_and_event(v126);
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v126 + 328), 0, 0);
      v233 = *(_QWORD *)(v126 + 1384);
      v234 = 12;
      if ( v233 != 0 )
        v234 = 22;
      if ( v232 || v233 == 0 )
      {
LABEL_227:
        v237 = v234;
        mtx_unlock_flags_internal((volatile signed __int64 *)(v126 + 328), 0, 0);
        a1 = (__int64)v365;
        if ( v365 != nullptr )
          free_large_block((unsigned __int64)v365, (__int64)&qword_FFFFFFFF82E44A20);
        result = v237;
      }
      else
      {
        v234 = 22;
        switch ( v134 )
        {
          case 1LL:
            v234 = 1;
            if ( *(_DWORD *)(v233 + 368) != 0 )
              goto LABEL_227;
            *(_DWORD *)(v233 + 368) = *(_DWORD *)(v127 + 156);
            break;
          case 2LL:
            v238 = v373;
            *(_QWORD *)(v233 + 384) = v372;
            *(_QWORD *)(v233 + 376) = v238;
            break;
          case 3LL:
            v234 = 1;
            if ( *(_QWORD *)(v233 + 392) != 0 )
              goto LABEL_227;
            *(_QWORD *)(v233 + 392) = v365;
            *(_DWORD *)(v233 + 360) = (_DWORD)v366;
            break;
          case 4LL:
            v234 = 1;
            if ( *(_QWORD *)(v233 + 400) != 0 )
              goto LABEL_227;
            *(_QWORD *)(v233 + 400) = v365;
            *(_DWORD *)(v233 + 364) = (_DWORD)v366;
            break;
          default:
            goto LABEL_227;
        }
        mtx_unlock_flags_internal((volatile signed __int64 *)(v126 + 328), 0, 0);
        result = 0;
      }
      goto LABEL_250;
    case 0x24u:
    case 0x25u:
      v9 = 0;
      v10 = a1;
      v11 = (_DWORD)v5 != 36;
      sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v5, a1, (__int64)&qword_FFFFFFFF83B5C310);
      result = uaccess_copyin_user_buf(v7, (char *)&v370, 0x10u, v12, v13, v14, v353);
      if ( (_DWORD)result != 0 )
        goto LABEL_250;
      LOBYTE(v9) = v11;
      v15 = v9 + 1;
LABEL_27:
      if ( (unsigned int)return_zero_stub_first() == 0 )
      {
        result = 1;
        goto LABEL_250;
      }
      mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v10 + 8) + 328LL), 0, 0);
      v47 = *(_QWORD *)(v10 + 8);
      v48 = 22;
      v49 = (v8 & 0x20) == 0;
      LODWORD(v366) = v8 >> 8;
      if ( (unsigned __int8)v8 >> 6 == 3 )
        goto LABEL_160;
      if ( (v8 & 0x20) != 0 )
      {
        v48 = dbg_set_hw_breakpoint(
                v47,
                v15,
                v371,
                (__int64)v370,
                v8 & 1,
                ((unsigned int)v8 >> 1) & 3,
                ((unsigned int)v8 >> 3) & 3,
                (unsigned int *)&v366,
                (unsigned __int8)v8 >> 6);
        v47 = *(_QWORD *)(v10 + 8);
        if ( v48 == 0 )
        {
          v211 = (int)v366;
          mtx_unlock_flags_internal((volatile signed __int64 *)(v47 + 328), 0, 0);
          if ( v211 >= 0 )
            goto LABEL_52;
          v48 = ~v211;
          v49 = false;
LABEL_161:
          result = 0;
          if ( !v49 )
            result = v48;
          if ( v48 != 0 )
            result = v48;
LABEL_250:
          if ( qword_FFFFFFFF83B5C310 == v392 )
            return result;
          goto LABEL_254;
        }
        v49 = false;
      }
      else
      {
        v48 = dbg_set_hw_breakpoint_slot(v47, v15, v8 >> 8, (unsigned __int8)v8 >> 6);
        v49 = true;
        v47 = *(_QWORD *)(v10 + 8);
      }
LABEL_160:
      mtx_unlock_flags_internal((volatile signed __int64 *)(v47 + 328), 0, 0);
      goto LABEL_161;
    case 0x26u:
      v36 = a1;
      if ( (unsigned int)return_zero_stub_first() != 0 )
      {
        result = 22;
        if ( *((_QWORD *)a2 + 2) == 184 )
        {
          mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(*(_QWORD *)(v36 + 8) + 328LL), 0, 0);
          proc_regs_store_to_ptrace_frame(*(_QWORD *)(v36 + 8), (__int64)&v370, v38, v39, v40, v41);
          mtx_unlock_flags_internal((volatile signed __int64 *)(*(_QWORD *)(v36 + 8) + 328LL), 0, 0);
          result = sys_copyout_wrapper_ec8440((char *)&v370, *((_QWORD *)a2 + 1), 0xB8u, v42, v43, v44);
        }
      }
      else
      {
        result = 1;
      }
      goto LABEL_250;
    case 0x27u:
      if ( (v7 & 0xFFFFFFFB) == 0xA0020102 )
      {
        v89 = (_QWORD *)a1;
        sleepq_assert_sleepable_check(__readgsqword(0), (__int64)"copyin", 0, v5, a1, (__int64)&qword_FFFFFFFF83B5C310);
        result = uaccess_copyin_user_buf(v8, (char *)&v370, 0x20u, v161, v162, v163, v353);
        if ( (_DWORD)result != 0 )
          goto LABEL_250;
        mtx_lock_sleep_try_then_sleep((volatile signed __int64 *)(v89[1] + 328LL), 0, 0);
        v164 = v89[165];
        if ( (v164 & 0x400) == 0 )
        {
          v89[165] = v164 | 0x1000000;
          v89[175] = v370;
          v89[176] = v371;
          v89[177] = v372;
          v89[178] = v373;
        }
LABEL_119:
        mtx_unlock_flags_internal((volatile signed __int64 *)(v89[1] + 328LL), 0, 0);
        a1 = (__int64)v89;
        v165 = v7;
      }
      else
      {
        v165 = -1610480886;
      }
      result = mdbg_process_suspend_dispatch(a1, v165);
      goto LABEL_250;
    default:
      goto LABEL_250;
  }
}

