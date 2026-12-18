# Frame-type cross-check — 2026-12-18

Static, read-only analysis of `14.22/kernel.elf` with rizin/capstone. All addresses below are unslid 14.22 VAs; the project states that this `.text` is byte-identical to 14.00. No probe was fired and no source file was edited.

## Verdict

**The observed slots are consistent with a pristine parked `select()` / `_cv_wait_sig` frame. `[S+0x68]=0` and `[S+0x70]=0` are expected values, not evidence of a bad reclaim.**

More specifically, on the select path:

| slot | pristine meaning | observed | assessment |
|---|---|---|---|
| `[S+0x58]` | saved r12 = select condition-variable pointer | kernel pointer | expected |
| `[S+0x60]` | saved r13 = `curthread` | kernel pointer, equal to `[S+0x08]` | expected |
| `[S+0x68]` | saved r14 = Giant-release counter | `0` | expected when Giant is not held |
| `[S+0x70]` | saved r15 = sleep-mutex unlock cookie | `0` | exactly what select's `sellck` sleep mutex returns |
| `[S+0x80]` | return address into `sleepq_wait_sig` | `0x80e4710c+slide` | exact match |

There are also two independent cross-slot identities in the fire dump: `[S+0x20]==[S+0x58]` (both the cv/wchan pointer) and `[S+0x08]==[S+0x60]` (both `curthread`). Those are predicted by the parked code, not merely generic kernel-pointer shape.

This does **not** by itself prove every qword in the reclaimed object is pristine—the direct `_cv_wait_sig` caller is identified higher up at `[S+0x100]`—but it refutes the proposed inference that the two zeros prove a wrong object. Consequently there is no bad-object type to infer from this signature.

## 1. Exact park-path frame and push mapping

`S` is the stack slot containing `0x80e32b24+slide`, as in the fire analysis. The direct select path verified in the binary is:

```
0x806f63f0 select wrapper
  call 0x806f654c -> 0x806f6580 large select body
    call 0x806f6f88 -> 0x8094c500 _cv_wait_sig
      call 0x8094c69d -> 0x80e47100 sleepq_wait_sig
        call 0x80e47107 -> 0x80e47180 sleepq_catch_signals
          call 0x80e472c2 -> 0x80e46fd0 sleepq_switch
            jmp  0x80e4705c -> 0x80e32a30 mi_switch
              call 0x80e32b1f -> 0x808c1db0 sched_switch
                call 0x808c21af -> 0x80459d60 cpu_switch   (park)
```

A second large select body at `0x806f7600` calls the same `_cv_wait_sig` at `0x806f7b8c`. It has a different higher-frame layout but exactly the same questioned `[S+0x50..0x80]` window. There is no separate `seltdwait` call frame at these direct call sites; that logic is inlined in the large select body.

### 1.1 `sleepq_catch_signals` — the questioned window

Byte-verified prologue at `0x80e47180`:

```
0x80e47180  55          push rbp       -> [S+0x78]
0x80e47181  48 89 e5    mov  rbp,rsp   ; catch rbp = S+0x78
0x80e47184  41 57       push r15       -> [S+0x70]
0x80e47186  41 56       push r14       -> [S+0x68]
0x80e47188  41 55       push r13       -> [S+0x60]
0x80e4718a  41 54       push r12       -> [S+0x58]
0x80e4718c  53          push rbx       -> [S+0x50]
0x80e4718d  48 83 ec 18 sub  rsp,0x18  ; locals [S+0x38], [S+0x40], [S+0x48]
```

The call at `0x80e472c2` (`e8 09 fd ff ff`) puts `0x80e472c7` at `[S+0x30]`. The call from `sleepq_wait_sig` at `0x80e47107` (`e8 74 00 00 00`) puts `0x80e4710c` at `[S+0x80]`.

| slot | role at park | select-path value |
|---|---|---|
| `S+0x30` | return address into `sleepq_catch_signals` | `0x80e472c7+slide` |
| `S+0x38..0x48` | three catch locals | not callee-saves |
| `S+0x50` | saved rbx | `_cv_wait_sig` flags/lock scratch; killed by `mov ebx,eax` at `0x80e4710c` |
| `S+0x58` | saved r12 | cv pointer |
| `S+0x60` | saved r13 | `curthread` |
| `S+0x68` | saved r14 | Giant-release counter, normally zero for select |
| `S+0x70` | saved r15 | lock-unlock return cookie; zero for select's sleep mutex |
| `S+0x78` | saved rbp | **`S+0x98`**, i.e. `sleepq_wait_sig`'s rbp |
| `S+0x80` | return address into `sleepq_wait_sig` | `0x80e4710c+slide` |

The saves occur before catch overwrites the registers: `mov r15,rdi` is at `0x80e47191`, `mov rbx,gs:[0]` at `0x80e4719b`, `lea r14,...` at `0x80e471b4`, `mov r13,[rbx+8]` at `0x80e471c9`, and `xor r12d,r12d` at `0x80e471e1`.

The epilogue at `0x80e473c0..0x80e473ce` is byte-verified as `add rsp,0x18; pop rbx; pop r12; pop r13; pop r14; pop r15; pop rbp; ret`, confirming the slot order above.

**Correction to `wake-return-epilogue-analysis.md`:** `[S+0x78]` is not a self-pointer to `S+0x78`. It contains the caller's rbp, `S+0x98`. Catch's *own* rbp is `S+0x78`, and that is the value `mi_switch` saves at `[S+0x28]`. The rbp chain is:

```
[S+0x78] = S+0x98   (wait_sig rbp)
[S+0x98] = S+0xf8   (_cv_wait_sig rbp)
[S+0xf8] = S+0x308  (large select body 0x806f6580 rbp; S+0x298 for 0x806f7600)
```

### 1.2 `sleepq_wait_sig` and `_cv_wait_sig` frames above the window

`sleepq_wait_sig` at `0x80e47100` is byte-verified as:

```
55                push rbp       -> [S+0x98]
48 89 e5          mov  rbp,rsp   ; wait_sig rbp = S+0x98
41 56             push r14       -> [S+0x90]
53                push rbx       -> [S+0x88]
e8 74 00 00 00    call catch     ; RA [S+0x80] = 0x80e4710c
```

It does not modify r12/r13/r14/r15 before that call. Therefore catch's saved r12/r13/r14/r15 are precisely `_cv_wait_sig`'s live values at its call to `sleepq_wait_sig`.

`_cv_wait_sig` at `0x8094c500` is byte-verified as:

```
0x8094c500  55          push rbp       -> [S+0xf8]
0x8094c501  48 89 e5    mov  rbp,rsp   ; cv rbp = S+0xf8
0x8094c504  41 57       push r15       -> [S+0xf0]
0x8094c506  41 56       push r14       -> [S+0xe8]
0x8094c508  41 55       push r13       -> [S+0xe0]
0x8094c50a  41 54       push r12       -> [S+0xd8]
0x8094c50c  53          push rbx       -> [S+0xd0]
0x8094c50d  48 83 ec 28 sub  rsp,0x28  ; locals [S+0xa8..0xc8]
```

Its call at `0x8094c69d` (`e8 5e aa 4f 00`) places `0x8094c6a2` at `[S+0xa0]`. Its own return address at `[S+0x100]` is `0x806f6f8d` for the `0x806f6580` select body or `0x806f7b91` for the `0x806f7600` body. The epilogue at `0x8094c740..0x8094c74e` confirms the pop order.

### 1.3 Frames below `S`: switch/park saves

`sleepq_switch` pushes rbp/r15/r14/rbx/rax at `0x80e46fd0..0x80e46fd9`, initially landing at `[S+0x28]`, `[S+0x20]`, `[S+0x18]`, `[S+0x10]`, and `[S+0x08]`. It then completely unwinds them at `0x80e47052..0x80e4705b` before tail-jumping to `mi_switch` at `0x80e4705c` (`e9 cf b9 fe ff`). Thus those initial sleepq_switch saves are not the final parked values.

`mi_switch` at `0x80e32a30` then pushes:

```
0x80e32a30  55          push rbp       -> [S+0x28] = catch rbp = S+0x78
0x80e32a34  41 57       push r15       -> [S+0x20] = catch wchan = cv
0x80e32a36  41 56       push r14       -> [S+0x18] = catch sleepq pointer
0x80e32a38  41 54       push r12       -> [S+0x10]
0x80e32a3a  53          push rbx       -> [S+0x08] = catch curthread
0x80e32b1f  e8 8c f2 a8 ff call sched_switch ; RA [S] = 0x80e32b24
```

This proves the two useful fire-dump identities:

* catch sets `r15=rdi` (wchan) at `0x80e47191`; on this path wchan is the cv, so `[S+0x20] == [S+0x58]`.
* catch sets `rbx=gs:[0]` at `0x80e4719b`, so `[S+0x08] == [S+0x60] == curthread`.

`sched_switch` at `0x808c1db0` pushes rbp/r15/r14/r13/r12/rbx and subtracts `0x18`:

| slot | final parked content |
|---|---|
| `S-0x50` | RA `0x808c21b4` from call at `0x808c21af` |
| `S-0x48..S-0x31` | sched_switch locals |
| `S-0x30` | saved rbx |
| `S-0x28` | saved r12 |
| `S-0x20` | saved r13 |
| `S-0x18` | saved r14 |
| `S-0x10` | saved r15 |
| `S-0x08` | saved rbp = mi_switch rbp `S+0x28` |
| `S+0x00` | RA `0x80e32b24` |

### 1.4 Higher select-body saves (for completeness)

For the large select body at `0x806f6580`, the prologue at `0x806f6580..0x806f658d` is `push rbp; mov rbp,rsp; push r15/r14/r13/r12/rbx; sub rsp,0x1d8`. With its `_cv_wait_sig` call at `0x806f6f88`, the layout is:

| slot | content |
|---|---|
| `S+0x108..S+0x2df` | select locals |
| `S+0x2e0` | saved rbx |
| `S+0x2e8` | saved r12 |
| `S+0x2f0` | saved r13 |
| `S+0x2f8` | saved r14 |
| `S+0x300` | saved r15 |
| `S+0x308` | saved rbp / select rbp |
| `S+0x310` | RA `0x806f6551` into wrapper `0x806f63f0` |

The epilogue at `0x806f7401..0x806f7412` is byte-verified as `add rsp,0x1d8; pop rbx/r12/r13/r14/r15/rbp; ret`, independently confirming those offsets. The wrapper at `0x806f63f0` pushes the same five registers plus rbp and subtracts `0x48`; its saves land at `S+0x360` (rbx), `S+0x368` (r12), `S+0x370` (r13), `S+0x378` (r14), `S+0x380` (r15), and `S+0x388` (rbp), with its caller RA at `S+0x390`.

For the alternate select body at `0x806f7600` (`sub rsp,0x168`), the corresponding saves are rbx `S+0x270`, r12 `S+0x278`, r13 `S+0x280`, r14 `S+0x288`, r15 `S+0x290`, rbp `S+0x298`, and RA `S+0x2a0`; its epilogue at `0x806f7e2c..0x806f7e3d` confirms this layout.

## 2. Why the two zeros are legitimate

### 2.1 `[S+0x68]`: r14 is a zero-initialized Giant counter

In `_cv_wait_sig`:

```
0x8094c5aa  48 8b 1d ...  mov rbx,[0xffffffff83778910] ; Giant lock word
0x8094c5b1  45 31 f6      xor r14d,r14d
0x8094c5b8  48 83 e3 f8   and rbx,~7
0x8094c5bc  4c 39 eb      cmp rbx,r13                  ; owner == curthread?
0x8094c5bf  75 4b         jnz 0x8094c60c               ; not held: keep r14=0
0x8094c600               inc r14d                      ; only in Giant-release loop
```

The post-wait code at `0x8094c6d2` tests r14 and the loop at `0x8094c6d7..0x8094c6f1` relocks `0xffffffff83778910` that many times, confirming that r14 is a count, not a required kernel pointer. The global is the Giant mutex lock word: its initializer at `0x806d0de0` uses the string `Giant` at `0xffffffff815c6c99` and initializes the adjacent lock at `0xffffffff837788f8`.

Therefore zero is the explicit not-Giant-owned path. Even a nonzero value would be a small count, not evidence that a kernel r14 was expected.

### 2.2 `[S+0x70]`: r15 is select's zero sleep-mutex unlock cookie

Immediately before parking, `_cv_wait_sig` does:

```
0x8094c61c               xor r15d,r15d
0x8094c652  4d 8b 7c 24 30 mov r15,[r12+0x30] ; lock-class unlock op
0x8094c673  41 ff d7      call r15
0x8094c67c  49 89 c7      mov r15,rax         ; preserve unlock cookie
0x8094c681  4c 8b 65 c8   mov r12,[rbp-0x38] ; restore cv pointer
0x8094c698  4c 89 e7      mov rdi,r12
0x8094c69d  e8 5e aa 4f 00 call sleepq_wait_sig
```

There is no subsequent r15 write before the call. For select, the lock is initialized as `sellck` at `0x806f6b4f..0x806f6b5e`; flags zero select lock class `0xffffffff81d0a270`, whose name pointer is `0xffffffff81533242` = **"sleep mutex"**. Its class `+0x30` qword is `0xffffffff80474aa0`, a CFI stub containing `e9 ab ad 25 00` -> `0xffffffff806cf850`. That handler ends with:

```
0xffffffff806cf85d  31 c0  xor eax,eax
0xffffffff806cf85f  5d     pop rbp
0xffffffff806cf860  c3     ret
```

Thus the unlock cookie moved into r15 at `0x8094c67c` is exactly zero for select. The special path through `0x8094c687` also retains the earlier `xor r15d,r15d`. A zero at `[S+0x70]` is therefore expected, not anomalous.

### 2.3 The two kernel pointers and return address also line up

* r12 is loaded from the cv argument at `0x8094c51f` (`49 89 fc`) and restored from `[rbp-0x38]` at `0x8094c681` or `0x8094c68c` before `0x8094c698`; this explains `[S+0x58]` as a kernel cv pointer.
* r13 is loaded from `gs:[0]` at `0x8094c511` and is not rewritten before the park call; this explains `[S+0x60]` as `curthread`.
* `[S+0x80]=0x80e4710c+slide` is the exact return address from the sole `sleepq_wait_sig -> sleepq_catch_signals` call at `0x80e47107`.

## 3. Object-type conclusion

No bad-reclaim object type is indicated. The signature **cv pointer / curthread / zero Giant count / zero sleep-mutex cookie / `sleepq_wait_sig` RA** is the expected select frame signature. Assigning it to some other reclaimed object based on the two zeros would be incorrect. If whole-object provenance still needs proof, read the higher frame slots—especially `[S+0x88..0x100]` and the rbp chain—rather than treating `[S+0x68..0x70]` as suspicious.
