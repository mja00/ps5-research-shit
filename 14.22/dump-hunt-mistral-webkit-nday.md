# PS5 14.00 WebKit post-Safari-17.0 non-JIT n-day binary pass

Date: 2026-12-20  
Targets: `dumps/14.00/webkit/libSceNKWebKit.sprx`, `libSceJsc.sprx`  
Scope: static analysis only. No console, network, build, or runtime probe was used.

**Tags.** [V] = instruction/bytes directly verified in the target this session; [D] = derived from those bytes plus the Sony source, local comparison build, cached upstream patch, or call-chain matching; [I] = exploitability inference not dynamically validated. RVAs are ELF virtual addresses. For these SPRX LOAD mappings, file offset = RVA + `0x4000`.

## Ranked TL;DR

| Rank | Candidate and binary verdict | Primitive / reachability | Determinism and next static step |
|---|---|---|---|
| **1** | **NamedSlotAssignment::resolveSlotsAfterSlotMutation — FIX ABSENT [D]**, bug 312247 / `20beac1f6e` | Reentrant `assignSlots()` while iterating `m_slots.values()` can free the active HashTable buckets. A reclaimed bucket supplies a fake `Slot*`, with subsequent field reads/writes and WeakPtr operations. Shadow-DOM script only; no JIT or race. [D][I] | Best fakeobj/addrof candidate because the stale object is a pointer table with predictable bucket sizes. **Next:** compute the exact 14.00 bucket allocation size and map the first stale bucket read at `0x1d6c9a0`/`0x1d6c8f9` to a same-size reclaim. |
| **2** | **HistoryController::recursiveGoToItem / recursiveSetProvisionalItem — FIX ABSENT [D]**, bug 313623 / `efe49205d3` | Both loops cache the raw `HistoryItem::children()` buffer and size, then recursively navigate while popstate handlers can reallocate that vector. The next iteration reads stale `Ref<HistoryItem>` entries. Same-origin history/iframe script only. [D][I] | Deterministic iterator-invalidation shape; native reclaim content is less direct than NamedSlot. **Next:** determine the vector growth/reclaim size and whether a reclaimed entry reaches `childItemWithTarget` or the recursive call with attacker-controlled bytes. |
| **3** | **CSSFontFace::setStatus client iteration — FIX ABSENT [D]**, bug 313577 / `5aedb82710` | `iterateClients` copies the client vector but never rechecks membership in the original `WeakHashSet` before the virtual `fontStateChanged` callback. The upstream trigger uses a `FontFace.prototype.then` getter to remove the style during `face.load()`. [D][I] | Stale virtual-callback UAF class, but exact freed-object control is unresolved and this reuses font-heap grooming. **Next:** trace `FontFace`/`CSSFontFace` ref/deref and client removal to identify the dangling object and whether the callback at `0x1ac9e4d` is attacker-controllable. |
| **4** | **StyleSheetContents::wrapperInsertRule @namespace — FIX ABSENT [D]**, bug 317517 / `44ba2b5c11` | The namespace vector receives the original CSSOM index instead of `childVectorIndex` after import/layer adjustment. `Vector::insert` then computes `(size - position) * 8` and performs memmove plus a store at the invalid position. CSSOM script only. [D][I] | Very deterministic invalid-write/crash shape, but the simple `position > size` case underflows to a huge memmove; no controlled addrof/ARW is claimed. **Next:** inspect whether any import/namespace counts produce a useful positive-length OOB rather than only the huge-length crash. |
| **5** | **Range::processContents — FIX ABSENT [D]**, bug 311700 / `9dac735381` | Only `processStart` is checked before sibling collection. If mutation disconnects the original end container, `processEnd` is null and the loop collects every remaining sibling, beyond the original range. `Range.extractContents` script with mutation/custom-element reactions. [D][I] | Deterministic out-of-range DOM extraction; downstream memory corruption is not established. **Next:** trace `processNodes` at `0x1d4de80` for the first out-of-range node to decide whether this is logic-only or yields a UAF/OOB access. |

## 1. NamedSlotAssignment: assignSlots remains inside the bucket iteration

**Upstream fix [D]:** `20beac1f6ec3a8dae04a9e38e4af992ee8c1e134` (2026-05-29), bug 312247. It adds `if (!m_slotAssignmentsIsValid) assignSlots(shadowRoot);` **before** the final `m_slots.values()` loop and replaces `hasAssignedNodes(shadowRoot, *slot)` with the non-reentrant `!slot->assignedNodes.isEmpty()` check.

**Binary evidence [V]:**

- `libSceNKWebKit.sprx`, function `0x1d6c100` is the slot-resolution routine [D]: its entry compares `[rdi+0x0c]` with `[rdi+0x10]` at `0x1d6c111`/`0x1d6c11c`, matching `m_slotResolutionVersion == m_slotMutationVersion` and then stores the new resolution version at `0x1d6c137`.
- The final bucket loop starts at `0x1d6c8f9`. At `0x1d6c93f` it loads the current `Slot*` into `r13`.
- At `0x1d6c943`, **inside that loop**, it tests `byte [rax+0x08]`; if clear, `0x1d6c949`/`0x1d6c94d` set up arguments and `0x1d6c951` calls `fcn.0x1d6b860`. Only afterward does `0x1d6c956` test `dword [r13+0x24]`.
- `fcn.0x1d6b860` is `NamedSlotAssignment::assignSlots` [D]: its prologue matches the local comparison build, including `mov byte [rdi+0x08], 0x01` at `0x1d6b883` and the same `0x38`-byte stack frame. The sequence at `0x1d6c943`–`0x1d6c956` is therefore the inlined `hasAssignedNodes`: conditionally call `assignSlots`, then test `assignedNodes`.
- The next bucket iteration advances at `0x1d6c9a0` and dereferences the bucket again at `0x1d6c8f9` (`mov rax, [r14+0x08]`). There is no hoisted validity check before `0x1d6c8f9` and no direct-only assigned-nodes check replacing the call.

**Assessment [D][I]:** the missing pre-loop guard is exactly the upstream fix. `assignSlots` can invalidate the active HashTable iterator; subsequent bucket reads can consume reclaimed bytes as a `Slot*`. This is the strongest fakeobj/addrof candidate in this pass, but an actual reclaim and arbitrary R/W were not demonstrated.

## 2. HistoryController: raw children vector is cached across recursive navigation

**Upstream fix [D]:** `efe49205d32cdfd396ca62f1b3b7452acdcfc176` (2026-07-01), bug 313623. Both recursive loops change from `for (Ref childItem : item.children())` to `for (Ref childItem : copyToVector(item.children()))`.

**Binary evidence [V]:**

- `fcn.0x220ff90` is `recursiveGoToItem` [D]: it calls itself at `0x221000e` and calls the exactly matched `HistoryItem::childItemWithTarget` helper `fcn.0x55380` at `0x221003c`.
- Before iteration, `0x220ffca` loads the child count directly from `[rsi+0x6c]`, and `0x220ffda` loads the buffer directly from `[rsi+0x60]` into `r14`. There is no vector copy or allocation between these loads and the loop.
- The loop reads entries through the cached buffer at `0x221002e` and `0x220fffc`, advances at `0x2210020`, and makes the reentrant recursive call at `0x221000e`.
- The adjacent `recursiveSetProvisionalItem` at `0x220fe20` has the same defect: direct count/buffer loads at `0x220fe8f`/`0x220fe9f`, self-recursion at `0x220febf`, and another `childItemWithTarget` call at `0x220feec`.

**Assessment [D][I]:** a popstate-reentrant `setChildItem` can reallocate `m_children`, leaving `r14` and the cached byte count stale. The next iteration reads a freed `Ref<HistoryItem>` array and passes its entries to further native calls. This is a deterministic stale-buffer UAF shape; controlled fake-object content and arbitrary R/W remain unproven.

## 3. CSSFontFace: copied clients are called without a membership recheck

**Upstream fix [D]:** `5aedb82710ba578f61501106e78f6b25b7f7a558` (2026-07-03), bug 313577. The patched iterator is:

```cpp
for (auto& client : copyToVectorOf<Ref<CSSFontFaceClient>>(clients)) {
    if (clients.contains(client))
        callback(client);
}
```

**Binary evidence [V]:**

- The load call chain is `JSFontFace` load thunk `0x12df560` → `FontFace::loadForBindings` `0x1b3d770` → `CSSFontFace::pump` `0x1ac9a10` [D]. At `0x1b3d776` the wrapper sets the script-observable flag, at `0x1b3d77d` it loads policy `1` (`Allow`), and at `0x1b3d786` it calls pump.
- Pump calls `fcn.0x1ac9d90` seven times (`0x1ac9ac7`, `0x1ac9c69`, `0x1ac9cf4`, `0x1ac9d0e`, `0x1ac9d3c`, `0x1ac9d56`, `0x1ac9d74`), matching the seven `setStatus` calls in the local comparison build [D].
- In `setStatus` at `0x1ac9d90`, `0x1ac9dae` takes the original client set at `[rdi+0x58]`; `0x1ac9de3` calls `fcn.0x1ad24e0` to copy it [D].
- The copied-vector loop starts at `0x1ac9e10`. It loads each client, then at `0x1ac9e40` reads the old status from `[rbx+0x82]`, at `0x1ac9e47`/`0x1ac9e4a` sets the backing and new status, and at **`0x1ac9e4d` calls `[rax+0x18]`**. It advances and repeats at `0x1ac9e50`–`0x1ac9e57`.
- There is no membership test against the original `WeakHashSet` between the copy at `0x1ac9de3` and the virtual callback at `0x1ac9e4d`.

**Assessment [D][I]:** the exact missing `clients.contains(client)` guard is absent. The upstream HTML test removes the style from a `FontFace.prototype.then` getter during `face.load()`, providing a script-only reentrancy path. The stale callback is verified; the precise dangling ownership and whether it yields a controlled virtual target require the next lifetime analysis. No arbitrary R/W is claimed.

## 4. CSSOM @namespace: original index reaches Vector::insert

**Upstream fix [D]:** `44ba2b5c111ec26ba583c657cb32bfc9f7f01084` (2026-06-22), bug 317517, changes `m_namespaceRules.insert(index, ...)` to `m_namespaceRules.insert(childVectorIndex, ...)`.

**Binary evidence [V]:**

- `fcn.0x1b65730` is `StyleSheetContents::wrapperInsertRule` [D], based on the matching local-build instruction sequence and namespace-specific callee.
- The adjusted index is computed at `0x1b65b3b`–`0x1b65b41` (`sub r14d, r15d`; `mov r15d, r14d`; `sub r15d, eax`). Nevertheless, the namespace insertion at `0x1b65b65`–`0x1b65b6f` executes `lea rdi, [rbx+0x48]`, `mov rsi, r13`, `mov rdx, r12`, then calls `fcn.0x1b65c80`.
- In the matching local build, `r13` is the original position and `r12` is the `StyleRuleNamespace*`; `r14d` is the adjusted `childVectorIndex` [D]. Thus the target passes the original position in the position argument (`rsi`). Searches for the corresponding adjusted-`r14`/`r15` call pattern found no match; the original-`r13` pattern matched at `0x1b65b65`.
- The callee at `0x1b65c80` is the namespace `Vector::insert` [D]. It loads size at `0x1b65d11`, subtracts the position at `0x1b65d18`, forms source/destination from the position at `0x1b65d1b`/`0x1b65d1f`, scales the remaining length at `0x1b65d24`, calls memmove at `0x1b65d28`, and stores the new Ref at the position at `0x1b65d31`.

**Assessment [D][I]:** after an `@import`, the global CSSOM index and namespace-vector index diverge, so the vulnerable position can exceed the vector size. In that case `size - position` underflows and the memmove length becomes huge; the simple trigger is therefore a deterministic crash/OOB access, **not** a demonstrated controlled linear write or arbitrary R/W.

## 5. Range: processEnd is not validated before sibling collection

**Upstream fix [D]:** `9dac73538145b8c77fa67608000f777e6e0ade99` (2026-04-08), bug 311700. It changes the guard to:

```cpp
if (processStart && (processEnd || commonRoot->contains(originalEnd.container()))) {
```

**Binary evidence [V]:**

- The extract call chain is actual `JSRange` binding `0x155fe10` → `Range::extractContents` wrapper `0x3df830` → `Range::processContents` `0x1d49880` [D]. The wrapper sets `edx = 1` at `0x3df85c` and calls processContents at `0x3df861`.
- At **`0x1d4ab29`**, the only pre-collection guard is `cmp qword [var_110h], 0` followed by `jz 0x1d4adf6`; this is the lone `processStart` check [D].
- `processEnd` is loaded into `rcx` at `0x1d4ab3e`, but is used only for loop termination at `0x1d4ab54` and `0x1d4ac91`. There is no `processEnd || commonRoot->contains(originalEnd.container())` check before the loop starts at `0x1d4ab60`.
- The loop collects Refs and follows `nextSibling` at `0x1d4ac88`, then calls `processNodes` at `0x1d4acfe` (`fcn.0x1d4de80`, five arguments including the hidden return slot [D]).

**Assessment [D][I]:** if left-side processing disconnects the original end container, null `processEnd` no longer stops the sibling walk. Nodes outside the original range are collected and processed. The out-of-range extraction is verified statically; a resulting UAF/OOB or information leak is not.

## Rejected at the exact-preimage / feature gate (not counted as binary “fix absent”)

| Candidate | Reason not promoted |
|---|---|
| SVGGeometryElement::getPointAtLength, `a93904b977` | The upstream vulnerable ordering caches `renderer()` **before** `getTotalLength()`. Sony's source already calls `getTotalLength()` before reading `renderer()` (`Source/WebCore/svg/SVGGeometryElement.cpp:68-78`), so that exact UAF preimage is absent [D]. No binary absence claim is made. |
| Node::rootNode / `resetShadowIncludingRoot`, `934ecdc220` | Sony's Node computes `rootNode()`/`shadowIncludingRoot()` through tree scope and parent links and has no `m_shadowIncludingRoot` field or `resetShadowIncludingRoot` method [D]. The patched cache-reset preimage does not exist. |
| ReadableStream fake-Promise casts, `96ec73a1e5`, `87d203651d` | Sony uses the older `InternalReadableStream` binding implementation; the affected `ReadableStream::cancel` downcast and `StreamPipeToUtilities.cpp` preimage are absent [D]. |
| `callPromisePairFunction` raw Exception cell, `e75354878c` | No `callPromisePairFunction` or `ReturnsPromisePair` use exists in Sony's source; the affected Navigation API surface is absent [D]. |
| EventRegionContext::shrinkWrapInteractionRegions, `eaa2b441ff` | Sony's function lacks the upstream `toAddAfterMerge` loop and held-reference insertion pattern [D]. |
| HTMLDialogElement::close, `70753442a3` | Sony lacks the `handleCommandInternal`/invoker `requestClose` path [D]. |
| Attr trusted-types context UAF, `5549b3663c` | Sony's `Attr::setValue` has no `trustedTypesCompliantAttributeValue` path [D]. |

Previously documented JIT-only CVE-2024-44308, the YARR duplicate-capture and resizable-buffer write-hunt results, and the already-reviewed FontSeg/canvas routes are not re-reported here.

## Verification boundary

All absence verdicts above cite target instructions and the precise missing guard/copy/membership check. Function names and register meanings marked [D] were correlated with the local Sony-source comparison build and direct call chains; stripped SPRX symbols were not assumed. No claim of console reachability, reclaim success, addrof/fakeobj, or arbitrary R/W has been dynamically verified.
