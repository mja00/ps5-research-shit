/* a53_mmupatch.h — the kernel patch + RW layer, consolidated ("the MMU patch" lib).
 *
 * PROVEN on retail 13.60 (5+ runs, 3 units): the 4 patch sites, the devkit
 * selector, and the kread/kwrite primitives. This header wraps the existing
 * patch_engine.h statics into one clean API with explicit proven semantics.
 *
 * Include AFTER patch_engine.h and a53_kernel_lib.h (needs resolve_kernel_base,
 * kread/kwrite, notify).
 *
 * Sites (file offsets, image-relative; originals auto-saved by the engine):
 *   0xC42613  mp4 gate JZ      (0F 84 B3 01 00 00 -> 90x6)
 *   0xC42624  validator CALL   (E8 87 60 47 FF -> 90x5)   [validator = INT3 in shipped image]
 *   0xC4262B  validator JZ     (0F 84 9B 01 00 00 -> 90x6)
 *   0xC428CF  device-open gate (74 3B -> EB 3B)             [debug-enabled path always taken]
 * Result: /dev/mp4 unlocked on every HW type; ioctl 0x8014410d branch live.
 */
#ifndef A53_MMUPATCH_H
#define A53_MMUPATCH_H

#include <stdint.h>
#include <stdio.h>

/* ---- lifecycle ---- */

/* Apply the 4 proven sites (idempotent; verifies by read-back).
 * Returns 0 on success, non-zero error code from apply_nolock_patches(). */
static int a53_mmupatch_apply(void) {
    return apply_nolock_patches();
}

/* Quick check: are all 4 sites still patched? (call at end of every run) */
static int a53_mmupatch_intact(void) {
    return patches_applied();
}

/* Re-apply if something reverted (call after a patch-loss notification). */
static void a53_mmupatch_repair(void) {
    char nmsg[96];
    snprintf(nmsg, sizeof(nmsg), "%s", "KFPKG: REVERT DETECTED");
    notify(nmsg);
    apply_nolock_patches();
}

/* Full restore of the original bytes (for clean exits). */
static void a53_mmupatch_restore_all(void) {
    restore_nolock_patches();
}

/* ---- image base (KASLR-safe) ---- */

/* Resolve the runtime image base once at run start; feed it to everything. */
static uint64_t a53_mmupatch_image_base(void) {
    g_kernel_base = resolve_kernel_base();
    return g_kernel_base;
}

/* ---- HW selector (devkit) — reversible dword write ---- */

static uint32_t a53_mmupatch_sel_read(void) {
    uint32_t cur = 0;
    if (kread(g_kernel_base + OFF_HW_SELECTOR, &cur, sizeof(cur)) != 0) return 0;
    return cur;
}

static int a53_mmupatch_sel_set(uint32_t val) {
    uint32_t cur = a53_mmupatch_sel_read();
    if (kwrite(g_kernel_base + OFF_HW_SELECTOR, &val, sizeof(val)) != 0) return -1;
    uint32_t chk = 0;
    if (kread(g_kernel_base + OFF_HW_SELECTOR, &chk, sizeof(chk)) != 0 ||
        chk != val) return -2;
    return (int)cur;   /* returns the PREVIOUS value (for restore) */
}

/* devkit ON: selector -> 3. Returns previous value or negative error. */
static int a53_mmupatch_devkit_on(void) {
    return a53_mmupatch_sel_set(3);
}

/* Restore from a previous value captured by devkit_on(). */
static int a53_mmupatch_sel_restore(uint32_t prev) {
    return a53_mmupatch_sel_set(prev);
}

/* ---- a53mm context (the owner/state cluster) — proven offsets ---- */

#define A53MM_CTX_IMG_OFF   0x3A88318ull   /* a53mm_context, 0x9a0 bytes */
#define A53MM_CTX_STATE     0x118          /* live = 2 at idle-ish */
#define A53MM_CTX_OWNER     0x320          /* int, -1 = free */
#define A53MM_CTX_OPENLOCK  0x790
#define A53MM_CTX_OPENFLAG  0x850          /* "opened" flag: 1 = held */

static int a53_mmupatch_ctx_read(uint32_t field_off, uint32_t *out4) {
    return kread(g_kernel_base + A53MM_CTX_IMG_OFF + field_off, out4, 4);
}

/* current_owner (-1 = nobody) */
static int32_t a53_mmupatch_owner_get(void) {
    uint32_t v = 0;
    if (a53_mmupatch_ctx_read(A53MM_CTX_OWNER, &v) != 0) return -1;
    return (int32_t)v;
}

/* ---- standard run bookkeeping ---- */

static int a53_mmupatch_run_start(const char *tag) {
    setbuf(stdout, NULL);
    (void)a53_mmupatch_image_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);
    int rc = a53_mmupatch_apply();
    char nmsg[96];
    snprintf(nmsg, sizeof(nmsg), "KFPKG %s: %s", tag,
             rc != 0 ? "patch FAIL" : "running");
    notify(nmsg);
    if (rc != 0) { printf("[!] patch FAILED code=%d\n", rc); return rc; }
    printf("[+] 4 patch sites verified\n");
    return 0;
}

static void a53_mmupatch_run_end(const char *tag) {
    if (a53_mmupatch_intact()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        char nmsg[96];
        snprintf(nmsg, sizeof(nmsg), "%s", "KFPKG: REVERT DETECTED");
        notify(nmsg);
        apply_nolock_patches();
    }
    char nmsg2[96];
    snprintf(nmsg2, sizeof(nmsg2), "KFPKG %s: done", tag);
    notify(nmsg2);
    printf("[+] %s run complete\n", tag);
}

#endif /* A53_MMUPATCH_H */
