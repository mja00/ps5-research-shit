/* a53_mapper.elf — the doorbell probe.
 *
 * Everything learned so far, one run:
 *   T1  a53mm global-state recon: state (image+0x1A88430), modify_priv_td
 *       (image+0x1A88350), and the per-PID context list (image+0x1A88438,
 *       entries {next, obj}, obj+0xBC = pid). Diagnoses the /dev/a53mm EBUSY.
 *   T2  open("/dev/a53mm") WITHOUT devkit mode (baseline, expect EBUSY),
 *       then with devkit mode (selector=3) — isolates the devkit effect on
 *       the open path.
 *   T3  with the fd: give_dmem (0xC030AC02) a 2 MiB scratch, then a BENIGN
 *       indirect-call (0xC030AC03): the buffer holds a single fence command
 *       (0xc084, the only known no-op-shaped ring word), len 4. Poll the
 *       completion via 0xC004AC0D. If the A53 answers, the mapper path is
 *       alive and the devkit gate theory is proven on hardware.
 *   T5  SDBGP SRAM write probe, closed loop (write 16 B, read back, restore)
 *       — the shared-memory primitive, no devkit dependency.
 *   T8  SDBGP DRAM re-probe baseline.
 * Safety: the give_dmem / call_indirect kernel paths assert that a context
 * exists for the caller's PID — the payload walks the context list and only
 * proceeds when its own PID is present. The selector is restored at the end.
 */

#include "a53_kernel_lib.h"
#include "a53mm_mapper.h"
#include "../src/patch_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int mode);

/* ---- a53mm global-state anchors (kernel_13.60.elf, Ghidra-verified) ---- */
#define OFF_A53MM_MTX      0x1A88340ull  /* 0xffffffff83c88340 */
#define OFF_A53MM_MPRIV_TD 0x1A88350ull  /* 0xffffffff83c88350 */
#define OFF_A53MM_STATE    0x1A88430ull  /* 0xffffffff83c88430 */
#define OFF_A53MM_CTXLIST  0x1A88438ull  /* 0xffffffff83c88438 */

#define A53MM_DEVICE   "/dev/a53mm"
#define IOCTL_SUBMIT   0xC030AC03UL
#define IOCTL_POLL     0xC004AC0DUL

static int save_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    ssize_t n = write(fd, buf, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

/* Walk the per-PID context list; print every pid, return 1 if ours is there. */
static int ctx_walk(uint32_t mypid, int verbose) {
    uint64_t head = 0;
    if (kread(g_kernel_base + OFF_A53MM_CTXLIST, &head, sizeof(head)) != 0) {
        printf("[ctx] list head read FAILED\n");
        return -1;
    }
    uint64_t entry = head;
    int count = 0, mine = 0;
    while (entry != 0 && count < 32) {
        uint64_t next = 0, obj = 0;
        if (kread(entry, &next, sizeof(next)) != 0 ||
            kread(entry + 8, &obj, sizeof(obj)) != 0) {
            printf("[ctx] entry read failed @ 0x%016llx\n",
                   (unsigned long long)entry);
            break;
        }
        uint32_t pid = 0;
        if (obj >= 0xffff000000000000ull) {
            kread(obj + 0xBC, &pid, sizeof(pid));
        }
        if (verbose || pid == mypid) {
            printf("[ctx] entry[%d] entry=0x%016llx obj=0x%016llx pid=%u%s\n",
                   count, (unsigned long long)entry, (unsigned long long)obj,
                   pid, pid == mypid ? "  <== US" : "");
        }
        if (pid == mypid) mine = 1;
        if (next == 0) break;
        entry = next;
        ++count;
    }
    printf("[ctx] %d contexts walked, ours present: %s\n", count,
           mine ? "YES" : "NO");
    return mine;
}

static void state_recon(void) {
    uint64_t state = 0, td = 0;
    kread(g_kernel_base + OFF_A53MM_STATE, &state, sizeof(state));
    kread(g_kernel_base + OFF_A53MM_MPRIV_TD, &td, sizeof(td));
    printf("[state] a53mm_context.state = 0x%llx  modify_priv_td = 0x%llx\n",
           (unsigned long long)state, (unsigned long long)td);
}

static void try_open(const char *tag) {
    errno = 0;
    int fd = open(A53MM_DEVICE, O_RDWR);
    int saved = errno;
    printf("[open] %s open(\"%s\") = %d (errno=%d %s)\n", tag, A53MM_DEVICE,
           fd, saved, saved ? strerror(saved) : "OK");
    if (fd >= 0) {
        printf("[open] *** /dev/a53mm OPENED (baseline succeeded!) ***\n");
        close(fd);   /* diagnostic only — the real open happens in T2c */
    }
}

int main(void) {
    setbuf(stdout, NULL);

    g_kernel_base = resolve_kernel_base();
    printf("[*] image base: 0x%016llx\n", (unsigned long long)g_kernel_base);

    int rc = apply_nolock_patches();
    if (rc != 0) {
        printf("[!] patch FAILED code=%d\n", rc);
        notify("KFPKG mapper: patch FAIL");
        return rc;
    }
    printf("[+] 4 patch sites verified\n");
    notify("KFPKG mapper: running");

    uint32_t mypid = (uint32_t)getpid();
    printf("[*] payload pid = %u\n", mypid);

    /* save the original HW selector for the final restore */
    uint32_t orig_sel = 0;
    kread(g_kernel_base + OFF_HW_SELECTOR, &orig_sel, sizeof(orig_sel));
    printf("[*] HW selector (original) = %u\n", orig_sel);

    /* ---- T1: state recon BEFORE anything ---- */
    printf("=== T1: a53mm state recon (pre-open) ===\n");
    state_recon();
    ctx_walk(mypid, 0);

    /* ---- T2a: open baseline (no devkit) ---- */
    printf("=== T2a: open /dev/a53mm, devkit OFF (baseline) ===\n");
    try_open("baseline");
    /* (try_open closes the fd on success — reopened below for the real run) */

    /* ---- T2b: devkit mode ON ---- */
    printf("=== T2b: devkit mode ON (selector -> 3) ===\n");
    int drc = apply_devkit_mode();
    printf("[devkit] apply rc=%d\n", drc);
    uint32_t sel_now = 0;
    kread(g_kernel_base + OFF_HW_SELECTOR, &sel_now, sizeof(sel_now));
    printf("[devkit] selector now = %u\n", sel_now);

    /* ---- T2c: open again with devkit mode ---- */
    printf("=== T2c: open /dev/a53mm, devkit ON ===\n");
    errno = 0;
    int fd = open(A53MM_DEVICE, O_RDWR);
    int osaved = errno;
    printf("[open] devkit open = %d (errno=%d %s)\n", fd, osaved,
           osaved ? strerror(osaved) : "OK");

    if (fd >= 0) {
        /* ---- T1b: did our pid get a context now? ---- */
        printf("=== T1b: context re-walk after open ===\n");
        state_recon();
        int have_ctx = ctx_walk(mypid, 1);

        if (have_ctx) {
            /* ---- T4: give_dmem a 2 MiB scratch ---- */
            printf("=== T4: give_dmem (0xC030AC02) ===\n");
            uint8_t *big = mmap(NULL, 0x400000u, PROT_READ | PROT_WRITE,
                                MAP_ANON | MAP_PRIVATE, -1, 0);
            if (big == MAP_FAILED) {
                printf("[!] mmap failed: %s\n", strerror(errno));
            } else {
                uint64_t va = ((uint64_t)big + 0x1fffffull) & ~0x1fffffull;
                memset((void *)va, 0, 0x200000u);
                uint64_t mapped = 0;
                uint64_t slots[5] = { mypid, va, 0x200000ull, 0ull, 1ull };
                int grc = a53mm_give_direct_mem_to_mapper(fd, slots, &mapped);
                printf("[give_dmem] rc=%d errno=%d mapped_offset=0x%016llx "
                       "(va=0x%016llx)\n", grc, errno,
                       (unsigned long long)mapped, (unsigned long long)va);

                if (grc == 0 && mapped != 0) {
                    /* ---- T5: the benign indirect call (fence only) ---- */
                    printf("=== T5: indirect-call submit (fence 0xc084) ===\n");
                    *(uint32_t *)va = 0xC084u;      /* fence, 0 payload dwords */
                    uint32_t completion[4];
                    memset(completion, 0xCC, sizeof(completion));
                    uint32_t handle_out = 0xFFFFFFFFu;

                    uint64_t in[6];
                    memset(in, 0, sizeof(in));
                    in[0] = 0;                       /* controller 0 */
                    in[1] = mapped;                  /* buffer address (A53-side) */
                    in[2] = 4;                       /* length = 4 bytes */
                    in[3] = (uint64_t)completion;    /* 8 result bytes land here */
                    in[4] = (uint64_t)&handle_out;   /* u32 handle out */
                    in[5] = 0;                       /* tag */

                    errno = 0;
                    int src = ioctl(fd, IOCTL_SUBMIT, in);
                    printf("[submit] rc=%d errno=%d handle_out=0x%08x\n",
                           src, errno, handle_out);

                    /* ---- T6: poll the completion ---- */
                    if (src == 0) {
                        printf("=== T6: poll 0xC004AC0D ===\n");
                        uint32_t handle = handle_out;
                        for (int i = 0; i < 30; ++i) {
                            usleep(100000);
                            errno = 0;
                            int prc = ioctl(fd, IOCTL_POLL, &handle);
                            uint32_t c0 = completion[0], c1 = completion[1];
                            if (prc != 0 || c0 != 0xCCCCCCCCu ||
                                c1 != 0xCCCCCCCCu) {
                                printf("[poll %02d] rc=%d errno=%d "
                                       "completion=%08x %08x\n",
                                       i, prc, errno, c0, c1);
                                if (c0 != 0xCCCCCCCCu || c1 != 0xCCCCCCCCu) {
                                    printf("[poll] *** COMPLETION RECEIVED — "
                                           "MAPPER PATH IS ALIVE ***\n");
                                    break;
                                }
                            }
                        }
                        uint8_t rb[16];
                        memcpy(rb, (void *)va, sizeof(rb));
                        printf("[readback] scratch head: "
                               "%02x %02x %02x %02x %02x %02x %02x %02x\n",
                               rb[0], rb[1], rb[2], rb[3], rb[4], rb[5], rb[6],
                               rb[7]);
                    }
                }
                munmap(big, 0x400000u);
            }
        } else {
            printf("[!] our pid has NO a53mm context — give_dmem would hit a "
                   "kernel assert (panic). Skipping T4-T6 by design.\n");
        }
        close(fd);
    } else {
        printf("[!] /dev/a53mm still EBUSY with devkit mode — the open gate is "
               "not the selector, or the state is held (see T1 state dump)\n");
    }

    /* ---- T7: SDBGP SRAM write probe (closed loop) ----
     * The write path is evidence-gated by design. This run tests the mirrored
     * encoding explicitly: read = opcode 0x01040021 with access/type 0x02010001
     * (PA_TO_EL3, read) — the mirrored write hypothesis = 0x01040031 with
     * 0x02010002. The closed-loop read-back in a53_write_probe decides; the
     * original bytes are always restored. */
    printf("=== T7: SDBGP SRAM write probe (mirrored encoding) ===\n");
    a53_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (a53_context_init(&ctx) != 0) {
        fprintf(stderr, "A53 init failed: %s\n", strerror(errno));
        notify("KFPKG mapper: A53 init FAIL");
    } else {
        ctx.trace_walk = 1;
        ctx.debug = 0;
        ctx.write_command_no = 0x01040031u;
        ctx.write_access_and_type = 0x02010002u;
        printf("[write-probe] cmd=0x%08x access=0x%08x\n",
               ctx.write_command_no, ctx.write_access_and_type);
        int verified = 0;
        int wrc = a53_write_probe(&ctx, 0xbfe00u, &verified);
        printf("[write-probe] rc=%d verified=%d (%s)\n", wrc, verified,
               verified ? "SRAM WRITE PRIMITIVE CONFIRMED"
                        : "write not confirmed");
        a53_context_destroy(&ctx);
    }

    /* ---- restore the selector BEFORE leaving ---- */
    printf("=== restore: HW selector -> %u ===\n", orig_sel);
    kwrite(g_kernel_base + OFF_HW_SELECTOR, &orig_sel, sizeof(orig_sel));
    uint32_t sel_check = 0;
    kread(g_kernel_base + OFF_HW_SELECTOR, &sel_check, sizeof(sel_check));
    printf("[restore] selector now = %u\n", sel_check);

    if (patches_applied()) {
        printf("[+] final check: all 4 patch sites still in place\n");
    } else {
        notify("KFPKG mapper: REVERT DETECTED");
        apply_nolock_patches();
    }

    notify("KFPKG mapper: done");
    printf("[+] mapper probe complete\n");
    return 0;
}
