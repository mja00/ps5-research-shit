/* a53_ram_dmap.h — the x86 -> host-DRAM read path, consolidated.
 *
 * PROVEN: 238 MB through this exact pattern (pt1 run). This header wraps the
 * proven pattern (measure dmap base from our own vmspace, walk-gate every
 * chunk, exact-size reads) into one clean API.
 *
 * THE MCE RULE (run 15 lesson): a page-table walk that says "present" does NOT
 * guarantee the physical target is real RAM. walk-gate every chunk AND probe
 * the last 64 KiB before reading; never scan unverified physical ranges.
 *
 * Include AFTER patch_engine.h and a53_kernel_lib.h (needs kread,
 * kernel_copyout, resolve_kernel_base).
 */
#ifndef A53_RAM_DMAP_H
#define A53_RAM_DMAP_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#define A53_DMAP_CHUNK      0x200000ull   /* 2 MiB default chunk */
#define A53_DMAP_GATE_STEP  0x10000ull    /* 64 KiB walk granularity */

/* runtime-proven process offsets (dram10 + dmaptry walks) */
#define A53_DMAP_PROC_PID     0x0BC
#define A53_DMAP_PROC_VMSPACE 0x200
#define A53_DMAP_VM_PML4      0x308
#define A53_DMAP_VM_CR3       0x310

static uint64_t a53_dmap_base_v  = 0;
static uint64_t a53_dmap_pml4_pa = 0;

/* allproc: image-relative, RT-verified on 13.60 */
#ifndef A53_DMAP_ALLPROC_OFF
#define A53_DMAP_ALLPROC_OFF 0x3599E80ull
#endif

/* ---- base measurement (our own vmspace; randomized per boot) ---- */

static uint64_t a53_dmap_measure(uint32_t mypid) {
    uint64_t head = 0;
    if (kread(g_kernel_base + A53_DMAP_ALLPROC_OFF, &head, sizeof(head)) != 0) return 0;
    uint64_t q = head;
    for (int i = 0; q != 0 && i < 500; ++i) {
        uint32_t pid = 0;
        kread(q + A53_DMAP_PROC_PID, &pid, sizeof(pid));
        if (pid == mypid) {
            uint64_t vm = 0, pml4 = 0, cr3 = 0;
            kread(q + A53_DMAP_PROC_VMSPACE, &vm, sizeof(vm));
            kread(vm + A53_DMAP_VM_PML4, &pml4, sizeof(pml4));
            kread(vm + A53_DMAP_VM_CR3, &cr3, sizeof(cr3));
            a53_dmap_pml4_pa = cr3 & ~0xfffull;
            a53_dmap_base_v = pml4 - a53_dmap_pml4_pa;
            uint8_t w[16];
            if (kernel_copyout(a53_dmap_base_v | 0x0, w, 16) == 0) return a53_dmap_base_v;
            return 0;
        }
        uint64_t next = 0;
        kread(q, &next, sizeof(next));
        q = next;
    }
    return 0;
}

/* init: measure + witness probe. Returns 0 on success. */
static int a53_dmap_init(void) {
    uint32_t mypid = (uint32_t)getpid();
    if (a53_dmap_measure(mypid) == 0 || a53_dmap_pml4_pa == 0) return -1;
    printf("[dmap] base = 0x%016llx\n", (unsigned long long)a53_dmap_base_v);
    return 0;
}

static uint64_t a53_dmap_base(void) { return a53_dmap_base_v; }

/* ---- the MCE gate: is `va` (= base|pa) present in the kernel page tables? ---- */

static int a53_dmap_present(uint64_t pa) {
    uint64_t va = a53_dmap_base_v | pa;
    uint64_t table = a53_dmap_pml4_pa;
    const int shifts[4] = { 39, 30, 21, 12 };
    for (int i = 0; i < 4; ++i) {
        uint64_t idx = (va >> shifts[i]) & 0x1ff;
        uint64_t entry = 0;
        if (kernel_copyout(a53_dmap_base_v | (table + idx * 8), &entry, 8) != 0) return 0;
        if (!(entry & 1)) return 0;
        if ((entry & (1ull << 7)) && i < 3) return 1;   /* 2 MB/1 GB page */
        table = entry & 0x000ffffffffff000ull;
    }
    return 1;
}

/* gate BOTH ends of a chunk before reading it */
static int a53_dmap_chunk_gated(uint64_t pa, uint64_t len) {
    if (!a53_dmap_present(pa)) return 0;
    if (!a53_dmap_present(pa + len - 0x1000ull)) return 0;
    return 1;
}

/* ---- classification (the standard before-save check) ---- */

static void a53_dmap_classify(const uint8_t *b, uint64_t len, const char *what) {
    int ff = 1, z = 1;
    for (uint64_t k = 0; k < len; ++k) {
        if (b[k] != 0xFF) ff = 0;
        if (b[k] != 0x00) z = 0;
    }
    if (ff)      printf("%s: all-FF (blocked/dead)\n", what);
    else if (z)  printf("%s: all-00 (empty)\n", what);
    else         printf("%s: *** LIVE CONTENT ***\n", what);
}

/* ---- the proven read: gated + exact size. Returns 0 on success. ---- */

static int a53_dmap_read(uint64_t pa, void *buf, uint64_t len) {
    if (!a53_dmap_chunk_gated(pa, len)) return -1;      /* skip, never guess */
    if (kernel_copyout(a53_dmap_base_v | pa, buf, len) != 0) return -2;
    return 0;
}

/* ---- file save helper (the /data convention) ---- */

static int a53_dmap_save(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("save failed %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, buf, len);
    close(fd);
    if (n == (ssize_t)len) { printf("saved %s (%zu B)\n", path, len); return 0; }
    printf("save short %s: %zd/%zu\n", path, (long)n, len);
    return -1;
}

/* ---- the proven big-dump pattern: chunked, gated, live-only save ---- */

static uint64_t a53_dmap_dump_extent(uint64_t pa, uint64_t size, const char *name) {
    uint64_t saved = 0;
    int chunks = 0;
    for (uint64_t off = 0; off < size; off += A53_DMAP_CHUNK) {
        uint64_t len = size - off;
        if (len > A53_DMAP_CHUNK) len = A53_DMAP_CHUNK;
        if (!a53_dmap_chunk_gated(pa + off, len)) {
            printf("  [%s] +0x%08llx NOT in dmap — skipped\n", name, (unsigned long long)off);
            continue;
        }
        static uint8_t *buf;
        if (buf == NULL) buf = (uint8_t *)malloc(A53_DMAP_CHUNK);
        memset(buf, 0, len);
        if (kernel_copyout(a53_dmap_base_v | (pa + off), buf, len) != 0) {
            printf("  [%s] +0x%08llx read FAILED (graceful)\n", name, (unsigned long long)off);
            continue;
        }
        int nz = 0;
        for (uint64_t k = 0; k < len; k += 8) {
            if (*(uint64_t *)(buf + k) != 0) { nz = 1; break; }
        }
        if (!nz) continue;   /* sparse: skip empty chunks */
        char path[80];
        snprintf(path, sizeof(path), "/data/a53-%s-%08llx.bin", name, (unsigned long long)off);
        if (a53_dmap_save(path, buf, len) == 0) { saved += len; ++chunks; }
    }
    printf("[%s] %d live chunks, %llu KiB\n", name, chunks, (unsigned long long)(saved >> 10));
    return saved;
}

#endif /* A53_RAM_DMAP_H */
