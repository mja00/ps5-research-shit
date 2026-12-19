// Native ELF-loader stub for probe732 (Jordy's "cleaner way over the jit stuff").
//
// Runs as unsigned code in a jitshm RWX region. Pure memory ops + a final indirect
// call: NO syscalls (JS pre-allocates the jitshm RWX via probe730's proven path and
// passes the RW alias + RX exec bases in). This keeps the WebKit-side JS tiny so the
// RCE heap stays stable (unlike probe731's heavy in-JS loader).
//
// The JS side:
//   1. jitshm_create RWX of `span`, mmap RX (exec) + RW alias (write)   [probe730 code]
//   2. fetch target ELF bytes into a plain buffer `raw`
//   3. write this stub's .text into a small RWX, get stub_addr
//   4. native_call(stub_addr, &args)   -> stub loads+runs the ELF
//
// ABI: single function stub_load(struct la *a), SysV (a in rdi). Position-independent,
// no external symbols, no global data -> compiles to a flat PIC .text blob.

#include <stdint.h>

struct la {
  uint64_t raw;          // 0x00  userland ptr to raw ELF bytes
  uint64_t raw_size;     // 0x08
  uint64_t rw_base;      // 0x10  jitshm RW-alias base (write segments here)
  uint64_t rx_base;      // 0x18  jitshm RX exec base (same phys; run from here)
  uint64_t lo;           // 0x20  lowest PT_LOAD vaddr (page-aligned)
  uint64_t payload_args; // 0x28  SDK payload_args_t ptr (passed to ELF entry in rdi)
  uint64_t entry_out;    // 0x30  out: resolved entry (rx_base + e_entry - lo)
  uint64_t relocs_out;   // 0x38  out: # RELATIVE relocs applied
  uint64_t ret_out;      // 0x40  out: return value from the ELF entry
  uint64_t status;       // 0x48  out: 1=ok, negative=stage code on failure
};

// Minimal ELF64 structs (only the fields we touch).
typedef struct { uint8_t e_ident[16]; uint16_t e_type, e_machine; uint32_t e_version;
  uint64_t e_entry, e_phoff, e_shoff; uint32_t e_flags; uint16_t e_ehsize,
  e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx; } Ehdr;
typedef struct { uint32_t p_type, p_flags; uint64_t p_offset, p_vaddr, p_paddr,
  p_filesz, p_memsz, p_align; } Phdr;
typedef struct { int64_t d_tag; uint64_t d_val; } Dyn;
typedef struct { uint64_t r_offset; uint64_t r_info; int64_t r_addend; } Rela;

#define PT_LOAD    1
#define PT_DYNAMIC 2
#define DT_NULL    0
#define DT_RELA    7
#define DT_RELASZ  8
#define DT_RELAENT 9
#define R_X86_64_RELATIVE 8

__attribute__((used))
void stub_load(struct la *a) {
  uint8_t *raw = (uint8_t *)a->raw;
  uint8_t *rw  = (uint8_t *)a->rw_base;   // write segments through the RW alias
  uint64_t lo  = a->lo;
  Ehdr *eh = (Ehdr *)raw;
  Phdr *ph = (Phdr *)(raw + eh->e_phoff);
  uint64_t dyn_off = 0, dyn_memsz = 0;

  // Copy each PT_LOAD segment into rw+(vaddr-lo); record PT_DYNAMIC.
  for (int i = 0; i < eh->e_phnum; i++) {
    if (ph[i].p_type == PT_LOAD) {
      uint8_t *dst = rw + (ph[i].p_vaddr - lo);
      uint8_t *src = raw + ph[i].p_offset;
      uint64_t n = ph[i].p_filesz;
      for (uint64_t j = 0; j < n; j++) dst[j] = src[j];
      // .bss (memsz > filesz) is already zero in a fresh jitshm mapping.
    } else if (ph[i].p_type == PT_DYNAMIC) {
      dyn_off = ph[i].p_vaddr - lo;   // dynamic lives inside a PT_LOAD
      dyn_memsz = ph[i].p_memsz;
    }
  }

  // Walk PT_DYNAMIC for DT_RELA; apply R_X86_64_RELATIVE against the RX run base.
  uint64_t rela_off = 0, rela_sz = 0, rela_ent = 24, applied = 0;
  if (dyn_off) {
    Dyn *dyn = (Dyn *)(rw + dyn_off);
    for (uint64_t k = 0; k * sizeof(Dyn) < dyn_memsz && dyn[k].d_tag != DT_NULL; k++) {
      if (dyn[k].d_tag == DT_RELA)    rela_off = dyn[k].d_val - lo; // d_val is a vaddr
      else if (dyn[k].d_tag == DT_RELASZ)  rela_sz  = dyn[k].d_val;
      else if (dyn[k].d_tag == DT_RELAENT) rela_ent = dyn[k].d_val;
    }
    if (rela_off && rela_sz && rela_ent) {
      for (uint64_t off = 0; off < rela_sz; off += rela_ent) {
        Rela *r = (Rela *)(rw + rela_off + off);
        if ((uint32_t)(r->r_info & 0xffffffff) == R_X86_64_RELATIVE) {
          // Target lives in the image; value is an in-image pointer. Both are
          // expressed relative to lo, rebased to the RX (execute) address so the
          // running code dereferences valid RX pointers.
          uint64_t *slot = (uint64_t *)(rw + (r->r_offset - lo));
          *slot = a->rx_base + ((uint64_t)r->r_addend - lo);
          applied++;
        }
      }
    }
  }

  a->relocs_out = applied;
  uint64_t entry = a->rx_base + (eh->e_entry - lo);
  a->entry_out = entry;
  a->status = 1;

  // Jump into the loaded ELF with payload_args in rdi (SysV first arg).
  uint64_t (*fn)(uint64_t) = (uint64_t (*)(uint64_t))entry;
  a->ret_out = fn(a->payload_args);
}
