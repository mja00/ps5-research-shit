#include <stdint.h>
static uint64_t a0 = 0x1300;
static uint64_t a1 = 0x0037;
// global pointer table with absolute-address initializers -> R_X86_64_RELATIVE each
uint64_t *tbl[2] = { &a0, &a1 };
__attribute__((used))
uint64_t tgt_entry(uint64_t arg) {
  return *tbl[0] + *tbl[1] + (arg & 0xf0000);   // 0x1300+0x37 = 0x1337 via relocated ptrs
}
