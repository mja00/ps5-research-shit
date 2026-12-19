// Host validation: load the flat stub.bin into RWX, use it to load tgt.elf, run it.
// Proves the native loader stub's segment-copy + RELATIVE-reloc + entry-jump logic
// on x86-64 before we ever touch the console. Build: cc harness.c -o harness
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>

struct la {
  uint64_t raw, raw_size, rw_base, rx_base, lo, payload_args;
  uint64_t entry_out, relocs_out, ret_out, status;
};
typedef struct { uint8_t e_ident[16]; uint16_t e_type,e_machine; uint32_t e_version;
  uint64_t e_entry,e_phoff,e_shoff; uint32_t e_flags; uint16_t e_ehsize,e_phentsize,
  e_phnum,e_shentsize,e_shnum,e_shstrndx; } Ehdr;
typedef struct { uint32_t p_type,p_flags; uint64_t p_offset,p_vaddr,p_paddr,
  p_filesz,p_memsz,p_align; } Phdr;
#define PT_LOAD 1

static uint8_t *slurp(const char *p, uint64_t *n){
  FILE *f=fopen(p,"rb"); if(!f){perror(p);exit(1);} fseek(f,0,SEEK_END);
  long s=ftell(f); fseek(f,0,SEEK_SET); uint8_t *b=malloc(s);
  if(fread(b,1,s,f)!=(size_t)s){perror("read");exit(1);} fclose(f); *n=s; return b;
}

int main(int argc,char**argv){
  const char *stubp = argc>1?argv[1]:"stub.bin";
  const char *tgtp  = argc>2?argv[2]:"tgt.elf";
  uint64_t stub_n, raw_n;
  uint8_t *stub = slurp(stubp,&stub_n);
  uint8_t *raw  = slurp(tgtp,&raw_n);

  // span [lo,hi) over PT_LOAD
  Ehdr *eh=(Ehdr*)raw; Phdr *ph=(Phdr*)(raw+eh->e_phoff);
  uint64_t lo=~0ULL, hi=0;
  for(int i=0;i<eh->e_phnum;i++) if(ph[i].p_type==PT_LOAD){
    if(ph[i].p_vaddr<lo) lo=ph[i].p_vaddr;
    uint64_t e=ph[i].p_vaddr+ph[i].p_memsz; if(e>hi) hi=e;
  }
  lo &= ~0xfffULL;
  uint64_t span=(hi-lo+0xfff)&~0xfffULL;

  // RWX image region (on PS5: jitshm RW-alias + RX exec; here one mapping = both)
  uint8_t *img=mmap(0,span,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_PRIVATE|MAP_ANON,-1,0);
  if(img==MAP_FAILED){perror("mmap img");return 1;}

  // Load the stub into its own RWX page and call it
  uint8_t *scode=mmap(0,(stub_n+0xfff)&~0xfffULL,PROT_READ|PROT_WRITE|PROT_EXEC,
                      MAP_PRIVATE|MAP_ANON,-1,0);
  if(scode==MAP_FAILED){perror("mmap stub");return 1;}
  memcpy(scode,stub,stub_n);

  struct la a; memset(&a,0,sizeof a);
  a.raw=(uint64_t)raw; a.raw_size=raw_n;
  a.rw_base=(uint64_t)img; a.rx_base=(uint64_t)img; a.lo=lo;
  a.payload_args=0x00050000;  // arg; tgt returns 0x1337 + (arg & 0xf0000) = 0x51337

  void (*stub_fn)(struct la*) = (void(*)(struct la*))scode;
  stub_fn(&a);

  printf("status   = %lld\n",(long long)a.status);
  printf("relocs   = %llu (expect 2)\n",(unsigned long long)a.relocs_out);
  printf("entry    = 0x%llx (img+0x1000=0x%llx)\n",(unsigned long long)a.entry_out,
         (unsigned long long)((uint64_t)img+(0x1000-lo)));
  printf("ret      = 0x%llx (expect 0x51337)\n",(unsigned long long)a.ret_out);
  int ok = (a.status==1 && a.relocs_out==2 && a.ret_out==0x51337ULL);
  printf("%s\n", ok?"STUB OK":"STUB FAIL");
  return ok?0:1;
}
