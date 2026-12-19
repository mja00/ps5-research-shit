#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
struct la{uint64_t raw,raw_size,rw_base,rx_base,lo,payload_args,entry_out,relocs_out,ret_out,status;};
typedef struct{uint8_t e_ident[16];uint16_t e_type,e_machine;uint32_t e_version;uint64_t e_entry,e_phoff,e_shoff;uint32_t e_flags;uint16_t e_ehsize,e_phentsize,e_phnum,e_shentsize,e_shnum,e_shstrndx;}Ehdr;
typedef struct{uint32_t p_type,p_flags;uint64_t p_offset,p_vaddr,p_paddr,p_filesz,p_memsz,p_align;}Phdr;
#define PT_LOAD 1
static jmp_buf jb; static volatile struct la *ga;
static void seg(int s){(void)s; longjmp(jb,1);}
static uint8_t*slurp(const char*p,uint64_t*n){FILE*f=fopen(p,"rb");if(!f)exit(2);fseek(f,0,SEEK_END);long s=ftell(f);fseek(f,0,SEEK_SET);uint8_t*b=malloc(s);if(fread(b,1,s,f)!=(size_t)s)exit(2);fclose(f);*n=s;return b;}
int main(int c,char**v){
  uint64_t sn,rn; uint8_t*stub=slurp(v[1],&sn),*raw=slurp(v[2],&rn);
  Ehdr*eh=(Ehdr*)raw;Phdr*ph=(Phdr*)(raw+eh->e_phoff);uint64_t lo=~0ULL,hi=0;
  for(int i=0;i<eh->e_phnum;i++)if(ph[i].p_type==PT_LOAD){if(ph[i].p_vaddr<lo)lo=ph[i].p_vaddr;uint64_t e=ph[i].p_vaddr+ph[i].p_memsz;if(e>hi)hi=e;}
  lo&=~0xfffULL;uint64_t span=(hi-lo+0xfff)&~0xfffULL;
  uint8_t*img=mmap(0,span,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_PRIVATE|MAP_ANON,-1,0);
  uint8_t*sc=mmap(0,(sn+0xfff)&~0xfffULL,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_PRIVATE|MAP_ANON,-1,0);
  memcpy(sc,stub,sn);
  static struct la a; memset(&a,0,sizeof a); ga=&a;
  a.raw=(uint64_t)raw;a.raw_size=rn;a.rw_base=(uint64_t)img;a.rx_base=(uint64_t)img;a.lo=lo;a.payload_args=0;
  signal(SIGSEGV,seg); signal(SIGBUS,seg);
  printf("segments=%d span=0x%llx lo=0x%llx\n",eh->e_phnum,(unsigned long long)span,(unsigned long long)lo);
  if(setjmp(jb)==0){ ((void(*)(struct la*))sc)(&a); printf("(entry returned, no crash)\n"); }
  else printf("(caught expected crash in PS5 entry -> loader finished first)\n");
  printf("status=%lld relocs=%llu entry=0x%llx\n",(long long)a.status,(unsigned long long)a.relocs_out,(unsigned long long)a.entry_out);
  printf("%s\n",(a.status==1&&a.relocs_out==140)?"ARGTEST LOAD OK (140 relocs)":"LOAD INCOMPLETE");
  return 0;
}
