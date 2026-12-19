ENTRY(stub_load)
SECTIONS {
  . = 0;
  .text : { *(.text.stub_load) *(.text*) *(.rodata*) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
