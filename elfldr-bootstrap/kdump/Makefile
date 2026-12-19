PS5_PAYLOAD_SDK ?= /tmp/ps5sdk/ps5-payload-sdk
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
ELF := kdump.elf
all: $(ELF)
$(ELF): kdump.c
	$(CC) -Wall -O2 -o $@ $^ -lkernel_sys
clean:
	rm -f $(ELF)
