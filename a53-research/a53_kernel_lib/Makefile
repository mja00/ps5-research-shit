# Makefile — builds the payload ELF with the ps5-payload-sdk toolchain.
# Usage:
#   make                          (builds a53_firmware_5.elf)
#   make clean
#   make deploy PS5_HOST=x.x.x.x  (sends the ELF to the console loader)
#
# Requirements: the ps5-payload-sdk checked out somewhere on disk; set
# PS5_PAYLOAD_SDK to that path. The SDK's prospero.mk provides CC/CFLAGS
# and the ELF loader format the console loader expects.

PS5_PAYLOAD_SDK ?= $(HOME)/ps5-payload-sdk
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

PS5_HOST ?= ps5
PS5_PORT ?= 9021
PS5_DEPLOY := $(PS5_PAYLOAD_SDK)/bin/prospero-deploy

ELF := a53_firmware_5.elf
SRCS := main_firmware5.c a53_kernel_lib.c a53mm_mapper.c \
        a53_dump_stream.c a53_spec_enum.c
HDRS := a53_kernel_lib.h a53mm_mapper.h a53_dump_stream.h a53_spec_enum.h \
        ../src/patch_engine.h ../src/kernel_offsets_1360.h

CFLAGS := -Wall -g -I.

all: $(ELF)

$(ELF): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -I. -I../src -o $@ $(SRCS)

deploy: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)

clean:
	rm -f $(ELF) *.o

.PHONY: all clean deploy
