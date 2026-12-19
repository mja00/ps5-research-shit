PS5_PAYLOAD_SDK ?= /tmp/ps5sdk-bin/ps5-payload-sdk

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

all: argtest.elf

argtest.elf: main.c
	$(CC) -o $@ $<

clean:
	rm -f argtest.elf
