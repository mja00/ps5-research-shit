PS5_PAYLOAD_SDK ?= $(HOME)/.local/opt/ps5-payload-sdk
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF := wbdialog.elf

CFLAGS := -Wall -Werror -g -lSceUserService -lSceSysmodule

all: $(ELF)

$(ELF): main.c
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(ELF)
