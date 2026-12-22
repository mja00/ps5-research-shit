PS5_PAYLOAD_SDK ?= /tmp/ps5sdk/ps5-payload-sdk
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELVES := klogtail.elf klogtail_listen.elf klogtail_krw.elf

all: $(ELVES)

klogtail.elf: klogtail.c
	$(CC) -Wall -O2 -o $@ $^ -lkernel_sys

klogtail_listen.elf: klogtail.c
	$(CC) -Wall -O2 -DKLOG_LISTEN -o $@ $^ -lkernel_sys

klogtail_krw.elf: klogtail_krw.c
	$(CC) -Wall -O2 -o $@ $^ -lkernel_sys

clean:
	rm -f $(ELVES)
