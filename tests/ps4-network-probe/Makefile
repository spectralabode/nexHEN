PS4_PAYLOAD_SDK ?=
ifeq ($(strip $(PS4_PAYLOAD_SDK)),)
$(error PS4_PAYLOAD_SDK is undefined)
endif

include $(PS4_PAYLOAD_SDK)/toolchain/orbis.mk

TARGET := ps4_netflag_probe.elf
SOURCE := netflag_probe.c

CFLAGS := -O2 -Wall -Wextra -Werror -fPIC -fno-stack-protector \
          -fno-asynchronous-unwind-tables -fno-unwind-tables \
          -fvisibility=hidden -fno-builtin
LDFLAGS := -nostdlib -shared -Wl,-e,netflag_probe \
           -Wl,--no-undefined -Wl,--build-id=none

.PHONY: all clean
all: $(TARGET)

$(TARGET): $(SOURCE)
	$(CC) $(CFLAGS) $(LDFLAGS) $< -o $@

clean:
	rm -f $(TARGET)
