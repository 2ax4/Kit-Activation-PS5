PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

PROJECT := PermDevAct.elf
MBEDTLS := third_party/mbedtls
KEY_SOURCE := $(if $(wildcard src/console_keys.private.c),src/console_keys.private.c,src/console_keys.c)

CPPFLAGS += -Iinclude -Isrc -I$(MBEDTLS)/include -I$(MBEDTLS)/library \
            -DMBEDTLS_CONFIG_FILE='"permdevact_mbedtls_config.h"'
CFLAGS += -std=c11 -O2 -Wall -Wextra -Werror

SOURCES := src/main.c src/devact.c src/secure_clock.c src/floyd.c \
           src/crypto.c $(KEY_SOURCE) src/icc_transport.c \
           $(MBEDTLS)/library/aes.c \
           $(MBEDTLS)/library/gcm.c \
           $(MBEDTLS)/library/sha256.c \
           $(MBEDTLS)/library/cipher.c \
           $(MBEDTLS)/library/cipher_wrap.c \
           $(MBEDTLS)/library/block_cipher.c \
           $(MBEDTLS)/library/constant_time.c \
           $(MBEDTLS)/library/platform_util.c

.PHONY: all test clean
all: $(PROJECT)

test:
	python3 tests/test_crypto.py
	python3 tests/test_protocol.py

src/kernel_icc_stub_bytes.h: src/kernel_icc_stub.S
	clang -c -o src/kernel_icc_stub.o $<
	objcopy -O binary -j .text src/kernel_icc_stub.o src/kernel_icc_stub.bin
	xxd -i -n kernel_icc_stub_template src/kernel_icc_stub.bin > $@
	rm -f src/kernel_icc_stub.o src/kernel_icc_stub.bin

$(PROJECT): $(SOURCES) src/kernel_icc_stub_bytes.h Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SOURCES)

clean:
	rm -f $(PROJECT) src/kernel_icc_stub_bytes.h
