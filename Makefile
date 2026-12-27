CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -std=gnu11
CPPFLAGS += -Isrc/common
BUILD := build

# make TLS=1 adds TLS to srv and cli with OpenSSL. The default build uses no library.
ifneq ($(filter-out 0 1,$(TLS)),)
$(error TLS must be 0 or 1)
endif
ifeq ($(TLS),1)
BUILD := build/tls
TLS_CFLAGS := -DMYFTP_TLS
TLS_LIBS := -lssl -lcrypto
ifeq ($(shell uname),Darwin)
OPENSSL_DIR ?= $(shell brew --prefix openssl@3)
TLS_CFLAGS += -I$(OPENSSL_DIR)/include
TLS_LIBS := -L$(OPENSSL_DIR)/lib $(TLS_LIBS)
endif
endif

# Both builds write the same srv and cli, so drop those of the other build first.
IGNORED := $(shell mkdir -p build; echo $(BUILD) | cmp -s - build/mode || \
	{ rm -f srv cli; echo $(BUILD) >build/mode; })

COMMON_SRCS := $(wildcard src/common/*.c)
SRV_SRCS := $(wildcard src/server/*.c) $(COMMON_SRCS)
CLI_SRCS := $(wildcard src/client/*.c) $(COMMON_SRCS)

SRV_OBJS := $(SRV_SRCS:%.c=$(BUILD)/%.o)
CLI_OBJS := $(CLI_SRCS:%.c=$(BUILD)/%.o)

all: srv cli

srv: $(SRV_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(TLS_LIBS)

cli: $(CLI_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(TLS_LIBS)

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(TLS_CFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

test: all
	python3 -m unittest discover -s tests -v

clean:
	rm -rf build srv cli logfile

-include $(SRV_OBJS:.o=.d) $(CLI_OBJS:.o=.d)

.PHONY: all test clean
