CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -std=gnu11
CPPFLAGS += -Isrc/common
BUILD := build

COMMON_SRCS := $(wildcard src/common/*.c)
SRV_SRCS := $(wildcard src/server/*.c) $(COMMON_SRCS)
CLI_SRCS := $(wildcard src/client/*.c) $(COMMON_SRCS)

SRV_OBJS := $(SRV_SRCS:%.c=$(BUILD)/%.o)
CLI_OBJS := $(CLI_SRCS:%.c=$(BUILD)/%.o)

all: srv cli

srv: $(SRV_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

cli: $(CLI_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

test: all
	python3 -m unittest discover -s tests -v

clean:
	rm -rf $(BUILD) srv cli logfile

-include $(SRV_OBJS:.o=.d) $(CLI_OBJS:.o=.d)

.PHONY: all test clean
