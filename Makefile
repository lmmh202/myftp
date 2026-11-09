CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -std=gnu11

all: srv cli

srv: srv.c
	$(CC) $(CFLAGS) -o $@ $<

cli: cli.c
	$(CC) $(CFLAGS) -o $@ $<

test: all
	python3 -m unittest discover -s tests -v

clean:
	rm -f srv cli logfile

.PHONY: all test clean
