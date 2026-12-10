CC      := gcc
CFLAGS  := -O2 -Wall -Wextra -Werror -I.
LDFLAGS := -lseccomp

all: confined_d run_tests

confined_d: confined_d.c confine.c probes.c confine.h common.h probes.h
	$(CC) $(CFLAGS) -o confined_d confined_d.c confine.c probes.c $(LDFLAGS)

run_tests: harness/run_tests.c probes.c probes.h
	$(CC) $(CFLAGS) -o run_tests harness/run_tests.c probes.c

test: all
	./run_tests

clean:
	rm -f confined_d run_tests

.PHONY: all test clean
