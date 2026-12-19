CC       := gcc
CFLAGS   := -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -I.
LDFLAGS  := -pie -Wl,-z,relro,-z,now
LIBS     := -lseccomp

DAEMON_SRC := confined_d.c confine.c probes.c tests/extra_probes.c
DAEMON_HDR := confine.h common.h probes.h tests/extra_probes.h

PROFILE  := policy/usr.local.bin.confined_d
INSTALL  := /usr/local/bin/confined_d

all: confined_d run_tests

confined_d: $(DAEMON_SRC) $(DAEMON_HDR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(DAEMON_SRC) $(LIBS)

run_tests: harness/run_tests.c probes.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ harness/run_tests.c

# Root-only helpers: dedicated user + AppArmor profile in ENFORCE mode.
setup:
	@id confd >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin confd
	@if command -v apparmor_parser >/dev/null 2>&1; then \
	    apparmor_parser -r $(PROFILE) && aa-enforce $(PROFILE) >/dev/null 2>&1 || true; \
	    echo "AppArmor profile confined_d loaded"; \
	else echo "WARNING: apparmor_parser not found - MAC tests will fail"; fi

test: all setup
	./run_tests
	bash tests/test_extra.sh

clean:
	rm -f confined_d run_tests

.PHONY: all setup test clean
