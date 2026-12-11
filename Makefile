# RIN (Resolved If Named) -- a DNS gatekeeper for NGINX
# Copyright 2026 Pururin Collective
# SPDX-License-Identifier: GPL-2.0-only
#
#   make              bin/rin, and bin/rin.conf seeded from rin.conf
#   make test         build and run bin/rin-test (no network needed)
#   make install      copy into $(PREFIX)/bin, keeping an existing rin.conf
#
# Cloned straight into /opt/rin-dns, `make` alone is the install: the binary
# and its config are already where the systemd unit expects them.

-include local.mk

PROG      := rin
BINDIR    := bin
BIN       := $(BINDIR)/$(PROG)
TESTBIN   := $(BINDIR)/$(PROG)-test
BINCONF   := $(BINDIR)/$(PROG).conf
VERSION   := 1.0.0
PREFIX    ?= /opt/rin-dns

STD       := -std=c99
POSIX     := -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700
WARN      := -Wall -Wextra -Wshadow -Wpointer-arith -Wcast-align \
             -Wstrict-prototypes -Wmissing-prototypes -Wwrite-strings \
             -Wno-unused-parameter -Wvla
OPT       ?= -O2
CFLAGS    ?= $(OPT)
BUILD_REV := $(shell git rev-parse --short HEAD 2>/dev/null)
DEFS      := -DRIN_VERSION=\"$(VERSION)\" -DRIN_BUILD=\"$(BUILD_REV)\"
ALL_CFLAGS = $(STD) $(POSIX) $(WARN) $(DEFS) -MMD -MP $(CFLAGS) -Iinclude -pthread
LDFLAGS   ?=

SRC       := src/util.c src/log.c src/conf.c src/dns.c src/adguard.c src/rules.c \
             src/upstream.c src/gate.c src/server.c
OBJ       := $(SRC:.c=.o)

.PHONY: all test install install-service clean

all: $(BIN) $(BINCONF)
	@if [ rin.conf -nt $(BINCONF) ]; then \
	  echo "  note: rin.conf is newer than $(BINCONF); compare them for new settings"; fi

$(BINDIR):
	mkdir -p $@

$(BIN): $(OBJ) src/main.o | $(BINDIR)
	$(CC) $(LDFLAGS) -pthread -o $@ $^

$(TESTBIN): $(OBJ) tests/test_main.o | $(BINDIR)
	$(CC) $(LDFLAGS) -pthread -o $@ $^

# Seeded once and never overwritten: bin/rin.conf is yours to edit.
$(BINCONF): | $(BINDIR)
	@if [ ! -f $@ ]; then cp rin.conf $@ && echo "  seeded $@ from rin.conf"; fi

%.o: %.c
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

test: $(TESTBIN)
	./$(TESTBIN)

install: $(BIN)
	install -d $(DESTDIR)$(PREFIX)/bin
	@if [ "$$(cd '$(DESTDIR)$(PREFIX)' && pwd -P)" = "$$(pwd -P)" ]; then \
	  echo "  $(PREFIX) is this tree: nothing to copy"; \
	else \
	  install -m 0755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(PROG); \
	  if [ -f $(DESTDIR)$(PREFIX)/bin/$(PROG).conf ]; then \
	    echo "  kept $(PREFIX)/bin/$(PROG).conf"; \
	  else \
	    install -m 0644 rin.conf $(DESTDIR)$(PREFIX)/bin/$(PROG).conf; \
	  fi; \
	fi

install-service:
	sed 's|/opt/rin-dns|$(PREFIX)|g' contrib/rin.service > /etc/systemd/system/rin.service
	systemctl daemon-reload
	@echo "  now: systemctl enable --now rin"

clean:
	rm -f src/*.o src/*.d tests/*.o tests/*.d $(BIN) $(TESTBIN)

-include $(OBJ:.o=.d) src/main.d tests/test_main.d
