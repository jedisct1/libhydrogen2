# hydrogen.c is the whole library: applications can just compile it with their own files.
#
#   make            static library
#   make check      tests that run on this computer

# make predefines CC.
ifeq ($(origin CC),default)
CC = clang
endif
OPT     ?= -O2
BUILD   ?= build

WARN     = -std=c99 -Wall -Wextra -pedantic -Werror -Wno-unused-function
CFLAGS  ?= $(OPT)
PPFLAGS  = -I.
ALL      = $(CFLAGS) $(PPFLAGS) $(WARN)
LIBSRC   = hydrogen.c hydrogen.h $(wildcard impl/*.h impl/*/*.h) $(BUILD)/config
TESTHDR  = $(wildcard tests/*.h tests/vectors/*.h)

TESTS    = $(APICONFIGS:%=$(BUILD)/test_api_%)

.PHONY: all lib check clean FORCE
all: lib
lib: $(BUILD)/libhydrogen.a

$(BUILD):
	mkdir -p $@

# This file only changes with the tools and their options, and then everything has to be built and tested again.
CONFIG = $(CC) $(CFLAGS) $(PPFLAGS)
$(BUILD)/config: FORCE | $(BUILD)
	@echo '$(CONFIG)' | cmp -s - $@ || echo '$(CONFIG)' > $@

$(BUILD)/hydrogen.o: $(LIBSRC) | $(BUILD)
	$(CC) $(ALL) -c hydrogen.c -o $@

$(BUILD)/libhydrogen.a: $(BUILD)/hydrogen.o
	$(AR) rcs $@ $<

# What test_api.c can check depends on how the library is configured.
APICONFIGS = default
$(BUILD)/test_api_default:   APIDEFS =
$(APICONFIGS:%=$(BUILD)/test_api_%): tests/test_api.c $(LIBSRC) $(TESTHDR) | $(BUILD)
	$(CC) $(ALL) $(APIDEFS) hydrogen.c $< -lpthread -o $@

%.ok: %
	$<
	@touch $@

check: $(TESTS:%=%.ok)

clean:
	rm -rf $(BUILD)
