# hydrogen.c is the whole library: applications can just compile it with their own files.
#
#   make            static library and examples
#   make check      tests that run on this computer
#   make profiles   compiles the library with different options
#   make tags       make check with the other tag lengths, in build/tagN
#   make sanitize   make check, with ASan and UBSan
#   make safe       the library compiled with safecc, and its tests
#   make wasm       WebAssembly (needs zig and wasmtime)
#   make qemu       the tests on other CPUs (needs zig and qemu)
#   make platforms  entropy sources, with mock SDKs
#   make cross      microcontrollers, without a C library (needs clang)
#
# These look for branches and memory accesses that depend on secrets:
#
#   make ct         on this computer (needs valgrind)
#   make ct-wasm    in WebAssembly (needs zig and wasmcop)
#   make ct-qemu    on other CPUs, branches only (needs zig and qemu)
#
# TAGBYTES=24, 16 or 8 builds and tests everything with that tag length instead of 32.

# make predefines CC.
ifeq ($(origin CC),default)
CC = clang
endif
CLANG   ?= clang
SAFECC  ?= safecc
ZIG     ?= zig
WASMCOP ?= wasmcop
OPT     ?= -O2
BUILD   ?= build
TAGBYTES ?= 32

WARN     = -std=c99 -Wall -Wextra -pedantic -Werror -Werror=incompatible-pointer-types
CFLAGS  ?= $(OPT)
# The test scripts read TAGBYTES from the environment.
PPFLAGS  = -I. -DHYDRO_TAGBYTES=$(TAGBYTES)
export TAGBYTES
# One word, and one of these values, since the scripts use it as a number.
ifneq ($(words $(TAGBYTES)) $(filter 8 16 24 32,$(TAGBYTES)),1 $(TAGBYTES))
$(error TAGBYTES must be 8, 16, 24 or 32)
endif
ifneq ($(findstring HYDRO_TAGBYTES,$(CFLAGS)),)
$(error Choose the tag length with TAGBYTES=n, not in CFLAGS)
endif
ALL      = $(CFLAGS) $(PPFLAGS) $(WARN)
LIBSRC   = hydrogen.c hydrogen.h $(wildcard impl/*.h impl/*/*.h) $(BUILD)/config
TESTHDR  = $(wildcard tests/*.h tests/vectors/*.h)

# The tests seed the DRBG themselves, to get reproducible outputs.
TESTDEFS = -DHYDRO_TEST_HOOKS -DHYDRO_NO_PLATFORM_TRNG

BAREDEFS     = -DHYDRO_STRICT_C99 -DHYDRO_CUSTOM_ABORT -DHYDRO_CUSTOM_RANDOM
HOOKDEFS     = -DHYDRO_CUSTOM_ABORT -DHYDRO_CUSTOM_RANDOM -DHYDRO_CUSTOM_RANDOM_LOCK \
               -DHYDRO_CUSTOM_MEMORY
PROFILES     = default nopq noexp notrng hooks strict
DEFS_nopq    = -DHYDRO_NO_PQ
DEFS_noexp   = -DHYDRO_NO_UOV_EXPANDED
DEFS_notrng  = -DHYDRO_NO_PLATFORM_TRNG -DHYDRO_DEBUG_MISUSE
DEFS_hooks   = $(HOOKDEFS) -DHYDRO_DEBUG_MISUSE
DEFS_strict  = -DHYDRO_STRICT_C99 $(HOOKDEFS)
DEFS_test    = $(TESTDEFS)
DEFS_misuse  = $(TESTDEFS) -DHYDRO_DEBUG_MISUSE
DEFS_neon    = --target=aarch64-none-elf -march=armv8.2-a+sha3 -ffreestanding \
               -DHYDRO_PLATFORM_EXTENSIONS -DHYDRO_NO_PQ $(HOOKDEFS)

BAREMETAL   = $(CLANG) $(WARN) -ffreestanding -Os $(BAREDEFS) $(PPFLAGS)
TARGET_m4   = --target=thumbv7em-none-eabi -mcpu=cortex-m4
TARGET_m0   = --target=thumbv6m-none-eabi -mcpu=cortex-m0plus
TARGET_rv32 = --target=riscv32-none-elf -march=rv32imac

PROGRAMS = $(BUILD)/pair $(BUILD)/quic_key_update
EXAMPLES = $(PROGRAMS) $(BUILD)/account_store.o $(BUILD)/udp_tunnel.o $(BUILD)/lora_static_psk.o
TESTS    = $(BUILD)/test_vectors $(BUILD)/test_std $(BUILD)/test_internal \
           $(BUILD)/test_pq $(APICONFIGS:%=$(BUILD)/test_api_%) $(SIMULATED)

.PHONY: all lib examples check profiles sanitize safe wasm qemu platforms cross \
        ct ct-wasm ct-qemu clean FORCE
all: lib examples
lib: $(BUILD)/libhydrogen.a
examples: $(EXAMPLES)

$(BUILD):
	mkdir -p $@

# This file only changes with the tools and their options, and then everything has to be built and tested again.
CONFIG = $(CC) $(CFLAGS) $(PPFLAGS), $(ZIG), $(SAFECC), $(WASMCOP)
$(BUILD)/config: FORCE | $(BUILD)
	@echo '$(CONFIG)' | cmp -s - $@ || echo '$(CONFIG)' > $@

$(BUILD)/hydrogen.o: $(LIBSRC) | $(BUILD)
	$(CC) $(ALL) -c hydrogen.c -o $@

$(BUILD)/libhydrogen.a: $(BUILD)/hydrogen.o
	$(AR) rcs $@ $<

$(PROGRAMS): $(BUILD)/%: examples/%.c $(BUILD)/libhydrogen.a
	$(CC) $(ALL) $< $(BUILD)/libhydrogen.a -lpthread -o $@

$(BUILD)/lora_static_psk.o: examples/lora_static_psk.c hydrogen.h $(BUILD)/config
	$(CC) $(ALL) -DHYDRO_NO_PQ -c $< -o $@

$(BUILD)/%.o: examples/%.c hydrogen.h $(BUILD)/config
	$(CC) $(ALL) -c $< -o $@

$(BUILD)/test_vectors: tests/test_vectors.c $(LIBSRC) $(TESTHDR) | $(BUILD)
	$(CC) $(ALL) $(TESTDEFS) hydrogen.c $< -o $@

# What test_api.c can check depends on how the library is configured.
APIHOOKS = -DHYDRO_TEST_HOOKS -DHYDRO_CUSTOM_ABORT -DHYDRO_CUSTOM_RANDOM_LOCK -DHYDRO_DEBUG_MISUSE
APICONFIGS = default fork custom notrng strict strictmem
$(BUILD)/test_api_default:   APIDEFS =
$(BUILD)/test_api_fork:      APIDEFS = $(TESTDEFS) -DHYDRO_DEBUG_MISUSE
$(BUILD)/test_api_custom:    APIDEFS = $(APIHOOKS) -DHYDRO_CUSTOM_RANDOM \
                                       -DHYDRO_INTERNAL_RNG_AUTO_RESEED=1
$(BUILD)/test_api_notrng:    APIDEFS = $(APIHOOKS) -DHYDRO_NO_PLATFORM_TRNG
$(BUILD)/test_api_strict:    APIDEFS = -DHYDRO_STRICT_C99 -DHYDRO_TEST_HOOKS -DHYDRO_CUSTOM_ABORT \
                                       -DHYDRO_CUSTOM_RANDOM
$(BUILD)/test_api_strictmem: APIDEFS = $(APIHOOKS) -DHYDRO_STRICT_C99 -DHYDRO_NO_PLATFORM_TRNG \
                                       -DHYDRO_CUSTOM_MEMORY
$(APICONFIGS:%=$(BUILD)/test_api_%): tests/test_api.c $(LIBSRC) $(TESTHDR) | $(BUILD)
	$(CC) $(ALL) $(APIDEFS) hydrogen.c $< -lpthread -o $@

# These include hydrogen.c, because they need internal functions.
INTERNAL = $(BUILD)/test_pq $(BUILD)/test_std $(BUILD)/test_internal
$(INTERNAL): $(BUILD)/%: tests/%.c $(LIBSRC) $(TESTHDR) | $(BUILD)
	$(CC) $(ALL) -Wno-unused-function $< -o $@

# These examples need a database, a radio or a network, that their tests simulate.
SIMULATED = $(BUILD)/test_account_store $(BUILD)/test_lora_static_psk $(BUILD)/test_udp_tunnel
$(SIMULATED): $(BUILD)/test_%: tests/test_%.c examples/%.c tests/check.h $(BUILD)/libhydrogen.a
	$(CC) $(ALL) $< $(BUILD)/libhydrogen.a -lpthread -o $@

%.ok: %
	$<
	@touch $@

check: $(TESTS:%=%.ok) $(PROGRAMS:%=%.ok) $(BUILD)/negative.ok

TAGS = 24 16 8
.PHONY: tags $(TAGS:%=tags-%)
tags: $(TAGS:%=tags-%)
$(TAGS:%=tags-%): tags-%:
	$(MAKE) check BUILD=$(BUILD)/tag$* TAGBYTES=$*

$(BUILD)/negative.ok: tests/negative_compile.sh $(LIBSRC)
	CC="$(CC)" sh $<
	@touch $@

sanitize:
	$(MAKE) check BUILD=$(BUILD)/san \
	    CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"

SAFE = $(SAFECC) -std=c99 -Wall -Wextra -Werror -Wno-unused-function -O2 $(PPFLAGS)
$(BUILD)/safe-%.o: $(LIBSRC) | $(BUILD)
	$(SAFE) $(DEFS_$*) -c hydrogen.c -o $@

# Only the library is written in Safe C, not the tests.
# test_pq.c includes the library, so here it's included as a system header, that safecc doesn't check.
$(BUILD)/safe_test_vectors: tests/test_vectors.c $(BUILD)/safe-test.o $(TESTHDR)
	$(CC) $(ALL) $(TESTDEFS) $< $(BUILD)/safe-test.o -o $@
$(BUILD)/safe_test_api: tests/test_api.c $(BUILD)/safe-misuse.o $(TESTHDR)
	$(CC) $(ALL) $(TESTDEFS) -DHYDRO_DEBUG_MISUSE $< $(BUILD)/safe-misuse.o -o $@

$(BUILD)/safe_test_pq: tests/test_pq.c $(LIBSRC) $(TESTHDR) | $(BUILD)
	printf '#include "hydrogen.c"\n#include <test_pq.c>\n' > $@.c
	$(SAFE) $(TESTDEFS) -DHYDRO_DEBUG_MISUSE -isystem tests $@.c -o $@

safe: $(PROFILES:%=$(BUILD)/safe-%.o) $(BUILD)/safe-neon.o \
      $(BUILD)/safe_test_vectors.ok $(BUILD)/safe_test_api.ok $(BUILD)/safe_test_pq.ok

CTLEVELS = O1 O2 O3 Os
$(CTLEVELS:%=$(BUILD)/test_ct-%): $(BUILD)/test_ct-%: tests/test_ct.c $(LIBSRC) $(TESTHDR) | $(BUILD)
	$(CC) -$* -g -std=gnu99 -Wall -Wextra -Wno-unused-function $(PPFLAGS) $< -o $@
CTRUNS = $(foreach level,$(CTLEVELS),$(foreach ways,1 2 4,$(BUILD)/ct-$(level)-$(ways).ok))
$(CTRUNS): $(BUILD)/ct-%.ok: $(CTLEVELS:%=$(BUILD)/test_ct-%)
	valgrind -q --error-exitcode=1 $(BUILD)/test_ct-$(subst -, ,$*)
	@touch $@
ct: $(CTRUNS)

WASMCC = $(ZIG) cc -target wasm32-freestanding -O2 -std=gnu99 -Wno-unused-function $(PPFLAGS) \
         -Wl,--no-entry -Wl,--export=run
MINILIBC = tests/wasm/minilibc
CTWASMRUNS = $(BUILD)/ct-scalar.ok $(BUILD)/ct-simd.ok
$(BUILD)/ct-simd.ok: WASMCC += -msimd128
$(CTWASMRUNS): $(BUILD)/ct-%.ok: tests/test_ct.c $(LIBSRC) $(wildcard $(MINILIBC)/*/*) | $(BUILD)
	$(WASMCC) -fhosted -g -isystem $(MINILIBC)/include $< $(MINILIBC)/src/libc.c -o $(BUILD)/ct-$*.wasm
	$(WASMCOP) check $(BUILD)/ct-$*.wasm --iterations 1 --call 'run()'
	@touch $@
ct-wasm: $(CTWASMRUNS)

CTCPUS = riscv32 riscv64 powerpc cortex-m0
$(CTCPUS:%=$(BUILD)/branches-%.ok): $(BUILD)/branches-%.ok: tests/branches.sh tests/test_branches.c $(LIBSRC) | $(BUILD)
	ZIG="$(ZIG)" sh $< $* $(BUILD)
	@touch $@
ct-qemu: $(CTCPUS:%=$(BUILD)/branches-%.ok)

# WebAssembly has to compute the same things as this computer, with and without SIMD.
WASMDEFS = -DHYDRO_PLATFORM_EXTENSIONS -DHYDRO_CUSTOM_ABORT
wasm: tests/test_wasm.c tests/wasm.sh $(LIBSRC) | $(BUILD)
	$(CC) $(CFLAGS) $(PPFLAGS) -std=gnu99 -Wno-unused-function $< -o $(BUILD)/test_wasm
	$(WASMCC) $(WASMDEFS) $< -o $(BUILD)/scalar.wasm
	$(WASMCC) $(WASMDEFS) -msimd128 $< -o $(BUILD)/simd.wasm
	sh tests/wasm.sh $(BUILD)

CPUS = aarch64 aarch64-sha3 arm x86 mips s390x
QEMURUNS = $(foreach test,vectors api pq std,$(CPUS:%=$(BUILD)/qemu-$(test)-%.ok))
$(QEMURUNS): $(BUILD)/qemu-%.ok: tests/qemu.sh $(wildcard tests/*.c) $(LIBSRC) $(TESTHDR) | $(BUILD)
	ZIG="$(ZIG)" sh $< $* $(BUILD)
	@touch $@
qemu: $(QEMURUNS)

platforms:
	ZIG="$(ZIG)" SAFECC="$(SAFECC)" sh tests/platforms/check.sh "$(CC)"

profiles: $(PROFILES:%=$(BUILD)/profile-%.o)
$(BUILD)/profile-%.o: $(LIBSRC) | $(BUILD)
	$(CC) $(ALL) $(DEFS_$*) -c hydrogen.c -o $@

cross: $(BUILD)/hydrogen.m4.o $(BUILD)/hydrogen.m0.o $(BUILD)/hydrogen.rv32.o \
       $(BUILD)/lora_static_psk.m4.o
$(BUILD)/hydrogen.%.o: $(LIBSRC) | $(BUILD)
	$(BAREMETAL) $(TARGET_$*) -c hydrogen.c -o $@
$(BUILD)/lora_static_psk.m4.o: examples/lora_static_psk.c hydrogen.h $(BUILD)/config
	$(BAREMETAL) $(TARGET_m4) -DHYDRO_NO_PQ -c $< -o $@

clean:
	rm -rf $(BUILD)
