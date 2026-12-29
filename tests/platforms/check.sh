#!/bin/sh
# Compiles the library for every platform it has an entropy source for.
# Usage: [TAGBYTES=n] tests/platforms/check.sh [CC]
#
# The SDKs are not needed: the directories next to this script have the few declarations that the library uses.
# clang compiles for the CPU of the platform, and other compilers only check the code, for the CPU of the host.
# Windows, macOS, the BSDs and WebAssembly need zig.
# If safecc is installed, it also checks the code for microcontrollers and WebAssembly.

cd "$(dirname "$0")/../.." || exit 1

CC=${1:-clang}
ZIG=${ZIG:-/opt/zig/bin/zig}
SAFECC=${SAFECC:-safecc}
TAG=-DHYDRO_TAGBYTES=${TAGBYTES-32}
WARN="-Wall -Wextra -Werror $TAG"
MOCKS=tests/platforms

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
failed=0

result() {
    if [ "$2" -eq 0 ]; then
        echo "ok      $1"
    else
        echo "FAILED  $1"
        sed 's/^/        /' "$tmp/log" | head -40
        failed=1
    fi
}

# compile <CPU flags for clang> <directory> <flags>
compile() {
    cpu=$1
    dir=$2
    shift 2
    if $CC --version | grep -q clang; then
        $CC $cpu -nostdlibinc -isystem $MOCKS/libc -isystem "$MOCKS/$dir" $WARN -O0 "$@" \
            -c hydrogen.c -o "$tmp/hydrogen.o" >"$tmp/log" 2>&1
    else
        $CC -U__unix__ -U__unix -Uunix -U__linux__ -U__linux -Ulinux -isystem "$MOCKS/$dir" \
            $WARN "$@" -fsyntax-only hydrogen.c >"$tmp/log" 2>&1
    fi
}

# safe <name> <CPU flags for clang> <directory> <flags>
safe() {
    command -v "$SAFECC" >/dev/null || return
    name=$1
    shift
    (
        CC="$SAFECC -fsyntax-only -fsafe-c-bounds=runtime -Wno-unused-command-line-argument"
        compile "$@"
    )
    result "$name, safecc" $?
}

# accepts <name> <CPU flags for clang> <directory> <flags>
accepts() {
    name=$1
    shift
    safe "$name" "$@" -DHYDRO_NO_PQ
    compile "$@"
    result "$name" $?
    compile "$@" -DHYDRO_NO_PQ
    result "$name, HYDRO_NO_PQ" $?
}

# rejects <name> <expected error> <CPU flags for clang> <directory> <flags>
rejects() {
    name=$1
    error=$2
    shift 2
    ! compile "$@" -DHYDRO_NO_PQ && grep -q "error.*$error" "$tmp/log"
    result "$name is rejected" $?
}

# hosted <name> <compiler> <flags>
hosted() {
    name=$1
    cc=$2
    shift 2
    for pq in '' -DHYDRO_NO_PQ; do
        $cc $WARN -O0 -std=c99 "$@" $pq -c hydrogen.c -o "$tmp/hydrogen.o" >"$tmp/log" 2>&1
        result "$name${pq:+, HYDRO_NO_PQ}" $?
    done
}

# runs <name> <compiler> <runner>
runs() {
    if ! command -v "$3" >/dev/null; then
        echo "skipped running on $1: no $3"
        return
    fi
    $2 $WARN -O2 -std=c99 -I. hydrogen.c $MOCKS/run.c -o "$tmp/run.exe" >"$tmp/log" 2>&1 &&
        "$3" "$tmp/run.exe" >>"$tmp/log" 2>&1
    result "$1, running" $?
}

m0plus='--target=thumbv6m-none-eabi -mcpu=cortex-m0plus'
m4='--target=thumbv7em-none-eabi -mcpu=cortex-m4'
m33='--target=thumbv8m.main-none-eabi -mcpu=cortex-m33'
rv32='--target=riscv32-none-elf -march=rv32imc -mabi=ilp32'
# clang can't reliably generate code for this one yet.
xtensa='--target=xtensa -fsyntax-only -Wno-unused-command-line-argument'
# At -O0, clang runs out of registers for this one.
avr='--target=avr'

accepts Zephyr "$m4" zephyr -std=c17 -D__ZEPHYR__=1

riot='-std=c11 -DRIOT_VERSION="2026.10"'
accepts RIOT "$m4" riot $riot -DMODULE_PERIPH_HWRNG=1
rejects 'RIOT without periph_hwrng' HYDRO_CUSTOM_RANDOM "$m4" riot $riot

accepts CHERIoT "$rv32" cheriot -std=gnu17 -D__CHERIOT__=20250812

accepts 'ChibiOS 21.11' "$m4" chibios -std=c99 -DCHIBIOS
accepts 'ChibiOS 20.3' "$m4" chibios -std=c99 -DCHIBIOS -DCHIBIOS_20_3
rejects 'ChibiOS without HAL_USE_TRNG' HYDRO_CUSTOM_RANDOM "$m4" chibios -DCHIBIOS -DHAL_USE_TRNG=0

accepts ESP32 "$xtensa" esp32 -std=gnu23 -DESP_PLATFORM
accepts ESP32-C3 "$rv32" esp32 -std=gnu17 -DESP_PLATFORM

accepts nRF52832 "$m4" nrf52 -std=c99 -DNRF52832_XXAA
accepts nRF52840 "$m4" nrf52 -std=c99 -DNRF52840_XXAA

pico='-std=gnu11 -DPICO_BUILD=1'
accepts RP2040 "$m0plus" rp2040 $pico -DLIB_PICO_RAND=1
accepts RP2350 "$m33" rp2040 $pico -DLIB_PICO_RAND=1
rejects 'RP2040 without pico_rand' pico_rand "$m0plus" rp2040 $pico

accepts STM32F407 "$m4" stm32 -std=gnu11 -DSTM32F4 -DSTM32F407xx
accepts STM32F410 "$m4" stm32 -std=gnu11 -DSTM32F4 -DSTM32F410Rx
accepts STM32L476 "$m4" stm32 -std=gnu11 -DSTM32L4 -DSTM32L476xx
rejects STM32F411 HYDRO_CUSTOM_RANDOM "$m4" stm32 -DSTM32F4 -DSTM32F411xE
accepts 'STM32F411, HYDRO_CUSTOM_RANDOM' "$m4" stm32 -DSTM32F4 -DSTM32F411xE \
    -DHYDRO_CUSTOM_RANDOM

# The post-quantum functions need objects that are larger than what an AVR can address.
atmega='-std=gnu11 -D__AVR__ -D__AVR_ATmega328P__ -DHYDRO_NO_PQ'
compile "$avr -mmcu=atmega328p" avr -O2 $atmega
result 'ATmega328P, HYDRO_NO_PQ' $?
safe ATmega328P "$avr -mmcu=atmega328p" avr $atmega
rejects ATtiny85 HYDRO_CUSTOM_RANDOM "$avr -mmcu=attiny85" avr -D__AVR__ -D__AVR_ATtiny85__

safe WebAssembly '--target=wasm32 -msimd128' libc -std=c99
command -v "$SAFECC" >/dev/null || echo "skipped the Safe C checks: no $SAFECC"

rejects 'An unknown platform' HYDRO_CUSTOM_RANDOM "$m4" libc

if [ "$(uname)" = Linux ]; then
    $CC $WARN -Wno-unused-function -O2 -std=c99 -I. $MOCKS/linux.c -o "$tmp/linux" >"$tmp/log" 2>&1 &&
        "$tmp/linux" >>"$tmp/log" 2>&1
    result 'Linux without getrandom()' $?
fi

if command -v "$ZIG" >/dev/null; then
    hosted Windows "$ZIG cc -target x86_64-windows-gnu"
    hosted macOS "$ZIG cc -target aarch64-macos"
    hosted 'macOS 10.11' "$ZIG cc -target x86_64-macos" -mmacosx-version-min=10.11
    hosted FreeBSD "$ZIG cc -target x86_64-freebsd"
    hosted OpenBSD "$ZIG cc -target x86_64-openbsd"
    hosted NetBSD "$ZIG cc -target x86_64-netbsd"
    hosted Linux "$ZIG cc -target x86_64-linux-musl"
    WINEDEBUG=-all
    export WINEDEBUG
    runs Windows "$ZIG cc -target x86_64-windows-gnu" wine

    wasm="$ZIG cc -target wasm32-freestanding -fhosted -isystem tests/wasm/minilibc/include"
    hosted WebAssembly "$wasm"
    # The lock needs pthread.h, and wasm-minilibc doesn't have it.
    ! $wasm $TAG -D_REENTRANT -c hydrogen.c -o "$tmp/hydrogen.o" >"$tmp/log" 2>&1 && grep -q "'pthread.h' file not found" "$tmp/log"
    result 'WebAssembly with threads has a lock' $?
    runs WebAssembly "$wasm tests/wasm/wasi.c tests/wasm/minilibc/src/libc.c" wasmtime
else
    echo "skipped Windows, macOS, the BSDs, Linux and WebAssembly: no zig"
fi

exit $failed
