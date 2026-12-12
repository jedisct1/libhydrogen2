#!/bin/sh
# Runs a test on another CPU, with zig and the user mode of qemu.
# Usage: [TAGBYTES=n] tests/qemu.sh TEST-CPU OUTPUT_DIR

test=${1%%-*}
cpu=${1#*-}
program=$2/qemu-$1
case $cpu in
aarch64) target=aarch64-linux-musl qemu=qemu-aarch64 ;;
aarch64-sha3) target="aarch64-linux-musl -mcpu=apple_m1" qemu="qemu-aarch64 -cpu max" ;;
arm) target=arm-linux-musleabihf qemu=qemu-arm ;;
x86) target=x86-linux-musl qemu=qemu-i386 ;;
mips) target=mips-linux-musleabi qemu=qemu-mips ;;
s390x) target=s390x-linux-musl qemu=qemu-s390x ;;
esac
case $test in
vectors) library="hydrogen.c -DHYDRO_TEST_HOOKS -DHYDRO_NO_PLATFORM_TRNG" ;;
api) library="hydrogen.c -DHYDRO_TEST_HOOKS -DHYDRO_NO_PLATFORM_TRNG -DHYDRO_DEBUG_MISUSE" ;;
*) library= ;; # it includes hydrogen.c
esac

${ZIG:-zig} cc -target $target -std=gnu99 -O2 -fno-sanitize=undefined -Wno-unused-function -DHYDRO_TAGBYTES=${TAGBYTES-32} -I. \
    $library "tests/test_$test.c" -o "$program" && $qemu "$program"
