#!/bin/sh
# Checks that secrets don't change what is executed on CPUs without conditional moves, where compilers like to use branches.
# qemu logs the address of every block of code, and that has to be the same for all the seeds.
#
# Usage: [TAGBYTES=n] tests/branches.sh CPU OUTPUT_DIR

cpu=$1
dir=$2
nothing=$(md5sum < /dev/null)

# A busy computer can interrupt qemu, that logs the same block twice. So a difference is only real if it stays.
# same_traces QEMU PROGRAM OPERATION
same_traces() {
    for attempt in 1 2 3; do
        rm -f "$2".[123]
        for seed in 1 2 3; do
            { "$1" -d exec,nochain -D /dev/stdout "$2" "$3" $seed || echo "/$seed failed"; } |
                cut -s -d/ -f2 | md5sum > "$2.$seed" &
        done
        wait
        cmp -s "$2.1" "$2.2" && cmp -s "$2.1" "$2.3" && [ "$(cat "$2.1")" != "$nothing" ] && return 0
    done
    return 1
}

case $cpu in
riscv32) target=riscv32-linux-musl qemu=qemu-riscv32 ;;
riscv64) target=riscv64-linux-musl qemu=qemu-riscv64 ;;
powerpc) target=powerpc-linux-musleabi qemu=qemu-ppc ;;
cortex-m0) target="thumb-freestanding-eabi -mcpu=cortex_m0 -DHYDRO_CUSTOM_ABORT" qemu=qemu-arm ;;
esac

for level in O2 Os; do
    program=$dir/$cpu-$level
    ${ZIG:-zig} cc -target $target -static -$level -g -std=gnu99 -fno-sanitize=undefined \
        -Wno-unused-function -DHYDRO_TAGBYTES=${TAGBYTES-32} -I. tests/test_branches.c -o "$program" || exit 1
    for operation in s u k i e; do
        $qemu "$program" $operation 1 || exit 1
        same_traces $qemu "$program" $operation || {
            echo "$cpu -$level: operation $operation has branches that depend on secrets"
            exit 1
        }
    done
done
