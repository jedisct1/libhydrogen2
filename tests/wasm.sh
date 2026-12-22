#!/bin/sh
# Compares what test_wasm.c computes here and in a WebAssembly runtime.
# Usage: tests/wasm.sh BUILD_DIR

run() {
    wasmtime run --invoke run "$1" "$2" 2>/dev/null
}

native=`"$1/test_wasm"`
scalar=`run "$1/scalar.wasm" 1`
simd=`run "$1/simd.wasm" 2`

echo "native $native, scalar $scalar, simd128 $simd"
[ -n "$native" ] && [ "$native" = "$scalar" ] && [ "$native" = "$simd" ]
