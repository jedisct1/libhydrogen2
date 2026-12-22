/* What wasm-minilibc leaves to the application, for WASI. */

#include <stdlib.h>

__attribute__((import_module("wasi_snapshot_preview1"), import_name("random_get"))) int
wasi_random_get(void *buf, size_t size);

int main(void);

void
arc4random_buf(void *buf, size_t size)
{
    if (wasi_random_get(buf, size) != 0) {
        abort();
    }
}

void
_start(void)
{
    if (main() != 0) {
        abort();
    }
}
