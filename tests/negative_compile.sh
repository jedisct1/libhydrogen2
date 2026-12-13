#!/bin/sh
# Code that compilers have to reject: the wrong kind of secret key, a buffer that is too small, or a tag length that doesn't exist.
# Programs that call hydro_init() also must not link with a library built with another tag length.
# Usage: CC=COMPILER [TAGBYTES=n] tests/negative_compile.sh

cd "$(dirname "$0")/.." || exit 2
failures=0
len=${TAGBYTES-32}
tag=-DHYDRO_TAGBYTES=$len

# The error messages must not be translated.
LC_ALL=C
export LC_ALL

compile() {
    ${CC:-cc} ${1:--std=c99 -x c} $tag -Wall -Wextra -pedantic -Werror -I. -fsyntax-only - 2>&1
}

fail() {
    printf 'FAIL %s\n' "$1"
    failures=$((failures + 1))
}

# check_call TYPE_OF_SK OTHER_PARAMETERS CALL
check_call() {
    for type in hydro_kx_secret_key hydro_sign_secret_key uint8_t; do
        if output=$(printf '#include <hydrogen.h>\nint call(%s, const %s *sk) { return %s; }\n' \
            "$2" "$type" "$3" | compile); then
            [ "$type" = "$1" ]
        else
            [ "$type" != "$1" ] && echo "$output" | grep -E -q 'incompatible[ -]pointer'
        fi || fail "$3, with a $type: $output"
    done
}

check_call hydro_kx_secret_key 'hydro_kx_keypair *kp' 'hydro_kx_sk_to_keypair(kp, sk)'
check_call hydro_sign_secret_key 'hydro_sign_keypair *kp' 'hydro_sign_sk_to_keypair(kp, sk)'
check_call hydro_sign_secret_key 'uint8_t *csig, const char *ctx' \
    'hydro_sign_create(csig, "m", 1, ctx, sk)'
check_call hydro_sign_secret_key 'hydro_sign_state *state, uint8_t *csig' \
    'hydro_sign_final_create(state, csig, sk)'
check_call hydro_sign_secret_key 'hydro_sign_sk_expanded *exp_sk' 'hydro_sign_expand_sk(exp_sk, sk)'

# Only clang can check sizes. Everything in `small` has one byte less than it should.
if ${CC:-cc} --version | grep -q clang; then
    for language in '-std=c99 -x c' '-x c++'; do
        output=$(compile "$language" <<'END'
#include <hydrogen.h>
struct {
    char    ctx[HYDRO_CONTEXTBYTES - 1];
    uint8_t key[HYDRO_KEYBYTES - 1], c[4 + HYDRO_TAGBYTES - 1], more[HYDRO_KEYBYTES];
} small;
uint8_t key[HYDRO_KEYBYTES], keys[2][HYDRO_KEYBYTES];
int call(hydro_session *s)
{
    return hydro_session_init_key(s, "too long!", key) ||
           hydro_session_init_key(s, small.ctx, key) ||
           hydro_session_init_key(s, "8 chars!", small.key) ||
           hydro_session_encrypt(s, small.c, sizeof small.c, "text", 4, NULL, 0) ||
           hydro_session_encrypt(s, key, sizeof key + 1, "text", 4, NULL, 0) ||
           hydro_session_decrypt(s, small.c, sizeof key, key, sizeof key, NULL, 0) ||
           hydro_session_open_keyring(s, key, sizeof key, "8 chars!", keys[0], sizeof keys);
}
END
        )
        [ "$(echo "$output" | sed -n 's/.*error: //p')" = 'the context must have 8 characters
the context must have 8 characters
`key` needs HYDRO_KEYBYTES bytes
`c` needs mlen + HYDRO_TAGBYTES bytes
`c` needs c_maxlen bytes
`m` needs m_maxlen bytes
`keys` needs key_count * HYDRO_KEYBYTES bytes' ] || fail "sizes, with $language: $output"
    done
fi

# C allows a struct to be larger than what it contains.
compile <<'END' || fail 'the size of the secret keys'
#include <hydrogen.h>
typedef char kx[sizeof(hydro_kx_secret_key) == HYDRO_KX_SECRETKEYBYTES ? 1 : -1];
typedef char sign[sizeof(hydro_sign_secret_key) == HYDRO_SIGN_SECRETKEYBYTES ? 1 : -1];
END

# The length can be an expression: 8|4 is 12, which is refused, and 8+8 is 16.
output=$(tag='-DHYDRO_TAGBYTES=8|4' && echo '#include <hydrogen.h>' | compile) && fail 'HYDRO_TAGBYTES=8|4 compiled'
echo "$output" | grep -q 'HYDRO_TAGBYTES must be 8, 16, 24 or 32' || fail "HYDRO_TAGBYTES=8|4: $output"
output=$(tag=-DHYDRO_TAGBYTES=8+8 && compile <<'END'
#include <hydrogen.h>
typedef char tag[HYDRO_TAGBYTES / 8 == 2 && HYDRO_SUITE_ID == 0x03 ? 1 : -1];
END
) || fail "HYDRO_TAGBYTES=8+8: $output"

# A program that calls hydro_init() only links with a library built with the same tag length, however it's written.
dir=$(mktemp -d) || exit 2
trap 'rm -rf "$dir"' EXIT
printf '#include <hydrogen.h>\nint main(void) { return hydro_init(); }\n' > "$dir/main.c"
${CC:-cc} -I. $tag -c hydrogen.c -o "$dir/hydrogen.o" || exit 2
for other in 8 16 24 32 "$(printf '0x%x' "$len")" "${len}U"; do
    ${CC:-cc} -I. -DHYDRO_TAGBYTES=$other -c "$dir/main.c" -o "$dir/main.o" || exit 2
    same=$((${other%U} == len))
    if ${CC:-cc} "$dir/main.o" "$dir/hydrogen.o" -lpthread -o "$dir/main" 2> /dev/null; then
        [ "$same" = 1 ] || fail "a program with $other-byte tags linked"
    else
        [ "$same" = 0 ] || fail "a program with $other-byte tags did not link"
    fi
done

if [ "$failures" -gt 0 ]; then
    echo "negative_compile: $failures failed"
    exit 1
fi
echo "negative_compile: all good"
