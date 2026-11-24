/* System headers hide some functions in C99 mode without this. */
#if !defined(HYDRO_STRICT_C99)
#    ifndef _DEFAULT_SOURCE
#        define _DEFAULT_SOURCE 1
#    endif
#    ifndef _DARWIN_C_SOURCE
#        define _DARWIN_C_SOURCE 1
#    endif
#endif

#include "hydrogen.h"

#if !HYDRO_INTERNAL_STRICT_C99 && defined(__STDC_HOSTED__) && (__STDC_HOSTED__ == 1)
#    define HYDRO_INTERNAL_HOSTED 1
#    include <stdlib.h>
#    include <string.h>
#else
#    define HYDRO_INTERNAL_HOSTED 0
#endif

#include "impl/common.h"
#include "impl/utils.h"
#include "impl/keccak12.h"
#include "impl/duplex.h"
#include "impl/flightdeck.h"
#include "impl/keyring.h"
#include "impl/session.h"
#include "impl/random.h"
#include "impl/replay.h"
#include "impl/pending.h"
#include "impl/secretbox.h"
#include "impl/hash.h"
#include "impl/kdf.h"
#include "impl/pwhash.h"
#ifndef HYDRO_NO_PQ
#    include "impl/pq_common.h"
#    include "impl/mlkem768.h"
#    include "impl/kem.h"
#    include "impl/kx.h"
#    include "impl/gf16.h"
#    include "impl/uov.h"
#    include "impl/sign.h"
#endif
