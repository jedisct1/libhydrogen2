#define HYDRO_INTERNAL_BLOCKBYTES 128
#define HYDRO_INTERNAL_CHUNKBYTES 8192
#define HYDRO_INTERNAL_CVBYTES    64

#define HYDRO_INTERNAL_INNERLANES 9 /* Blocks don't overwrite these */

#include "keccak12/round.h"
#include "keccak12/scalar64.h"

#define HYDRO_INTERNAL_MAX_WAYS 1
