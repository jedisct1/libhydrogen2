#define HYDRO_INTERNAL_RNG_AUTO_RESEED 1

#include <windows.h>

#define RtlGenRandom SystemFunction036
BOOLEAN NTAPI RtlGenRandom(PVOID RandomBuffer, ULONG RandomBufferLength);

#ifdef _MSC_VER
#    pragma comment(lib, "advapi32.lib")
#endif

__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    return RtlGenRandom(seed, 32) ? 0 : -1;
}
