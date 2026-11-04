#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(COND)                                                     \
    do {                                                                \
        if (!(COND)) {                                                  \
            failures++;                                                 \
            printf("%s:%d: failed: %s\n", __FILE__, __LINE__, #COND);   \
        }                                                               \
    } while (0)

#define CHECK_AT(COND, INDEX)                                                             \
    do {                                                                                  \
        if (!(COND)) {                                                                    \
            failures++;                                                                   \
            printf("%s:%d: failed at %ld: %s\n", __FILE__, __LINE__, (long) (INDEX), #COND); \
        }                                                                                 \
    } while (0)

static int
report(const char *name)
{
    if (failures == 0) {
        printf("%s: all good\n", name);
        return 0;
    }
    printf("%s: %d failed\n", name, failures);

    return 1;
}
