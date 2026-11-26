#include "randombytes.h"

#include <openssl/rand.h>

#include <limits.h>

/* Fill a caller-owned buffer with bytes from AWS-LC's system-backed RNG. */
int randombytes(uint8_t *output, size_t length) {
    if (output == NULL || length == 0 || length > INT_MAX) {
        return -1;
    }
    return RAND_bytes(output, (int)length) == 1 ? 0 : -1;
}
