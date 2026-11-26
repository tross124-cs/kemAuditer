#include "randombytes.h"

#include <limits.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <stdio.h>
#endif

int randombytes(uint8_t *output, size_t length) {
    /* Windows uses BCrypt; POSIX uses /dev/urandom. */
    if (length == 0) {
        return 0;
    }
    if (output == NULL) {
        return -1;
    }

#ifdef _WIN32
    while (length > 0) {
        const ULONG chunk =
            length > (size_t)ULONG_MAX ? ULONG_MAX : (ULONG)length;
        if (BCryptGenRandom(
                NULL,
                output,
                chunk,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return -1;
        }
        output += chunk;
        length -= chunk;
    }
#else
    {
        FILE *source = fopen("/dev/urandom", "rb");
        size_t offset = 0;

        if (source == NULL) {
            return -1;
        }
        while (offset < length) {
            const size_t count =
                fread(output + offset, 1, length - offset, source);
            if (count == 0) {
                fclose(source);
                return -1;
            }
            offset += count;
        }
        if (fclose(source) != 0) {
            return -1;
        }
    }
#endif

    return 0;
}
