#include "randombytes.h"

#include "kem_config.h"

#include <stdio.h>

/* Fill a caller-owned buffer with bytes from wolfSSL's cryptographic RNG. */
int randombytes(uint8_t *output, size_t length) {
    WC_RNG rng = {0};
    int rng_initialized = 0;
    int success = 0;

    if (output == NULL || length == 0 || length > UINT32_MAX) {
        fprintf(stderr, "Invalid random-byte buffer or length.\n");
        return -1;
    }

    if (wc_InitRng(&rng) != 0) {
        fprintf(stderr, "Failed to initialize the wolfSSL random generator.\n");
        goto cleanup;
    }
    rng_initialized = 1;

    if (wc_RNG_GenerateBlock(&rng, output, (word32)length) != 0) {
        fprintf(stderr, "wolfSSL failed to generate random bytes.\n");
        goto cleanup;
    }
    success = 1;

cleanup:
    if (rng_initialized && wc_FreeRng(&rng) != 0) {
        fprintf(stderr, "Failed to free the wolfSSL random generator.\n");
        success = 0;
    }
    return success ? 0 : -1;
}