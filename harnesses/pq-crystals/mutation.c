#include "mutation.h"

#include "kem_config.h"
#include "randombytes.h"

#include <string.h>

static int is_random_mutation(const char *method) {
    return method != NULL && strcmp(method, "random-bits") == 0;
}

int mutation_is_supported(const char *method) {
    return method != NULL &&
           (strcmp(method, "first-bit") == 0 ||
            strcmp(method, "last-bit") == 0 ||
            is_random_mutation(method));
}

int mutate_ciphertext(
    uint8_t *output,
    const uint8_t *ciphertext,
    size_t length,
    const char *method) {
    if (output == NULL || ciphertext == NULL || length == 0 ||
            !mutation_is_supported(method)) {
        return 0;
    }

    memcpy(output, ciphertext, length);
    if (strcmp(method, "first-bit") == 0) {
        output[0] ^= 0x80;
    } else if (strcmp(method, "last-bit") == 0) {
        output[length - 1] ^= 0x01;
    } else {
        int nonzero;
        do {
            randombytes(output, length);
            nonzero = 0;
            for (size_t i = 0; i < length; ++i) {
                nonzero |= output[i] != 0;
            }
        } while (!nonzero);
        for (size_t i = 0; i < length; ++i) {
            output[i] ^= ciphertext[i];
        }
    }
    return 1;
}
