#include "mutation.h"

#include "PQClean/common/randombytes.h"

#include <string.h>

typedef int (*mutation_function)(uint8_t *ciphertext, size_t length);

typedef struct {
    const char *name;
    mutation_function apply;
} mutation_strategy;

static int flip_first_bit(uint8_t *ciphertext, size_t length) {
    /* MSB-first: flip byte 0's high bit. */
    if (length == 0) {
        return 0;
    }
    ciphertext[0] ^= 0x80;
    return 1;
}

static int flip_last_bit(uint8_t *ciphertext, size_t length) {
    /* Flip the low bit of the final ciphertext byte. */
    if (length == 0) {
        return 0;
    }
    ciphertext[length - 1] ^= 0x01;
    return 1;
}

static int flip_random_bits(uint8_t *ciphertext, size_t length) {
    /* Generate a non-empty random mask, then XOR it into the ciphertext. */
    int has_set_bit;

    do {
        if (randombytes(ciphertext, length) != 0) {
            return 0;
        }
        has_set_bit = 0;
        for (size_t i = 0; i < length; ++i) {
            has_set_bit |= ciphertext[i] != 0;
        }
    } while (!has_set_bit);

    return 1;
}

static const mutation_strategy MUTATION_STRATEGIES[] = {
    {"first-bit", flip_first_bit},
    {"last-bit", flip_last_bit},
    {"random-bits", flip_random_bits},
};

static const mutation_strategy *find_strategy(const char *method) {
    if (method == NULL) {
        return NULL;
    }

    for (size_t i = 0;
            i < sizeof(MUTATION_STRATEGIES) / sizeof(MUTATION_STRATEGIES[0]);
            ++i) {
        if (strcmp(method, MUTATION_STRATEGIES[i].name) == 0) {
            return &MUTATION_STRATEGIES[i];
        }
    }
    return NULL;
}

int mutation_is_supported(const char *method) {
    return find_strategy(method) != NULL;
}

int mutate_ciphertext(
    uint8_t *output,
    const uint8_t *ciphertext,
    size_t length,
    const char *method) {
    const mutation_strategy *strategy = find_strategy(method);

    if (output == NULL || ciphertext == NULL || length == 0 ||
            strategy == NULL) {
        return 0;
    }

    memcpy(output, ciphertext, length);
    if (strategy->apply == flip_random_bits) {
        if (!strategy->apply(output, length)) {
            return 0;
        }
        for (size_t i = 0; i < length; ++i) {
            output[i] ^= ciphertext[i];
        }
        return 1;
    }

    return strategy->apply(output, length);
}
