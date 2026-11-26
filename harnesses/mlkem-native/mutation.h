#ifndef KEMAUDITER_MUTATION_H
#define KEMAUDITER_MUTATION_H

#include <stddef.h>
#include <stdint.h>

/* Mutation methods alter a valid ciphertext to test implicit rejection. */
int mutation_is_supported(const char *method);
int mutate_ciphertext(
    uint8_t *output,
    const uint8_t *ciphertext,
    size_t length,
    const char *method);

#endif
