#ifndef KEMAUDITER_WOLFSSL_MUTATION_H
#define KEMAUDITER_WOLFSSL_MUTATION_H

#include <stddef.h>
#include <stdint.h>

int mutation_is_supported(const char *method);
int mutate_ciphertext(
    uint8_t *output,
    const uint8_t *ciphertext,
    size_t length,
    const char *method);

#endif