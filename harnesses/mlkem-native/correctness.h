#ifndef KEMAUDITER_CORRECTNESS_H
#define KEMAUDITER_CORRECTNESS_H

#include <stddef.h>

/* Validate decapsulation of valid ciphertexts and rejection of mutated ones. */
int verify_correctness(
    const char *mutation,
    size_t batches,
    size_t batch_size);

#endif
