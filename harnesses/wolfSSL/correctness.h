#ifndef KEMAUDITER_WOLFSSL_CORRECTNESS_H
#define KEMAUDITER_WOLFSSL_CORRECTNESS_H

#include <stddef.h>

int verify_correctness(
    const char *mutation,
    size_t batches,
    size_t batch_size);

#endif