#ifndef KEMAUDITER_WOLFSSL_EXPORT_H
#define KEMAUDITER_WOLFSSL_EXPORT_H

#include <stddef.h>

int export_results(
    const double *valid,
    const double *invalid,
    size_t batches,
    size_t batch_size,
    const char *mutation);

#endif