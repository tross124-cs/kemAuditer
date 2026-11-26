#ifndef KEMAUDITER_EXPORT_H
#define KEMAUDITER_EXPORT_H

#include <stddef.h>

/* Export raw valid/invalid timing arrays to a metadata-bearing JSON file. */
int export_results(
    const double *valid,
    const double *invalid,
    size_t batches,
    size_t batch_size,
    const char *mutation);

#endif
