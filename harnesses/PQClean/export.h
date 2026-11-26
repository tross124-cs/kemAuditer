#ifndef EXPORT_H
#define EXPORT_H

#include <stddef.h>

/* Export raw valid/invalid timing arrays to a metadata-bearing JSON file. */
int export_results(
    const double *valid,
    const double *invalid,
    size_t n,
    size_t b,
    const char *mutation);

#endif
