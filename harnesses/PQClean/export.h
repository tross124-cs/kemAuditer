#ifndef EXPORT_H
#define EXPORT_H

#include <stddef.h>

int export_results(
    const double *valid,
    const double *invalid,
    size_t n,
    size_t b,
    const char *mutation);

#endif
