#ifndef KEMAUDITER_RANDOMBYTES_H
#define KEMAUDITER_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

/* Fill output with OS-provided cryptographic randomness. */
int randombytes(uint8_t *output, size_t length);

#endif
