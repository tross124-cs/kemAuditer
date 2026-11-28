#ifndef KEMAUDITER_WOLFSSL_RANDOMBYTES_H
#define KEMAUDITER_WOLFSSL_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

int randombytes(uint8_t *output, size_t length);

#endif