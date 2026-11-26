#ifndef KEMAUDITER_AWS_LC_KEM_H
#define KEMAUDITER_AWS_LC_KEM_H

#include "kem_config.h"

#include <stdint.h>

/* Generate an ML-KEM keypair for the compile-time parameter set. */
EVP_PKEY *kem_generate_keypair(void);

/* Create an operation context bound to the supplied ML-KEM key. */
EVP_PKEY_CTX *kem_create_operation_context(EVP_PKEY *key);

/* Encapsulate a shared secret and write its ciphertext and secret outputs. */
int kem_encapsulate(
    EVP_PKEY_CTX *context,
    uint8_t *ciphertext,
    uint8_t *shared_secret);

/* Decapsulate one ciphertext into a shared-secret output buffer. */
int kem_decapsulate(
    EVP_PKEY_CTX *context,
    uint8_t *shared_secret,
    const uint8_t *ciphertext);

#endif
