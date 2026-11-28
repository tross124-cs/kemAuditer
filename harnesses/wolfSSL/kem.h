#ifndef KEMAUDITER_WOLFSSL_KEM_H
#define KEMAUDITER_WOLFSSL_KEM_H

#include "kem_config.h"

#include <stdint.h>

/* Initialize a key object for the configured ML-KEM parameter set. */
int kem_key_init(MlKemKey *key);

/* Generate the public and private components of an ML-KEM keypair. */
int kem_key_generate(MlKemKey *key, WC_RNG *rng);

/* Release resources held by an initialized key object. */
int kem_key_free(MlKemKey *key);

/* Encapsulate a shared secret into caller-owned output buffers. */
int kem_encapsulate(
    MlKemKey *key,
    uint8_t *ciphertext,
    uint8_t *shared_secret,
    WC_RNG *rng);

/* Decapsulate one ciphertext into a caller-owned shared-secret buffer. */
int kem_decapsulate(
    MlKemKey *key,
    uint8_t *shared_secret,
    const uint8_t *ciphertext);

#endif