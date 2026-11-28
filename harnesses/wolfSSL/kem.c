#include "kem.h"

#include <stdio.h>

/* Report a wolfSSL operation and its error code, then return failure. */
static int report_wolfssl_error(const char *operation, int error) {
    fprintf(stderr, "wolfSSL %s failed (error %d).\n", operation, error);
    return 0;
}

/* Initialize a key object for the configured ML-KEM parameter set. */
int kem_key_init(MlKemKey *key) {
    int result;

    if (key == NULL) {
        return report_wolfssl_error("ML-KEM key initialization", BAD_FUNC_ARG);
    }

    result = wc_MlKemKey_Init(key, KEM_WOLFSSL_TYPE, NULL, INVALID_DEVID);
    if (result != 0) {
        return report_wolfssl_error("ML-KEM key initialization", result);
    }
    return 1;
}

/* Generate the public and private components of an ML-KEM keypair. */
int kem_key_generate(MlKemKey *key, WC_RNG *rng) {
    int result;

    if (key == NULL || rng == NULL) {
        return report_wolfssl_error("ML-KEM key generation", BAD_FUNC_ARG);
    }

    result = wc_MlKemKey_MakeKey(key, rng);
    if (result != 0) {
        return report_wolfssl_error("ML-KEM key generation", result);
    }
    return 1;
}

/* Release resources held by an initialized key object. */
int kem_key_free(MlKemKey *key) {
    int result;

    if (key == NULL) {
        return report_wolfssl_error("ML-KEM key cleanup", BAD_FUNC_ARG);
    }

    result = wc_MlKemKey_Free(key);
    if (result != 0) {
        return report_wolfssl_error("ML-KEM key cleanup", result);
    }
    return 1;
}

/* Encapsulate a shared secret into caller-owned output buffers. */
int kem_encapsulate(
    MlKemKey *key,
    uint8_t *ciphertext,
    uint8_t *shared_secret,
    WC_RNG *rng) {
    int result;

    if (key == NULL || ciphertext == NULL || shared_secret == NULL ||
            rng == NULL) {
        return report_wolfssl_error("ML-KEM encapsulation", BAD_FUNC_ARG);
    }

    result = wc_MlKemKey_Encapsulate(key, ciphertext, shared_secret, rng);
    if (result != 0) {
        return report_wolfssl_error("ML-KEM encapsulation", result);
    }
    return 1;
}

/* Decapsulate one ciphertext into a caller-owned shared-secret buffer. */
int kem_decapsulate(
    MlKemKey *key,
    uint8_t *shared_secret,
    const uint8_t *ciphertext) {
    int result;

    if (key == NULL || shared_secret == NULL || ciphertext == NULL) {
        return report_wolfssl_error("ML-KEM decapsulation", BAD_FUNC_ARG);
    }

    result = wc_MlKemKey_Decapsulate(
        key,
        shared_secret,
        ciphertext,
        (word32)KEM_CRYPTO_CIPHERTEXTBYTES);
    if (result != 0) {
        return report_wolfssl_error("ML-KEM decapsulation", result);
    }
    return 1;
}