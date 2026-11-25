#include "correctness.h"
#include "kem_config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define N_BATCHES 100U
#define CIPHERTEXTS_PER_BATCH 100U

static int secrets_equal(
    const uint8_t *left,
    const uint8_t *right,
    size_t length) {
    uint8_t difference = 0;

    for (size_t i = 0; i < length; ++i) {
        difference |= left[i] ^ right[i];
    }

    return difference == 0;
}

int verify_correctness(void) {
    uint8_t public_key[KEM_CRYPTO_PUBLICKEYBYTES];
    uint8_t secret_key[KEM_CRYPTO_SECRETKEYBYTES];
    uint8_t accepted_secret[KEM_CRYPTO_BYTES];
    uint8_t rejected_secret[KEM_CRYPTO_BYTES];
    const size_t secrets_size =
        (size_t)CIPHERTEXTS_PER_BATCH * KEM_CRYPTO_BYTES;
    const size_t ciphertexts_size =
        (size_t)CIPHERTEXTS_PER_BATCH *
        KEM_CRYPTO_CIPHERTEXTBYTES;
    uint8_t *secrets = malloc(secrets_size);
    uint8_t *valid_ciphertexts = malloc(ciphertexts_size);
    uint8_t *invalid_ciphertexts = malloc(ciphertexts_size);
    size_t accepted_secret_mismatches = 0;
    size_t rejected_secret_matches = 0;
    int status = EXIT_FAILURE;

    if (secrets == NULL || valid_ciphertexts == NULL ||
            invalid_ciphertexts == NULL) {
        fprintf(stderr, "Failed to allocate correctness-test buffers.\n");
        goto cleanup;
    }

    for (size_t batch = 0; batch < N_BATCHES; ++batch) {
        if (KEM_KEYPAIR(public_key, secret_key) != 0) {
            fprintf(stderr, "PQClean keypair generation failed in batch %zu.\n",
                    batch + 1);
            goto cleanup;
        }

        for (size_t i = 0; i < CIPHERTEXTS_PER_BATCH; ++i) {
            uint8_t *original_secret =
                secrets + i * KEM_CRYPTO_BYTES;
            uint8_t *valid_ciphertext =
                valid_ciphertexts +
                i * KEM_CRYPTO_CIPHERTEXTBYTES;
            uint8_t *invalid_ciphertext =
                invalid_ciphertexts +
                i * KEM_CRYPTO_CIPHERTEXTBYTES;

            if (KEM_ENCAPSULATE(valid_ciphertext, original_secret, public_key) != 0) {
                fprintf(stderr,
                        "PQClean encapsulation failed in batch %zu, ciphertext %zu.\n",
                        batch + 1, i + 1);
                goto cleanup;
            }

            for (size_t byte = 0;
                    byte < KEM_CRYPTO_CIPHERTEXTBYTES;
                    ++byte) {
                invalid_ciphertext[byte] = valid_ciphertext[byte];
            }
            invalid_ciphertext[0] ^= 0x01;
        }

        for (size_t i = 0; i < CIPHERTEXTS_PER_BATCH; ++i) {
            const uint8_t *original_secret =
                secrets + i * KEM_CRYPTO_BYTES;
            const uint8_t *valid_ciphertext =
                valid_ciphertexts +
                i * KEM_CRYPTO_CIPHERTEXTBYTES;
            const uint8_t *invalid_ciphertext =
                invalid_ciphertexts +
                i * KEM_CRYPTO_CIPHERTEXTBYTES;

            if (KEM_DECAPSULATE(accepted_secret, valid_ciphertext, secret_key) != 0) {
                fprintf(stderr,
                        "PQClean valid decapsulation failed in batch %zu, ciphertext %zu.\n",
                        batch + 1, i + 1);
                goto cleanup;
            }
            if (KEM_DECAPSULATE(rejected_secret, invalid_ciphertext, secret_key) != 0) {
                fprintf(stderr,
                        "PQClean invalid decapsulation failed in batch %zu, ciphertext %zu.\n",
                        batch + 1, i + 1);
                goto cleanup;
            }

            if (!secrets_equal(original_secret, accepted_secret,
                               KEM_CRYPTO_BYTES)) {
                ++accepted_secret_mismatches;
            }
            if (secrets_equal(original_secret, rejected_secret,
                              KEM_CRYPTO_BYTES)) {
                ++rejected_secret_matches;
            }
        }
    }

    if (accepted_secret_mismatches != 0 || rejected_secret_matches != 0) {
        fprintf(stderr,
                "Correctness verification failed: %zu valid-secret mismatches, "
                "%zu invalid-secret matches.\n",
                accepted_secret_mismatches, rejected_secret_matches);
        goto cleanup;
    }

    printf("Correctness verified across %u batches of %u ciphertexts.\n",
           N_BATCHES, CIPHERTEXTS_PER_BATCH);
    status = EXIT_SUCCESS;

cleanup:
    free(secrets);
    free(valid_ciphertexts);
    free(invalid_ciphertexts);
    return status;
}
