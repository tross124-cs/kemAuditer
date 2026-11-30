#include "correctness.h"
#include "kem_config.h"
#include "mutation.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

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

/* Verify valid-secret recovery and implicit rejection for every ciphertext. */
int verify_correctness(
    const char *mutation,
    size_t batches,
    size_t batch_size) {
    uint8_t public_key[KEM_CRYPTO_PUBLICKEYBYTES];
    uint8_t secret_key[KEM_CRYPTO_SECRETKEYBYTES];
    uint8_t accepted_secret[KEM_CRYPTO_BYTES];
    uint8_t rejected_secret[KEM_CRYPTO_BYTES];
    uint8_t *secrets = NULL;
    uint8_t *valid_ciphertexts = NULL;
    uint8_t *invalid_ciphertexts = NULL;
    size_t secrets_size;
    size_t ciphertexts_size;
    size_t accepted_secret_mismatches = 0;
    size_t rejected_secret_matches = 0;
    int status = EXIT_FAILURE;

    if (batches == 0 || batch_size == 0 ||
            batch_size > SIZE_MAX / KEM_CRYPTO_BYTES ||
            batch_size > SIZE_MAX / KEM_CRYPTO_CIPHERTEXTBYTES ||
            batches > SIZE_MAX / batch_size) {
        fprintf(stderr, "Correctness workload is out of range.\n");
        return EXIT_FAILURE;
    }

    secrets_size = batch_size * KEM_CRYPTO_BYTES;
    ciphertexts_size = batch_size * KEM_CRYPTO_CIPHERTEXTBYTES;
    secrets = malloc(secrets_size);
    valid_ciphertexts = malloc(ciphertexts_size);
    invalid_ciphertexts = malloc(ciphertexts_size);

    if (secrets == NULL || valid_ciphertexts == NULL ||
            invalid_ciphertexts == NULL) {
        fprintf(stderr, "Failed to allocate correctness-test buffers.\n");
        goto cleanup;
    }

    const char *debug_setting = getenv("KEMAUDITER_DEBUG");
    for (size_t batch = 0; batch < batches; ++batch) {
        if (debug_setting != NULL && debug_setting[0] == '1') {
            printf("Correctness batch %zu/%zu\n", batch + 1, batches);
            fflush(stdout);
        }

        if (KEM_KEYPAIR(public_key, secret_key) != 0) {
            fprintf(stderr,
                    "mlkem-native keypair generation failed in batch %zu.\n",
                    batch + 1);
            goto cleanup;
        }

        for (size_t i = 0; i < batch_size; ++i) {
            uint8_t *original_secret = secrets + i * KEM_CRYPTO_BYTES;
            uint8_t *valid_ciphertext =
                valid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
            uint8_t *invalid_ciphertext =
                invalid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;

            if (KEM_ENCAPSULATE(
                    valid_ciphertext,
                    original_secret,
                    public_key) != 0) {
                fprintf(stderr,
                        "mlkem-native encapsulation failed in batch %zu, "
                        "ciphertext %zu.\n",
                        batch + 1, i + 1);
                goto cleanup;
            }

            if (!mutate_ciphertext(
                    invalid_ciphertext,
                    valid_ciphertext,
                    KEM_CRYPTO_CIPHERTEXTBYTES,
                    mutation)) {
                fprintf(stderr,
                        "Failed to apply mutation method %s.\n", mutation);
                goto cleanup;
            }
        }

        for (size_t i = 0; i < batch_size; ++i) {
            const uint8_t *original_secret =
                secrets + i * KEM_CRYPTO_BYTES;
            const uint8_t *valid_ciphertext =
                valid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
            const uint8_t *invalid_ciphertext =
                invalid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;

            if (KEM_DECAPSULATE(
                    accepted_secret,
                    valid_ciphertext,
                    secret_key) != 0) {
                fprintf(stderr,
                        "mlkem-native valid decapsulation failed in batch "
                        "%zu, ciphertext %zu.\n",
                        batch + 1, i + 1);
                goto cleanup;
            }
            if (KEM_DECAPSULATE(
                    rejected_secret,
                    invalid_ciphertext,
                    secret_key) != 0) {
                fprintf(stderr,
                        "mlkem-native invalid decapsulation failed in batch "
                        "%zu, ciphertext %zu.\n",
                        batch + 1, i + 1);
                goto cleanup;
            }

            if (!secrets_equal(
                    original_secret, accepted_secret, KEM_CRYPTO_BYTES)) {
                ++accepted_secret_mismatches;
            }
            if (secrets_equal(
                    original_secret, rejected_secret, KEM_CRYPTO_BYTES)) {
                ++rejected_secret_matches;
            }
        }
    }

    if (accepted_secret_mismatches != 0 || rejected_secret_matches != 0) {
        fprintf(stderr,
                "Correctness verification failed: %zu valid-secret "
                "mismatches, %zu invalid-secret matches.\n",
                accepted_secret_mismatches, rejected_secret_matches);
        goto cleanup;
    }

    printf("Correctness verified across %zu batches of %zu ciphertexts.\n",
           batches, batch_size);
    status = EXIT_SUCCESS;

cleanup:
    free(secrets);
    free(valid_ciphertexts);
    free(invalid_ciphertexts);
    return status;
}
