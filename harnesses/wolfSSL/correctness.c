#include "correctness.h"

#include "kem.h"
#include "mutation.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Compare every byte of the shared secrets before returning a result. */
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

/* Generate one keypair and verify each valid/invalid ciphertext pair. */
static int verify_batch(
    WC_RNG *rng,
    const char *mutation,
    size_t batch_number,
    size_t batch_size,
    uint8_t *secrets,
    uint8_t *valid_ciphertexts,
    uint8_t *invalid_ciphertexts,
    size_t *accepted_secret_mismatches,
    size_t *rejected_secret_matches) {
    MlKemKey key = {0};
    uint8_t accepted_secret[KEM_CRYPTO_BYTES];
    uint8_t rejected_secret[KEM_CRYPTO_BYTES];
    int key_initialized = 0;
    int success = 0;

    if (!kem_key_init(&key)) {
        fprintf(stderr,
                "wolfSSL ML-KEM key initialization failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }
    key_initialized = 1;

    if (!kem_key_generate(&key, rng)) {
        fprintf(stderr,
                "wolfSSL ML-KEM key generation failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }

    for (size_t i = 0; i < batch_size; ++i) {
        uint8_t *original_secret = secrets + i * KEM_CRYPTO_BYTES;
        uint8_t *valid_ciphertext =
            valid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        uint8_t *invalid_ciphertext =
            invalid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;

        if (!kem_encapsulate(
                &key, valid_ciphertext, original_secret, rng)) {
            fprintf(stderr,
                    "wolfSSL ML-KEM encapsulation failed in batch %zu, "
                    "ciphertext %zu.\n",
                    batch_number, i + 1);
            goto cleanup;
        }

        if (!mutate_ciphertext(
                invalid_ciphertext,
                valid_ciphertext,
                KEM_CRYPTO_CIPHERTEXTBYTES,
                mutation)) {
            fprintf(stderr, "Failed to apply mutation method %s.\n", mutation);
            goto cleanup;
        }
    }

    for (size_t i = 0; i < batch_size; ++i) {
        const uint8_t *original_secret = secrets + i * KEM_CRYPTO_BYTES;
        const uint8_t *valid_ciphertext =
            valid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        const uint8_t *invalid_ciphertext =
            invalid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;

        if (!kem_decapsulate(
                &key, accepted_secret, valid_ciphertext)) {
            fprintf(stderr,
                    "wolfSSL ML-KEM valid decapsulation failed in batch %zu, "
                    "ciphertext %zu.\n",
                    batch_number, i + 1);
            goto cleanup;
        }
        if (!kem_decapsulate(
                &key, rejected_secret, invalid_ciphertext)) {
            fprintf(stderr,
                    "wolfSSL ML-KEM invalid decapsulation failed in batch "
                    "%zu, ciphertext %zu.\n",
                    batch_number, i + 1);
            goto cleanup;
        }

        if (!secrets_equal(
                original_secret, accepted_secret, KEM_CRYPTO_BYTES)) {
            ++*accepted_secret_mismatches;
        }
        if (secrets_equal(
                original_secret, rejected_secret, KEM_CRYPTO_BYTES)) {
            ++*rejected_secret_matches;
        }
    }

    success = 1;

cleanup:
    if (key_initialized && !kem_key_free(&key)) {
        fprintf(stderr, "Failed to free the wolfSSL ML-KEM batch key.\n");
        success = 0;
    }
    return success;
}

/* Verify valid-secret recovery and implicit rejection over all batches. */
int verify_correctness(
    const char *mutation,
    size_t batches,
    size_t batch_size) {
    WC_RNG rng = {0};
    uint8_t *secrets = NULL;
    uint8_t *valid_ciphertexts = NULL;
    uint8_t *invalid_ciphertexts = NULL;
    size_t secrets_size;
    size_t ciphertexts_size;
    size_t accepted_secret_mismatches = 0;
    size_t rejected_secret_matches = 0;
    int rng_initialized = 0;
    int status = EXIT_FAILURE;

    if (batches == 0 || batch_size == 0 ||
            batches > SIZE_MAX / batch_size ||
            batch_size > SIZE_MAX / KEM_CRYPTO_BYTES ||
            batch_size > SIZE_MAX / KEM_CRYPTO_CIPHERTEXTBYTES) {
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

    if (wc_InitRng(&rng) != 0) {
        fprintf(stderr, "Failed to initialize the wolfSSL random generator.\n");
        goto cleanup;
    }
    rng_initialized = 1;

    const char *debug_setting = getenv("KEMAUDITER_DEBUG");
    for (size_t batch = 0; batch < batches; ++batch) {
        if (debug_setting != NULL && debug_setting[0] == '1') {
            printf("Correctness batch %zu/%zu\n", batch + 1, batches);
            fflush(stdout);
        }

        if (!verify_batch(
                &rng,
                mutation,
                batch + 1,
                batch_size,
                secrets,
                valid_ciphertexts,
                invalid_ciphertexts,
                &accepted_secret_mismatches,
                &rejected_secret_matches)) {
            goto cleanup;
        }
    }

    if (accepted_secret_mismatches != 0 || rejected_secret_matches != 0) {
        fprintf(stderr,
                "Correctness verification failed: %zu valid-secret "
                "mismatches, %zu invalid-secret matches.\n",
                accepted_secret_mismatches,
                rejected_secret_matches);
        goto cleanup;
    }

    printf("Correctness verified across %zu batches of %zu ciphertexts.\n",
           batches, batch_size);
    status = EXIT_SUCCESS;

cleanup:
    if (rng_initialized && wc_FreeRng(&rng) != 0) {
        fprintf(stderr, "Failed to free the wolfSSL random generator.\n");
        status = EXIT_FAILURE;
    }
    free(secrets);
    free(valid_ciphertexts);
    free(invalid_ciphertexts);
    return status;
}