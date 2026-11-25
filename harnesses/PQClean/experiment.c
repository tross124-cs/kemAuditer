#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "export.h"
#include "experiment.h"
#include "kem_config.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

#define N_BATCHES 100U
#define CIPHERTEXTS_PER_BATCH 100U

static volatile uint8_t result_sink;

#ifdef _WIN32
typedef LARGE_INTEGER timer_point;
static LARGE_INTEGER timer_frequency;

static int timer_initialize(void) {
    return QueryPerformanceFrequency(&timer_frequency) != 0;
}

static int timer_read(timer_point *point) {
    return QueryPerformanceCounter(point) != 0;
}

static double timer_elapsed_seconds(const timer_point *start, const timer_point *end) {
    return (double)(end->QuadPart - start->QuadPart) /
           (double)timer_frequency.QuadPart;
}
#else
typedef struct timespec timer_point;

static int timer_initialize(void) {
    return 1;
}

static int timer_read(timer_point *point) {
    return clock_gettime(CLOCK_MONOTONIC, point) == 0;
}

static double timer_elapsed_seconds(const timer_point *start, const timer_point *end) {
    return (double)(end->tv_sec - start->tv_sec) +
           (double)(end->tv_nsec - start->tv_nsec) / 1000000000.0;
}
#endif

static int warmup(uint8_t *public_key, uint8_t *secret_key) {
    uint8_t ciphertext[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    uint8_t decapsulated_secret[KEM_CRYPTO_BYTES];

    if (KEM_KEYPAIR(public_key, secret_key) != 0 ||
            KEM_ENCAPSULATE(ciphertext, encapsulated_secret, public_key) != 0 ||
            KEM_DECAPSULATE(decapsulated_secret, ciphertext, secret_key) != 0) {
        return 0;
    }

    result_sink ^= decapsulated_secret[0];
    ciphertext[0] ^= 0x01;
    if (KEM_DECAPSULATE(decapsulated_secret, ciphertext, secret_key) != 0) {
        return 0;
    }

    result_sink ^= decapsulated_secret[0];
    result_sink ^= encapsulated_secret[0];
    return 1;
}

static int measure_sample(
    const uint8_t *secret_key,
    const uint8_t *ciphertexts,
    uint8_t *decapsulated_secrets,
    double *nanoseconds_per_ciphertext) {
    timer_point start;
    timer_point end;

    if (!timer_read(&start)) {
        return 0;
    }

    for (size_t i = 0; i < CIPHERTEXTS_PER_BATCH; ++i) {
        const uint8_t *ciphertext =
            ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        uint8_t *decapsulated_secret =
            decapsulated_secrets + i * KEM_CRYPTO_BYTES;

        if (KEM_DECAPSULATE(decapsulated_secret, ciphertext, secret_key) != 0) {
            return 0;
        }
    }

    if (!timer_read(&end)) {
        return 0;
    }

    for (size_t i = 0; i < CIPHERTEXTS_PER_BATCH; ++i) {
        result_sink ^= decapsulated_secrets[i * KEM_CRYPTO_BYTES];
    }

    *nanoseconds_per_ciphertext =
        timer_elapsed_seconds(&start, &end) * 1000000000.0 / CIPHERTEXTS_PER_BATCH;
    return 1;
}

int run(void) {
    uint8_t public_key[KEM_CRYPTO_PUBLICKEYBYTES];
    uint8_t secret_key[KEM_CRYPTO_SECRETKEYBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    uint8_t *valid_ciphertexts = NULL;
    uint8_t *invalid_ciphertexts = NULL;
    uint8_t *decapsulated_secrets = NULL;
    double *valid_results = NULL;
    double *invalid_results = NULL;
    int status = EXIT_FAILURE;

    if (!timer_initialize()) {
        fprintf(stderr, "Failed to initialize the high-resolution timer.\n");
        return status;
    }

    valid_ciphertexts = malloc(
        CIPHERTEXTS_PER_BATCH * KEM_CRYPTO_CIPHERTEXTBYTES);
    invalid_ciphertexts = malloc(
        CIPHERTEXTS_PER_BATCH * KEM_CRYPTO_CIPHERTEXTBYTES);
    decapsulated_secrets = malloc(
        CIPHERTEXTS_PER_BATCH * KEM_CRYPTO_BYTES);
    valid_results = malloc(N_BATCHES * sizeof(*valid_results));
    invalid_results = malloc(N_BATCHES * sizeof(*invalid_results));

    if (valid_ciphertexts == NULL || invalid_ciphertexts == NULL ||
            decapsulated_secrets == NULL || valid_results == NULL ||
            invalid_results == NULL) {
        fprintf(stderr, "Failed to allocate experiment buffers.\n");
        goto cleanup;
    }

    srand((unsigned int)time(NULL));

    if (!warmup(public_key, secret_key)) {
        fprintf(stderr, "PQClean warmup operation failed.\n");
        goto cleanup;
    }

    for (size_t batch = 0; batch < N_BATCHES; ++batch) {
        if (KEM_KEYPAIR(public_key, secret_key) != 0) {
            fprintf(stderr, "PQClean keypair generation failed in batch %zu.\n", batch + 1);
            goto cleanup;
        }

        for (size_t i = 0; i < CIPHERTEXTS_PER_BATCH; ++i) {
            uint8_t *valid_ciphertext =
                valid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
            uint8_t *invalid_ciphertext =
                invalid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;

            if (KEM_ENCAPSULATE(valid_ciphertext, encapsulated_secret, public_key) != 0) {
                fprintf(stderr, "PQClean encapsulation failed in batch %zu.\n", batch + 1);
                goto cleanup;
            }

            result_sink ^= encapsulated_secret[0];
            memcpy(
                invalid_ciphertext,
                valid_ciphertext,
                KEM_CRYPTO_CIPHERTEXTBYTES);
            invalid_ciphertext[0] ^= 0x01;
        }

        if (rand() & 1) {
            if (!measure_sample(secret_key, valid_ciphertexts, decapsulated_secrets,
                                &valid_results[batch]) ||
                    !measure_sample(secret_key, invalid_ciphertexts, decapsulated_secrets,
                                    &invalid_results[batch])) {
                fprintf(stderr, "Timed PQClean decapsulation failed in batch %zu.\n", batch + 1);
                goto cleanup;
            }
        } else {
            if (!measure_sample(secret_key, invalid_ciphertexts, decapsulated_secrets,
                                &invalid_results[batch]) ||
                    !measure_sample(secret_key, valid_ciphertexts, decapsulated_secrets,
                                    &valid_results[batch])) {
                fprintf(stderr, "Timed PQClean decapsulation failed in batch %zu.\n", batch + 1);
                goto cleanup;
            }
        }
    }

    if (!export_results(valid_results, invalid_results, N_BATCHES,
                        CIPHERTEXTS_PER_BATCH)) {
        goto cleanup;
    }

    printf("Timing experiment completed!\n");
    printf("Valid measurements: %u\n", N_BATCHES);
    printf("Invalid measurements: %u\n", N_BATCHES);
    status = EXIT_SUCCESS;

cleanup:
    free(valid_ciphertexts);
    free(invalid_ciphertexts);
    free(decapsulated_secrets);
    free(valid_results);
    free(invalid_results);
    return status;
}
