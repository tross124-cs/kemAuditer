#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "experiment.h"

#include "export.h"
#include "kem.h"
#include "mutation.h"
#include "randombytes.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

/* Keep decapsulation outputs observable so the compiler retains the work. */
static volatile uint8_t result_sink;

#ifdef _WIN32
typedef LARGE_INTEGER timer_point;
/* Cached QueryPerformanceCounter ticks per second. */
static LARGE_INTEGER timer_frequency;

/* Cache the high-resolution Windows counter frequency. */
static int timer_initialize(void) {
    return QueryPerformanceFrequency(&timer_frequency) != 0;
}

/* Read one timestamp from the Windows performance counter. */
static int timer_read(timer_point *point) {
    return QueryPerformanceCounter(point) != 0;
}

/* Convert Windows counter ticks into elapsed seconds. */
static double timer_elapsed_seconds(
    const timer_point *start,
    const timer_point *end) {
    return (double)(end->QuadPart - start->QuadPart) /
           (double)timer_frequency.QuadPart;
}
#else
typedef struct timespec timer_point;

/* The POSIX monotonic clock needs no separate initialization. */
static int timer_initialize(void) {
    return 1;
}

/* Read one timestamp from the POSIX monotonic clock. */
static int timer_read(timer_point *point) {
    return clock_gettime(CLOCK_MONOTONIC, point) == 0;
}

/* Convert POSIX timestamps into elapsed seconds. */
static double timer_elapsed_seconds(
    const timer_point *start,
    const timer_point *end) {
    return (double)(end->tv_sec - start->tv_sec) +
           (double)(end->tv_nsec - start->tv_nsec) / 1000000000.0;
}
#endif

/* Exercise key generation, encapsulation, and both decapsulation paths. */
static int warmup(WC_RNG *rng, const char *mutation) {
    MlKemKey key = {0};
    uint8_t ciphertext[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t invalid_ciphertext[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    uint8_t decapsulated_secret[KEM_CRYPTO_BYTES];
    int key_initialized = 0;
    int success = 0;

    if (!kem_key_init(&key)) {
        fprintf(stderr, "wolfSSL ML-KEM warmup key initialization failed.\n");
        goto cleanup;
    }
    key_initialized = 1;

    if (!kem_key_generate(&key, rng) ||
            !kem_encapsulate(
                &key, ciphertext, encapsulated_secret, rng) ||
            !kem_decapsulate(&key, decapsulated_secret, ciphertext)) {
        fprintf(stderr, "wolfSSL ML-KEM warmup operation failed.\n");
        goto cleanup;
    }
    result_sink ^= decapsulated_secret[0];

    if (!mutate_ciphertext(
            invalid_ciphertext,
            ciphertext,
            KEM_CRYPTO_CIPHERTEXTBYTES,
            mutation) ||
            !kem_decapsulate(&key, decapsulated_secret, invalid_ciphertext)) {
        fprintf(stderr, "wolfSSL ML-KEM invalid-ciphertext warmup failed.\n");
        goto cleanup;
    }

    result_sink ^= decapsulated_secret[0];
    result_sink ^= encapsulated_secret[0];
    success = 1;

cleanup:
    if (key_initialized && !kem_key_free(&key)) {
        fprintf(stderr, "Failed to free the wolfSSL ML-KEM warmup key.\n");
        success = 0;
    }
    return success;
}

/* Time one full ciphertext set and return nanoseconds per decapsulation. */
static int measure_sample(
    MlKemKey *key,
    const uint8_t *ciphertexts,
    uint8_t *decapsulated_secrets,
    size_t batch_size,
    double *nanoseconds_per_ciphertext) {
    timer_point start;
    timer_point end;

    if (!timer_read(&start)) {
        fprintf(stderr, "Failed to read the timer before decapsulation.\n");
        return 0;
    }

    for (size_t i = 0; i < batch_size; ++i) {
        const uint8_t *ciphertext =
            ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        uint8_t *decapsulated_secret =
            decapsulated_secrets + i * KEM_CRYPTO_BYTES;

        if (!kem_decapsulate(key, decapsulated_secret, ciphertext)) {
            fprintf(stderr, "wolfSSL ML-KEM decapsulation failed.\n");
            return 0;
        }
    }

    if (!timer_read(&end)) {
        fprintf(stderr, "Failed to read the timer after decapsulation.\n");
        return 0;
    }

    for (size_t i = 0; i < batch_size; ++i) {
        result_sink ^= decapsulated_secrets[i * KEM_CRYPTO_BYTES];
    }

    *nanoseconds_per_ciphertext =
        timer_elapsed_seconds(&start, &end) * 1000000000.0 / batch_size;
    return 1;
}

/* Generate independent keypairs and ciphertext sets, then time in random order. */
static int measure_batch(
    WC_RNG *rng,
    const char *mutation,
    size_t batch_number,
    size_t batch_size,
    uint8_t *valid_ciphertexts,
    uint8_t *invalid_ciphertexts,
    uint8_t *decapsulated_secrets,
    double *valid_result,
    double *invalid_result) {
    MlKemKey valid_key = {0};
    MlKemKey invalid_key = {0};
    uint8_t invalid_candidate[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    uint8_t order;
    int valid_key_initialized = 0;
    int invalid_key_initialized = 0;
    int success = 0;

    if (!kem_key_init(&valid_key)) {
        fprintf(stderr,
                "wolfSSL ML-KEM valid-sample key initialization failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }
    valid_key_initialized = 1;
    if (!kem_key_init(&invalid_key)) {
        fprintf(stderr,
                "wolfSSL ML-KEM invalid-sample key initialization failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }
    invalid_key_initialized = 1;

    if (!kem_key_generate(&valid_key, rng)) {
        fprintf(stderr,
                "wolfSSL ML-KEM valid-sample key generation failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }
    if (!kem_key_generate(&invalid_key, rng)) {
        fprintf(stderr,
                "wolfSSL ML-KEM invalid-sample key generation failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }

    for (size_t i = 0; i < batch_size; ++i) {
        uint8_t *valid_ciphertext =
            valid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        uint8_t *invalid_ciphertext =
            invalid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;

        if (!kem_encapsulate(
                &valid_key, valid_ciphertext, encapsulated_secret, rng)) {
            fprintf(stderr,
                    "wolfSSL ML-KEM valid-sample encapsulation failed in batch %zu.\n",
                    batch_number);
            goto cleanup;
        }
        result_sink ^= encapsulated_secret[0];

        if (!kem_encapsulate(
                &invalid_key, invalid_candidate, encapsulated_secret, rng)) {
            fprintf(stderr,
                    "wolfSSL ML-KEM invalid-sample encapsulation failed in batch %zu.\n",
                    batch_number);
            goto cleanup;
        }
        result_sink ^= encapsulated_secret[0];
        if (!mutate_ciphertext(
                invalid_ciphertext,
                invalid_candidate,
                KEM_CRYPTO_CIPHERTEXTBYTES,
                mutation)) {
            fprintf(stderr, "Failed to apply mutation method %s.\n", mutation);
            goto cleanup;
        }
    }

    if (randombytes(&order, sizeof(order)) != 0) {
        fprintf(stderr, "Failed to randomize sample order.\n");
        goto cleanup;
    }

    if ((order & 1) != 0) {
        success =
            measure_sample(
                &valid_key,
                valid_ciphertexts,
                decapsulated_secrets,
                batch_size,
                valid_result) &&
            measure_sample(
                &invalid_key,
                invalid_ciphertexts,
                decapsulated_secrets,
                batch_size,
                invalid_result);
    }
    else {
        success =
            measure_sample(
                &invalid_key,
                invalid_ciphertexts,
                decapsulated_secrets,
                batch_size,
                invalid_result) &&
            measure_sample(
                &valid_key,
                valid_ciphertexts,
                decapsulated_secrets,
                batch_size,
                valid_result);
    }

    if (!success) {
        fprintf(stderr,
                "Timed wolfSSL ML-KEM decapsulation failed in batch %zu.\n",
                batch_number);
    }

cleanup:
    if (invalid_key_initialized && !kem_key_free(&invalid_key)) {
        fprintf(stderr, "Failed to free the wolfSSL ML-KEM invalid-sample batch key.\n");
        success = 0;
    }
    if (valid_key_initialized && !kem_key_free(&valid_key)) {
        fprintf(stderr, "Failed to free the wolfSSL ML-KEM valid-sample batch key.\n");
        success = 0;
    }
    return success;
}

/* Warm up wolfSSL, time both ciphertext classes per batch, and export samples. */
int run(const char *mutation, size_t batches, size_t batch_size) {
    WC_RNG rng = {0};
    uint8_t *valid_ciphertexts = NULL;
    uint8_t *invalid_ciphertexts = NULL;
    uint8_t *decapsulated_secrets = NULL;
    double *valid_results = NULL;
    double *invalid_results = NULL;
    size_t ciphertexts_size;
    size_t secrets_size;
    int rng_initialized = 0;
    int status = EXIT_FAILURE;

    if (!timer_initialize()) {
        fprintf(stderr, "Failed to initialize the high-resolution timer.\n");
        return status;
    }
    if (batches == 0 || batch_size == 0 ||
            batch_size > SIZE_MAX / KEM_CRYPTO_CIPHERTEXTBYTES ||
            batch_size > SIZE_MAX / KEM_CRYPTO_BYTES ||
            batches > SIZE_MAX / sizeof(*valid_results)) {
        fprintf(stderr, "Experiment workload is out of range.\n");
        goto cleanup;
    }

    ciphertexts_size = batch_size * KEM_CRYPTO_CIPHERTEXTBYTES;
    secrets_size = batch_size * KEM_CRYPTO_BYTES;
    valid_ciphertexts = malloc(ciphertexts_size);
    invalid_ciphertexts = malloc(ciphertexts_size);
    decapsulated_secrets = malloc(secrets_size);
    valid_results = malloc(batches * sizeof(*valid_results));
    invalid_results = malloc(batches * sizeof(*invalid_results));
    if (valid_ciphertexts == NULL || invalid_ciphertexts == NULL ||
            decapsulated_secrets == NULL || valid_results == NULL ||
            invalid_results == NULL) {
        fprintf(stderr, "Failed to allocate experiment buffers.\n");
        goto cleanup;
    }

    if (wc_InitRng(&rng) != 0) {
        fprintf(stderr, "Failed to initialize the wolfSSL random generator.\n");
        goto cleanup;
    }
    rng_initialized = 1;

    if (!warmup(&rng, mutation)) {
        goto cleanup;
    }

    const char *debug_setting = getenv("KEMAUDITER_DEBUG");
    for (size_t batch = 0; batch < batches; ++batch) {
        if (debug_setting != NULL && debug_setting[0] == '1') {
            printf("Timing batch %zu/%zu\n", batch + 1, batches);
            fflush(stdout);
        }

        if (!measure_batch(
                &rng,
                mutation,
                batch + 1,
                batch_size,
                valid_ciphertexts,
                invalid_ciphertexts,
                decapsulated_secrets,
                &valid_results[batch],
                &invalid_results[batch])) {
            goto cleanup;
        }
    }

    if (!export_results(
            valid_results, invalid_results, batches, batch_size, mutation)) {
        goto cleanup;
    }

    printf("Timing experiment completed!\n");
    printf("Valid measurements: %zu\n", batches);
    printf("Invalid measurements: %zu\n", batches);
    status = EXIT_SUCCESS;

cleanup:
    if (rng_initialized && wc_FreeRng(&rng) != 0) {
        fprintf(stderr, "Failed to free the wolfSSL random generator.\n");
        status = EXIT_FAILURE;
    }
    free(valid_ciphertexts);
    free(invalid_ciphertexts);
    free(decapsulated_secrets);
    free(valid_results);
    free(invalid_results);
    return status;
}