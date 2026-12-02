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

/* Exercise key generation and both decapsulation paths before measurement. */
static int warmup(const char *mutation) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *context = NULL;
    uint8_t ciphertext[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t invalid_ciphertext[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    uint8_t decapsulated_secret[KEM_CRYPTO_BYTES];
    int success = 0;

    key = kem_generate_keypair();
    if (key == NULL) {
        goto cleanup;
    }
    context = kem_create_operation_context(key);
    if (context == NULL ||
            !kem_encapsulate(context, ciphertext, encapsulated_secret) ||
            !kem_decapsulate(context, decapsulated_secret, ciphertext)) {
        goto cleanup;
    }
    result_sink ^= decapsulated_secret[0];

    if (!mutate_ciphertext(
            invalid_ciphertext,
            ciphertext,
            KEM_CRYPTO_CIPHERTEXTBYTES,
            mutation) ||
            !kem_decapsulate(
                context, decapsulated_secret, invalid_ciphertext)) {
        goto cleanup;
    }

    result_sink ^= decapsulated_secret[0];
    result_sink ^= encapsulated_secret[0];
    success = 1;

cleanup:
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(key);
    if (!success) {
        fprintf(stderr, "AWS-LC warmup operation failed.\n");
    }
    return success;
}

/* Measure one complete ciphertext set and return the average nanoseconds. */
static int measure_sample(
    EVP_PKEY_CTX *context,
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

        if (!kem_decapsulate(context, decapsulated_secret, ciphertext)) {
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

/* Prepare and time valid and invalid samples using independent keypairs. */
static int measure_batch(
    const char *mutation,
    size_t batch_number,
    size_t batch_size,
    uint8_t *valid_ciphertexts,
    uint8_t *invalid_ciphertexts,
    uint8_t *decapsulated_secrets,
    double *valid_result,
    double *invalid_result) {
    EVP_PKEY *valid_key = kem_generate_keypair();
    EVP_PKEY *invalid_key = NULL;
    EVP_PKEY_CTX *valid_context = NULL;
    EVP_PKEY_CTX *invalid_context = NULL;
    uint8_t invalid_candidate[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    uint8_t order;
    int success = 0;

    if (valid_key == NULL) {
        fprintf(stderr, "AWS-LC valid-sample keypair generation failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }
    invalid_key = kem_generate_keypair();
    if (invalid_key == NULL) {
        fprintf(stderr, "AWS-LC invalid-sample keypair generation failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }
    valid_context = kem_create_operation_context(valid_key);
    invalid_context = kem_create_operation_context(invalid_key);
    if (valid_context == NULL || invalid_context == NULL) {
        fprintf(stderr, "AWS-LC operation context creation failed in batch %zu.\n",
                batch_number);
        goto cleanup;
    }

    for (size_t i = 0; i < batch_size; ++i) {
        uint8_t *valid_ciphertext =
            valid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        uint8_t *invalid_ciphertext =
            invalid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;

        if (!kem_encapsulate(valid_context, valid_ciphertext, encapsulated_secret)) {
            fprintf(stderr, "AWS-LC valid-sample encapsulation failed in batch %zu.\n",
                    batch_number);
            goto cleanup;
        }
        result_sink ^= encapsulated_secret[0];
        if (!kem_encapsulate(invalid_context, invalid_candidate, encapsulated_secret)) {
            fprintf(stderr, "AWS-LC invalid-sample encapsulation failed in batch %zu.\n",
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
                valid_context,
                valid_ciphertexts,
                decapsulated_secrets,
                batch_size,
                valid_result) &&
            measure_sample(
                invalid_context,
                invalid_ciphertexts,
                decapsulated_secrets,
                batch_size,
                invalid_result);
    } else {
        success =
            measure_sample(
                invalid_context,
                invalid_ciphertexts,
                decapsulated_secrets,
                batch_size,
                invalid_result) &&
            measure_sample(
                valid_context,
                valid_ciphertexts,
                decapsulated_secrets,
                batch_size,
                valid_result);
    }
    if (!success) {
        fprintf(stderr, "Timed AWS-LC decapsulation failed in batch %zu.\n",
                batch_number);
    }

cleanup:
    EVP_PKEY_CTX_free(invalid_context);
    EVP_PKEY_CTX_free(valid_context);
    EVP_PKEY_free(invalid_key);
    EVP_PKEY_free(valid_key);
    return success;
}

/*
 * Generate batches, randomize whether valid or invalid ciphertexts are timed
 * first, and export one per-ciphertext timing sample for each class per batch.
 */
int run(const char *mutation, size_t batches, size_t batch_size) {
    uint8_t *valid_ciphertexts = NULL;
    uint8_t *invalid_ciphertexts = NULL;
    uint8_t *decapsulated_secrets = NULL;
    double *valid_results = NULL;
    double *invalid_results = NULL;
    size_t ciphertexts_size;
    size_t secrets_size;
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

    if (!warmup(mutation)) {
        goto cleanup;
    }

    const char *debug_setting = getenv("KEMAUDITER_DEBUG");
    for (size_t batch = 0; batch < batches; ++batch) {
        if (debug_setting != NULL && debug_setting[0] == '1') {
            printf("Timing batch %zu/%zu\n", batch + 1, batches);
            fflush(stdout);
        }

        if (!measure_batch(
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
    free(valid_ciphertexts);
    free(invalid_ciphertexts);
    free(decapsulated_secrets);
    free(valid_results);
    free(invalid_results);
    return status;
}
