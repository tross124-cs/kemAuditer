#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "experiment.h"

#include "export.h"
#include "kem.h"
#include "mutation.h"
#include "../delay.h"
#include "randombytes.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    int invalid_sample,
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

        if (invalid_sample) {
            if (!delay_before_decapsulation()) return 0;
        }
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

static const char *mutation_for_sample(const char *sample) {
    if (strcmp(sample, "invalid-first-bit") == 0) {
        return "first-bit";
    }
    if (strcmp(sample, "invalid-last-bit") == 0) {
        return "last-bit";
    }
    if (strcmp(sample, "invalid-random-bits") == 0) {
        return "random-bits";
    }
    return NULL;
}

int run_one_sample(const char *sample, size_t batch_size) {
    const char *mutation = mutation_for_sample(sample);
    WC_RNG rng = {0};
    MlKemKey key = {0};
    uint8_t *ciphertexts = NULL;
    uint8_t *decapsulated_secrets = NULL;
    uint8_t candidate[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    double timing;
    size_t ciphertexts_size;
    size_t secrets_size;
    int rng_initialized = 0;
    int key_initialized = 0;
    int status = EXIT_FAILURE;

    if (strcmp(sample, "valid") != 0 && mutation == NULL) {
        fprintf(stderr, "Unsupported sample category: %s.\n", sample);
        return status;
    }
    if (!timer_initialize()) {
        fprintf(stderr, "Failed to initialize the high-resolution timer.\n");
        return status;
    }
    if (batch_size == 0 ||
            batch_size > SIZE_MAX / KEM_CRYPTO_CIPHERTEXTBYTES ||
            batch_size > SIZE_MAX / KEM_CRYPTO_BYTES) {
        fprintf(stderr, "Experiment workload is out of range.\n");
        return status;
    }

    ciphertexts_size = batch_size * KEM_CRYPTO_CIPHERTEXTBYTES;
    secrets_size = batch_size * KEM_CRYPTO_BYTES;
    ciphertexts = malloc(ciphertexts_size);
    decapsulated_secrets = malloc(secrets_size);
    if (ciphertexts == NULL || decapsulated_secrets == NULL) {
        fprintf(stderr, "Failed to allocate experiment buffers.\n");
        goto cleanup;
    }

    if (wc_InitRng(&rng) != 0) {
        fprintf(stderr, "Failed to initialize the wolfSSL random generator.\n");
        goto cleanup;
    }
    rng_initialized = 1;

    if (!warmup(&rng, mutation == NULL ? "first-bit" : mutation)) {
        goto cleanup;
    }
    if (!kem_key_init(&key)) {
        fprintf(stderr, "wolfSSL ML-KEM sample key initialization failed.\n");
        goto cleanup;
    }
    key_initialized = 1;
    if (!kem_key_generate(&key, &rng)) {
        fprintf(stderr, "wolfSSL ML-KEM sample key generation failed.\n");
        goto cleanup;
    }
    for (size_t i = 0; i < batch_size; ++i) {
        uint8_t *ciphertext = ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        if (!kem_encapsulate(&key, candidate, encapsulated_secret, &rng)) {
            fprintf(stderr, "wolfSSL ML-KEM sample encapsulation failed.\n");
            goto cleanup;
        }
        result_sink ^= encapsulated_secret[0];
        if (mutation == NULL) {
            memcpy(ciphertext, candidate, KEM_CRYPTO_CIPHERTEXTBYTES);
        } else if (!mutate_ciphertext(
                       ciphertext, candidate, KEM_CRYPTO_CIPHERTEXTBYTES, mutation)) {
            fprintf(stderr, "Failed to apply mutation method %s.\n", mutation);
            goto cleanup;
        }
    }
    if (!measure_sample(
            &key,
            ciphertexts,
            decapsulated_secrets,
            batch_size,
            mutation != NULL,
            &timing)) {
        fprintf(stderr, "Timed wolfSSL ML-KEM decapsulation failed.\n");
        goto cleanup;
    }
    printf("KEMAUDITER_SAMPLE_RESULT=%.9f\n", timing);
    fflush(stdout);
    status = EXIT_SUCCESS;

cleanup:
    if (key_initialized && !kem_key_free(&key)) {
        fprintf(stderr, "Failed to free the wolfSSL ML-KEM sample key.\n");
        status = EXIT_FAILURE;
    }
    if (rng_initialized && wc_FreeRng(&rng) != 0) {
        fprintf(stderr, "Failed to free the wolfSSL random generator.\n");
        status = EXIT_FAILURE;
    }
    free(ciphertexts);
    free(decapsulated_secrets);
    return status;
}
