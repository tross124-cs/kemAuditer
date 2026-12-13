#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "experiment.h"

#include "export.h"
#include "kem.h"
#include "mutation.h"
#include "randombytes.h"
#include "../delay.h"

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

        if (invalid_sample && !delay_before_decapsulation()) return 0;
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
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *context = NULL;
    uint8_t *ciphertexts = NULL;
    uint8_t *decapsulated_secrets = NULL;
    uint8_t candidate[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    double timing;
    size_t ciphertexts_size;
    size_t secrets_size;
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

    if (!warmup(mutation == NULL ? "first-bit" : mutation)) {
        goto cleanup;
    }
    key = kem_generate_keypair();
    if (key == NULL) {
        fprintf(stderr, "AWS-LC sample keypair generation failed.\n");
        goto cleanup;
    }
    context = kem_create_operation_context(key);
    if (context == NULL) {
        fprintf(stderr, "AWS-LC operation context creation failed.\n");
        goto cleanup;
    }
    for (size_t i = 0; i < batch_size; ++i) {
        uint8_t *ciphertext = ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        if (!kem_encapsulate(context, candidate, encapsulated_secret)) {
            fprintf(stderr, "AWS-LC sample encapsulation failed.\n");
            goto cleanup;
        }
        result_sink ^= encapsulated_secret[0];
        if (mutation == NULL) {
            memcpy(ciphertext, candidate, KEM_CRYPTO_CIPHERTEXTBYTES);
        } else if (
                !mutate_ciphertext(
                    ciphertext, candidate, KEM_CRYPTO_CIPHERTEXTBYTES, mutation)) {
            fprintf(stderr, "Failed to apply mutation method %s.\n", mutation);
            goto cleanup;
        }
    }
    if (!measure_sample(
            context, ciphertexts, decapsulated_secrets, batch_size,
            mutation != NULL, &timing)) {
        fprintf(stderr, "Timed AWS-LC decapsulation failed.\n");
        goto cleanup;
    }
    printf("KEMAUDITER_SAMPLE_RESULT=%.9f\n", timing);
    fflush(stdout);
    status = EXIT_SUCCESS;

cleanup:
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(key);
    free(ciphertexts);
    free(decapsulated_secrets);
    return status;
}

#define WORKER_CONDITION_COUNT 4

static const char *const worker_sample_names[WORKER_CONDITION_COUNT] = {
    "valid",
    "invalid-first-bit",
    "invalid-last-bit",
    "invalid-random-bits",
};

static const char *const worker_mutations[WORKER_CONDITION_COUNT] = {
    NULL,
    "first-bit",
    "last-bit",
    "random-bits",
};

static size_t worker_condition_for_sample(const char *sample) {
    for (size_t i = 0; i < WORKER_CONDITION_COUNT; ++i) {
        if (strcmp(sample, worker_sample_names[i]) == 0) {
            return i;
        }
    }
    return WORKER_CONDITION_COUNT;
}

static void free_worker_buffers(
    uint8_t *ciphertexts[WORKER_CONDITION_COUNT],
    uint8_t *decapsulated_secrets,
    uint8_t *encapsulated_secrets) {
    for (size_t i = 0; i < WORKER_CONDITION_COUNT; ++i) {
        free(ciphertexts[i]);
    }
    free(decapsulated_secrets);
    free(encapsulated_secrets);
}

static int prepare_worker_batch(
    EVP_PKEY **key,
    EVP_PKEY_CTX **context,
    uint8_t *ciphertexts[WORKER_CONDITION_COUNT],
    uint8_t *decapsulated_secrets,
    uint8_t *encapsulated_secrets,
    size_t batch_size) {
    EVP_PKEY_CTX_free(*context);
    EVP_PKEY_free(*key);
    *context = NULL;
    *key = kem_generate_keypair();
    if (*key == NULL) {
        fprintf(stderr, "AWS-LC worker keypair generation failed.\n");
        return 0;
    }
    *context = kem_create_operation_context(*key);
    if (*context == NULL) {
        fprintf(stderr, "AWS-LC worker operation-context creation failed.\n");
        return 0;
    }
    for (size_t i = 0; i < batch_size; ++i) {
        uint8_t *valid_ciphertext =
            ciphertexts[0] + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        if (!kem_encapsulate(
                *context,
                valid_ciphertext,
                encapsulated_secrets + i * KEM_CRYPTO_BYTES)) {
            fprintf(stderr, "AWS-LC worker encapsulation failed.\n");
            return 0;
        }
        result_sink ^= encapsulated_secrets[i * KEM_CRYPTO_BYTES];
        for (size_t condition = 1;
             condition < WORKER_CONDITION_COUNT;
             ++condition) {
            if (!mutate_ciphertext(
                    ciphertexts[condition] +
                        i * KEM_CRYPTO_CIPHERTEXTBYTES,
                    valid_ciphertext,
                    KEM_CRYPTO_CIPHERTEXTBYTES,
                    worker_mutations[condition])) {
                fprintf(stderr, "AWS-LC worker ciphertext mutation failed.\n");
                return 0;
            }
        }
    }
    for (size_t condition = 0;
         condition < WORKER_CONDITION_COUNT;
         ++condition) {
        if (!kem_decapsulate(
                *context, decapsulated_secrets, ciphertexts[condition])) {
            fprintf(stderr, "AWS-LC worker preparation decapsulation failed.\n");
            return 0;
        }
        if (condition == 0 &&
                memcmp(
                    decapsulated_secrets,
                    encapsulated_secrets,
                    KEM_CRYPTO_BYTES) != 0) {
            fprintf(stderr, "AWS-LC worker valid ciphertext check failed.\n");
            return 0;
        }
        result_sink ^= decapsulated_secrets[0];
    }
    return 1;
}

int run_worker(size_t batch_size) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *context = NULL;
    uint8_t *ciphertexts[WORKER_CONDITION_COUNT] = {NULL, NULL, NULL, NULL};
    uint8_t *decapsulated_secrets = NULL;
    uint8_t *encapsulated_secrets = NULL;
    size_t ciphertexts_size;
    size_t secrets_size;
    int status = EXIT_FAILURE;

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
    for (size_t i = 0; i < WORKER_CONDITION_COUNT; ++i) {
        ciphertexts[i] = malloc(ciphertexts_size);
        if (ciphertexts[i] == NULL) {
            fprintf(stderr, "Failed to allocate AWS-LC worker ciphertexts.\n");
            goto cleanup;
        }
    }
    decapsulated_secrets = malloc(secrets_size);
    encapsulated_secrets = malloc(secrets_size);
    if (decapsulated_secrets == NULL || encapsulated_secrets == NULL) {
        fprintf(stderr, "Failed to allocate AWS-LC worker secrets.\n");
        goto cleanup;
    }
    if (!prepare_worker_batch(
            &key,
            &context,
            ciphertexts,
            decapsulated_secrets,
            encapsulated_secrets,
            batch_size)) {
        goto cleanup;
    }
    puts("KEMAUDITER_WORKER_READY=1");
    fflush(stdout);

    {
        char request[64];
        while (fgets(request, sizeof(request), stdin) != NULL) {
            size_t condition;
            double timing;
            request[strcspn(request, "\r\n")] = '\0';
            condition = worker_condition_for_sample(request);
            if (condition == WORKER_CONDITION_COUNT) {
                fprintf(stderr, "Unsupported sample category: %s.\n", request);
                goto cleanup;
            }
            if (!measure_sample(
                    context,
                    ciphertexts[condition],
                    decapsulated_secrets,
                    batch_size,
                    condition != 0,
                    &timing) ||
                    !prepare_worker_batch(
                        &key,
                        &context,
                        ciphertexts,
                        decapsulated_secrets,
                        encapsulated_secrets,
                        batch_size)) {
                goto cleanup;
            }
            printf("KEMAUDITER_SAMPLE_RESULT=%.9f\n", timing);
            fflush(stdout);
        }
    }
    status = ferror(stdin) ? EXIT_FAILURE : EXIT_SUCCESS;

cleanup:
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(key);
    free_worker_buffers(
        ciphertexts, decapsulated_secrets, encapsulated_secrets);
    return status;
}
