#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "experiment.h"

#include "export.h"
#include "kem_config.h"
#include "mutation.h"
#include "randombytes.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>
#endif

/* Keep decapsulation outputs observable so the compiler retains the work. */
static volatile uint8_t result_sink;

#ifdef _WIN32
typedef LARGE_INTEGER timer_point;
/* Cached QueryPerformanceCounter ticks per second. */
static LARGE_INTEGER timer_frequency;

static int timer_initialize(void) {
    return QueryPerformanceFrequency(&timer_frequency) != 0;
}

static int timer_read(timer_point *point) {
    return QueryPerformanceCounter(point) != 0;
}

static double timer_elapsed_seconds(
    const timer_point *start,
    const timer_point *end) {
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

static double timer_elapsed_seconds(
    const timer_point *start,
    const timer_point *end) {
    return (double)(end->tv_sec - start->tv_sec) +
           (double)(end->tv_nsec - start->tv_nsec) / 1000000000.0;
}
#endif

/* Exercise valid and invalid decapsulation before collecting measurements. */
static int warmup(
    uint8_t *public_key,
    uint8_t *secret_key,
    const char *mutation) {
    uint8_t ciphertext[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t invalid_ciphertext[KEM_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    uint8_t decapsulated_secret[KEM_CRYPTO_BYTES];

    if (KEM_KEYPAIR(public_key, secret_key) != 0 ||
            KEM_ENCAPSULATE(
                ciphertext, encapsulated_secret, public_key) != 0 ||
            KEM_DECAPSULATE(
                decapsulated_secret, ciphertext, secret_key) != 0) {
        return 0;
    }

    result_sink ^= decapsulated_secret[0];
    if (!mutate_ciphertext(
            invalid_ciphertext,
            ciphertext,
            KEM_CRYPTO_CIPHERTEXTBYTES,
            mutation) ||
            KEM_DECAPSULATE(
                decapsulated_secret, invalid_ciphertext, secret_key) != 0) {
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
    size_t batch_size,
    double *nanoseconds_per_ciphertext) {
    timer_point start;
    timer_point end;

    if (!timer_read(&start)) {
        return 0;
    }

    for (size_t i = 0; i < batch_size; ++i) {
        const uint8_t *ciphertext =
            ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        uint8_t *decapsulated_secret =
            decapsulated_secrets + i * KEM_CRYPTO_BYTES;

        if (KEM_DECAPSULATE(
                decapsulated_secret, ciphertext, secret_key) != 0) {
            return 0;
        }
    }

    if (!timer_read(&end)) {
        return 0;
    }

    for (size_t i = 0; i < batch_size; ++i) {
        result_sink ^= decapsulated_secrets[i * KEM_CRYPTO_BYTES];
    }

    *nanoseconds_per_ciphertext =
        timer_elapsed_seconds(&start, &end) * 1000000000.0 / batch_size;
    return 1;
}

/* Collect one average valid and invalid sample per batch. */
int run(const char *mutation, size_t batches, size_t batch_size) {
    uint8_t public_key[KEM_CRYPTO_PUBLICKEYBYTES];
    uint8_t secret_key[KEM_CRYPTO_SECRETKEYBYTES];
    uint8_t invalid_public_key[KEM_CRYPTO_PUBLICKEYBYTES];
    uint8_t invalid_secret_key[KEM_CRYPTO_SECRETKEYBYTES];
    uint8_t encapsulated_secret[KEM_CRYPTO_BYTES];
    uint8_t invalid_candidate[KEM_CRYPTO_CIPHERTEXTBYTES];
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

    if (!warmup(public_key, secret_key, mutation)) {
        fprintf(stderr, "mlkem-native warmup operation failed.\n");
        goto cleanup;
    }

    const char *debug_setting = getenv("KEMAUDITER_DEBUG");
    for (size_t batch = 0; batch < batches; ++batch) {
        if (debug_setting != NULL && debug_setting[0] == '1') {
            printf("Timing batch %zu/%zu\n", batch + 1, batches);
            fflush(stdout);
        }

        if (KEM_KEYPAIR(public_key, secret_key) != 0) {
            fprintf(stderr,
                    "mlkem-native keypair generation failed in batch %zu.\n",
                    batch + 1);
            goto cleanup;
        }
        if (KEM_KEYPAIR(invalid_public_key, invalid_secret_key) != 0) {
            fprintf(stderr,
                    "mlkem-native invalid-sample keypair generation failed in batch %zu.\n",
                    batch + 1);
            goto cleanup;
        }

        for (size_t i = 0; i < batch_size; ++i) {
            uint8_t *valid_ciphertext =
                valid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
            uint8_t *invalid_ciphertext =
                invalid_ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;

            if (KEM_ENCAPSULATE(
                    valid_ciphertext,
                    encapsulated_secret,
                    public_key) != 0) {
                fprintf(stderr,
                        "mlkem-native encapsulation failed in batch %zu.\n",
                        batch + 1);
                goto cleanup;
            }

            result_sink ^= encapsulated_secret[0];
            if (KEM_ENCAPSULATE(
                    invalid_candidate,
                    encapsulated_secret,
                    invalid_public_key) != 0) {
                fprintf(stderr,
                        "mlkem-native invalid-sample encapsulation failed in batch %zu.\n",
                        batch + 1);
                goto cleanup;
            }
            result_sink ^= encapsulated_secret[0];
            if (!mutate_ciphertext(
                    invalid_ciphertext,
                    invalid_candidate,
                    KEM_CRYPTO_CIPHERTEXTBYTES,
                    mutation)) {
                fprintf(stderr,
                        "Failed to apply mutation method %s.\n", mutation);
                goto cleanup;
            }
        }

        uint8_t order;
        if (randombytes(&order, sizeof(order)) != 0) {
            fprintf(stderr, "Failed to randomize measurement order.\n");
            goto cleanup;
        }

        if (order & 1) {
            if (!measure_sample(
                    secret_key,
                    valid_ciphertexts,
                    decapsulated_secrets,
                    batch_size,
                    &valid_results[batch]) ||
                    !measure_sample(
                        invalid_secret_key,
                        invalid_ciphertexts,
                        decapsulated_secrets,
                        batch_size,
                        &invalid_results[batch])) {
                fprintf(stderr,
                        "Timed mlkem-native decapsulation failed in batch "
                        "%zu.\n",
                        batch + 1);
                goto cleanup;
            }
        } else {
            if (!measure_sample(
                    invalid_secret_key,
                    invalid_ciphertexts,
                    decapsulated_secrets,
                    batch_size,
                    &invalid_results[batch]) ||
                    !measure_sample(
                        secret_key,
                        valid_ciphertexts,
                        decapsulated_secrets,
                        batch_size,
                        &valid_results[batch])) {
                fprintf(stderr,
                        "Timed mlkem-native decapsulation failed in batch "
                        "%zu.\n",
                        batch + 1);
                goto cleanup;
            }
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
