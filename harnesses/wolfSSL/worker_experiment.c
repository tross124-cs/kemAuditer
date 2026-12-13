#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "kem.h"
#include "mutation.h"
#include "../delay.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

#define CONDITION_COUNT 4
#define WARMUP_ROUNDS 5

static const char *const CONDITION_NAMES[CONDITION_COUNT] = {
    "valid",
    "invalid-first-bit",
    "invalid-last-bit",
    "invalid-random-bits",
};
static const char *const MUTATION_NAMES[CONDITION_COUNT] = {
    NULL,
    "first-bit",
    "last-bit",
    "random-bits",
};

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

static double timer_elapsed_nanoseconds(
    const timer_point *start,
    const timer_point *end) {
    return (double)(end->QuadPart - start->QuadPart) * 1000000000.0 /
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

static double timer_elapsed_nanoseconds(
    const timer_point *start,
    const timer_point *end) {
    return (double)(end->tv_sec - start->tv_sec) * 1000000000.0 +
           (double)(end->tv_nsec - start->tv_nsec);
}
#endif

static int parse_positive_size(const char *text, size_t *value) {
    char *end = NULL;
    unsigned long long parsed;

    if (text == NULL || text[0] == '\0' || text[0] == '-') {
        return 0;
    }
    errno = 0;
    parsed = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
            parsed == 0 || parsed > SIZE_MAX) {
        return 0;
    }
    *value = (size_t)parsed;
    return 1;
}

static void shuffle_conditions(size_t order[CONDITION_COUNT]) {
    for (size_t i = 0; i < CONDITION_COUNT; ++i) {
        order[i] = i;
    }
    for (size_t i = CONDITION_COUNT; i > 1; --i) {
        size_t selected = (size_t)rand() % i;
        size_t temporary = order[i - 1];
        order[i - 1] = order[selected];
        order[selected] = temporary;
    }
}

static int prepare_batch(
    MlKemKey *key,
    int *key_initialized,
    size_t batch_size,
    uint8_t *ciphertexts[CONDITION_COUNT],
    uint8_t *encapsulated_secrets,
    uint8_t *decapsulated_secrets) {
    WC_RNG rng = {0};
    uint8_t warmup_secret[KEM_CRYPTO_BYTES];
    size_t order[CONDITION_COUNT];
    int rng_initialized = 0;
    int success = 0;

    *key_initialized = 0;
    memset(key, 0, sizeof(*key));
    if (wc_InitRng(&rng) != 0) {
        fprintf(stderr, "Failed to initialize batch RNG.\n");
        goto cleanup;
    }
    rng_initialized = 1;
    if (!kem_key_init(key)) {
        goto cleanup;
    }
    *key_initialized = 1;
    if (!kem_key_generate(key, &rng)) {
        goto cleanup;
    }

    for (size_t i = 0; i < batch_size; ++i) {
        uint8_t *valid_ciphertext =
            ciphertexts[0] + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        uint8_t *expected_secret =
            encapsulated_secrets + i * KEM_CRYPTO_BYTES;
        if (!kem_encapsulate(key, valid_ciphertext, expected_secret, &rng)) {
            goto cleanup;
        }
        result_sink ^= expected_secret[0];
        for (size_t condition = 1; condition < CONDITION_COUNT; ++condition) {
            if (!mutate_ciphertext(
                    ciphertexts[condition] +
                        i * KEM_CRYPTO_CIPHERTEXTBYTES,
                    valid_ciphertext,
                    KEM_CRYPTO_CIPHERTEXTBYTES,
                    MUTATION_NAMES[condition])) {
                fprintf(stderr, "Failed to prepare %s ciphertext.\n",
                    CONDITION_NAMES[condition]);
                goto cleanup;
            }
        }
    }

    for (size_t i = 0; i < batch_size; ++i) {
        uint8_t *actual_secret =
            decapsulated_secrets + i * KEM_CRYPTO_BYTES;
        const uint8_t *expected_secret =
            encapsulated_secrets + i * KEM_CRYPTO_BYTES;
        const uint8_t *valid_ciphertext =
            ciphertexts[0] + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        if (!kem_decapsulate(key, actual_secret, valid_ciphertext) ||
                memcmp(actual_secret, expected_secret, KEM_CRYPTO_BYTES) != 0) {
            fprintf(stderr, "Valid encapsulation/decapsulation check failed.\n");
            goto cleanup;
        }
    }

    if (wc_FreeRng(&rng) != 0) {
        fprintf(stderr, "Failed to free batch RNG.\n");
        rng_initialized = 0;
        goto cleanup;
    }
    rng_initialized = 0;

    for (size_t round = 0; round < WARMUP_ROUNDS; ++round) {
        shuffle_conditions(order);
        size_t index = round % batch_size;
        for (size_t position = 0; position < CONDITION_COUNT; ++position) {
            size_t condition = order[position];
            const uint8_t *ciphertext =
                ciphertexts[condition] +
                index * KEM_CRYPTO_CIPHERTEXTBYTES;
            if (!kem_decapsulate(key, warmup_secret, ciphertext)) {
                fprintf(stderr, "Warmup failed for %s.\n",
                    CONDITION_NAMES[condition]);
                goto cleanup;
            }
            result_sink ^= warmup_secret[0];
        }
    }
    success = 1;

cleanup:
    if (rng_initialized && wc_FreeRng(&rng) != 0) {
        fprintf(stderr, "Failed to free batch RNG.\n");
        success = 0;
    }
    if (!success && *key_initialized) {
        if (!kem_key_free(key)) {
            fprintf(stderr, "Failed to free incompletely prepared key.\n");
        }
        *key_initialized = 0;
    }
    return success;
}

static int measure_condition(
    MlKemKey *key,
    const uint8_t *ciphertexts,
    uint8_t *decapsulated_secrets,
    size_t batch_size,
    int invalid_sample,
    double *nanoseconds_per_decapsulation) {
    timer_point start;
    timer_point end;

    if (!timer_read(&start)) {
        fprintf(stderr, "Failed to read timer before decapsulation.\n");
        return 0;
    }
    for (size_t i = 0; i < batch_size; ++i) {
        const uint8_t *ciphertext =
            ciphertexts + i * KEM_CRYPTO_CIPHERTEXTBYTES;
        uint8_t *secret =
            decapsulated_secrets + i * KEM_CRYPTO_BYTES;
        if (invalid_sample && !delay_before_decapsulation()) return 0;
        if (!kem_decapsulate(key, secret, ciphertext)) {
            fprintf(stderr, "Decapsulation failed during measurement.\n");
            return 0;
        }
    }
    if (!timer_read(&end)) {
        fprintf(stderr, "Failed to read timer after decapsulation.\n");
        return 0;
    }
    for (size_t i = 0; i < batch_size; ++i) {
        result_sink ^= decapsulated_secrets[i * KEM_CRYPTO_BYTES];
    }
    *nanoseconds_per_decapsulation =
        timer_elapsed_nanoseconds(&start, &end) / (double)batch_size;
    return 1;
}

static size_t condition_for_request(const char *request) {
    for (size_t i = 0; i < CONDITION_COUNT; ++i) {
        if (strcmp(request, CONDITION_NAMES[i]) == 0) {
            return i;
        }
    }
    return CONDITION_COUNT;
}

static void free_buffers(uint8_t *ciphertexts[CONDITION_COUNT],
                         uint8_t *encapsulated_secrets,
                         uint8_t *decapsulated_secrets) {
    for (size_t i = 0; i < CONDITION_COUNT; ++i) {
        free(ciphertexts[i]);
    }
    free(encapsulated_secrets);
    free(decapsulated_secrets);
}

int main(int argc, char **argv) {
    size_t batch_size = 20;
    size_t ciphertexts_size;
    size_t secrets_size;
    uint8_t *ciphertexts[CONDITION_COUNT] = {NULL, NULL, NULL, NULL};
    uint8_t *encapsulated_secrets = NULL;
    uint8_t *decapsulated_secrets = NULL;
    MlKemKey key = {0};
    int key_initialized = 0;
    int worker_mode = 0;
    int status = EXIT_FAILURE;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--worker") == 0) {
            worker_mode = 1;
        } else if (strcmp(argv[i], "--batch-size") == 0 && i + 1 < argc) {
            if (!parse_positive_size(argv[++i], &batch_size)) {
                fprintf(stderr, "--batch-size must be a positive integer.\n");
                return EXIT_FAILURE;
            }
        } else {
            fprintf(stderr, "Usage: %s --worker [--batch-size B]\n", argv[0]);
            return EXIT_FAILURE;
        }
    }
    if (!worker_mode) {
        fprintf(stderr, "This executable must run in --worker mode.\n");
        return EXIT_FAILURE;
    }
    if (batch_size > SIZE_MAX / KEM_CRYPTO_CIPHERTEXTBYTES ||
            batch_size > SIZE_MAX / KEM_CRYPTO_BYTES) {
        fprintf(stderr, "Batch size is too large.\n");
        return EXIT_FAILURE;
    }
    if (!timer_initialize()) {
        fprintf(stderr, "Failed to initialize high-resolution timer.\n");
        return EXIT_FAILURE;
    }

    ciphertexts_size = batch_size * KEM_CRYPTO_CIPHERTEXTBYTES;
    secrets_size = batch_size * KEM_CRYPTO_BYTES;
    for (size_t i = 0; i < CONDITION_COUNT; ++i) {
        ciphertexts[i] = malloc(ciphertexts_size);
        if (ciphertexts[i] == NULL) {
            fprintf(stderr, "Failed to allocate ciphertext batch.\n");
            goto cleanup;
        }
    }
    encapsulated_secrets = malloc(secrets_size);
    decapsulated_secrets = malloc(secrets_size);
    if (encapsulated_secrets == NULL || decapsulated_secrets == NULL) {
        fprintf(stderr, "Failed to allocate secret buffers.\n");
        goto cleanup;
    }

    srand((unsigned int)time(NULL));
    if (!prepare_batch(
            &key,
            &key_initialized,
            batch_size,
            ciphertexts,
            encapsulated_secrets,
            decapsulated_secrets)) {
        goto cleanup;
    }
    puts("KEMAUDITER_WORKER_READY=1");
    fflush(stdout);

    {
        char request[64];
        while (fgets(request, sizeof(request), stdin) != NULL) {
            request[strcspn(request, "\r\n")] = '\0';
            size_t condition = condition_for_request(request);
            double timing;
            if (condition == CONDITION_COUNT) {
                fprintf(stderr, "Unsupported sample category: %s.\n", request);
                goto cleanup;
            }
            if (!measure_condition(
                    &key,
                    ciphertexts[condition],
                    decapsulated_secrets,
                    batch_size,
                    condition != 0,
                    &timing)) {
                goto cleanup;
            }

            if (!kem_key_free(&key)) {
                key_initialized = 0;
                goto cleanup;
            }
            key_initialized = 0;
            if (!prepare_batch(
                    &key,
                    &key_initialized,
                    batch_size,
                    ciphertexts,
                    encapsulated_secrets,
                    decapsulated_secrets)) {
                goto cleanup;
            }

            printf("KEMAUDITER_SAMPLE_RESULT=%.9f\n", timing);
            fflush(stdout);
        }
    }
    status = ferror(stdin) ? EXIT_FAILURE : EXIT_SUCCESS;

cleanup:
    if (key_initialized && !kem_key_free(&key)) {
        fprintf(stderr, "Failed to free worker ML-KEM key.\n");
        status = EXIT_FAILURE;
    }
    free_buffers(ciphertexts, encapsulated_secrets, decapsulated_secrets);
    return status;
}
