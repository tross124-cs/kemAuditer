/*
 * mlkem-native harness entry point.
 * Build/run via the Python orchestrator from a Visual Studio Developer PowerShell:
 *   python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
 * Direct build/run:
 *   nmake /f Makefile.Microsoft_nmake MLKEM=512 N=100 B=100 MUTATION=first-bit
 *   .\build\512-n100-b100-first-bit\kem-auditer-mlkem-native.exe --correctness
 */
#include "correctness.h"
#include "experiment.h"
#include "kem_config.h"
#include "mutation.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* NMAKE provides these; placeholders keep VS IntelliSense parsing the file. */
#if defined(__INTELLISENSE__)
#ifndef N_BATCHES
#define N_BATCHES 1
#endif
#ifndef CIPHERTEXTS_PER_BATCH
#define CIPHERTEXTS_PER_BATCH 1
#endif
#ifndef DEFAULT_MUTATION
#define DEFAULT_MUTATION "first-bit"
#endif
#endif

#ifndef N_BATCHES
#error "N_BATCHES must be provided at build time"
#endif

#ifndef CIPHERTEXTS_PER_BATCH
#error "CIPHERTEXTS_PER_BATCH must be provided at build time"
#endif

#ifndef DEFAULT_MUTATION
#error "DEFAULT_MUTATION must be provided at build time"
#endif

static int parse_positive_size(const char *value, size_t *result) {
    char *end = NULL;
    unsigned long long parsed;

    if (value == NULL || value[0] == '\0' || value[0] == '-') {
        return 0;
    }

    errno = 0;
    parsed = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
            parsed == 0 || parsed > SIZE_MAX) {
        return 0;
    }

    *result = (size_t)parsed;
    return 1;
}

int main(int argc, char *argv[]) {
    const char *mutation = DEFAULT_MUTATION;
    const char *sample = NULL;
    size_t batches = N_BATCHES;
    size_t batch_size = CIPHERTEXTS_PER_BATCH;
    int run_correctness = 0;
    int worker_mode = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--correctness") == 0) {
            run_correctness = 1;
        } else if (strcmp(argv[i], "--worker") == 0) {
            worker_mode = 1;
        } else if (strcmp(argv[i], "--mutation") == 0 && i + 1 < argc) {
            mutation = argv[++i];
        } else if (strcmp(argv[i], "--sample") == 0 && i + 1 < argc) {
            sample = argv[++i];
        } else if (strcmp(argv[i], "--batches") == 0 && i + 1 < argc) {
            if (!parse_positive_size(argv[++i], &batches)) {
                fprintf(stderr, "--batches must be a positive integer.\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--batch-size") == 0 && i + 1 < argc) {
            if (!parse_positive_size(argv[++i], &batch_size)) {
                fprintf(stderr, "--batch-size must be a positive integer.\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--help") == 0 ||
                strcmp(argv[i], "-h") == 0) {
            printf(
                "Usage: %s [--correctness] "
                "[--mutation first-bit|last-bit|random-bits] "
                "[--batches N] [--batch-size B]\n",
                argv[0]);
            printf("Compiled parameter set: %s\n", KEM_ALGORITHM_NAME);
            return EXIT_SUCCESS;
        } else {
            fprintf(stderr,
                    "Usage: %s [--correctness] "
                    "[--mutation first-bit|last-bit|random-bits] "
                    "[--batches N] [--batch-size B]\n",
                    argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (!mutation_is_supported(mutation)) {
        fprintf(stderr,
                "Unsupported mutation method: %s. Choose first-bit, "
                "last-bit, or random-bits.\n",
                mutation);
        return EXIT_FAILURE;
    }

    if (run_correctness) {
        if (worker_mode || sample != NULL) {
            fprintf(stderr, "--correctness cannot be combined with sample mode.\n");
            return EXIT_FAILURE;
        }
        return verify_correctness(mutation, batches, batch_size);
    }
    if (worker_mode) {
        if (sample != NULL) {
            fprintf(stderr, "--worker cannot be combined with --sample.\n");
            return EXIT_FAILURE;
        }
        return run_worker(batch_size);
    }
    if (sample == NULL) {
        fprintf(stderr, "A --sample value is required.\n");
        return EXIT_FAILURE;
    }
    return run_one_sample(sample, batch_size);
}