/*
 * AWS-LC harness entry point.
 *
 * Recommended usage from this directory in a Visual Studio Developer
 * PowerShell:
 *   python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
 *
 * main.py builds AWS-LC and this executable, runs --correctness first, and
 * starts the timing experiment only if correctness succeeds. The executable
 * also accepts --correctness, --mutation, --batches, and --batch-size when
 * invoked directly.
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

/* Parse a positive decimal size without accepting signs or trailing text. */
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

/* Print the supported command-line options for the executable. */
static void print_usage(const char *program) {
    fprintf(stderr,
            "Usage: %s [--worker] [--sample valid|invalid-first-bit|"
            "invalid-last-bit|invalid-random-bits] [--batch-size B] "
            "[--correctness --mutation METHOD --batches N]\n",
            program);
}

/*
 * Select the requested mutation and workload, then run either correctness or
 * timing. The Python entry point runs these modes in the required order.
 */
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
            print_usage(argv[0]);
            printf("Compiled parameter set: %s\n", KEM_ALGORITHM_NAME);
            return EXIT_SUCCESS;
        } else {
            print_usage(argv[0]);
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
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
    return run_one_sample(sample, batch_size);
}