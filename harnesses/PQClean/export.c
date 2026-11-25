#include "export.h"
#include "kem_config.h"

#include <math.h>
#include <stdio.h>

#define RESULTS_FILE "timing_results.json"

static int write_array(FILE *file, const double *values, size_t count) {
    if (fputs("[\n", file) == EOF) {
        return 0;
    }

    for (size_t i = 0; i < count; ++i) {
        if (!isfinite(values[i]) ||
                fprintf(file, "    %.9f%s\n", values[i],
                        i + 1 < count ? "," : "") < 0) {
            return 0;
        }
    }

    return fputs("  ]", file) != EOF;
}

int export_results(
    const double *valid,
    const double *invalid,
    size_t n,
    size_t b) {
    FILE *file;
    int success;

    if (valid == NULL || invalid == NULL) {
        fprintf(stderr, "Cannot export missing experiment results.\n");
        return 0;
    }

#ifdef _WIN32
    if (fopen_s(&file, RESULTS_FILE, "w") != 0) {
        file = NULL;
    }
#else
    file = fopen(RESULTS_FILE, "w");
#endif
    if (file == NULL) {
        perror("Failed to create " RESULTS_FILE);
        return 0;
    }

    success =
        fprintf(file,
                "{\n"
                "  \"algorithm\": \"%s\",\n"
                "  \"N\": %zu,\n"
                "  \"B\": %zu,\n"
                "  \"valid\": ",
                KEM_ALGORITHM_NAME, n, b) >= 0 &&
        write_array(file, valid, n) &&
        fputs(",\n  \"invalid\": ", file) != EOF &&
        write_array(file, invalid, n) &&
        fputs("\n}\n", file) != EOF;

    if (!success) {
        fprintf(stderr, "Failed to write results to " RESULTS_FILE ".\n");
    }
    if (fclose(file) != 0) {
        perror("Failed to close " RESULTS_FILE);
        success = 0;
    }
    if (!success) {
        return 0;
    }

    printf("Results saved to " RESULTS_FILE "\n");
    return 1;
}
