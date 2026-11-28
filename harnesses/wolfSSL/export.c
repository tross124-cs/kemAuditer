#include "export.h"

#include "kem_config.h"

#include <math.h>
#include <stdio.h>

#ifdef _WIN32
#include <windows.h>
#define RESULTS_FILE_FORMAT \
    "results\\timing_results_%s_ml-kem-%d_%s_n%zu_b%zu.json"
#else
#include <errno.h>
#include <sys/stat.h>
#define RESULTS_FILE_FORMAT \
    "results/timing_results_%s_ml-kem-%d_%s_n%zu_b%zu.json"
#endif

#define RESULTS_DIRECTORY "results"

/* Create results/ if needed, and reject a non-directory with that name. */
static int ensure_results_directory(void) {
#ifdef _WIN32
    DWORD attributes;

    if (CreateDirectoryA(RESULTS_DIRECTORY, NULL)) {
        return 1;
    }
    if (GetLastError() != ERROR_ALREADY_EXISTS) {
        return 0;
    }
    attributes = GetFileAttributesA(RESULTS_DIRECTORY);
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
    struct stat status;

    if (mkdir(RESULTS_DIRECTORY, 0777) == 0) {
        return 1;
    }
    if (errno != EEXIST || stat(RESULTS_DIRECTORY, &status) != 0) {
        return 0;
    }
    return S_ISDIR(status.st_mode);
#endif
}

/* Write one raw timing series as a JSON numeric array. */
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

/* Export metadata and per-batch valid/invalid timing samples to JSON. */
int export_results(
    const double *valid,
    const double *invalid,
    size_t batches,
    size_t batch_size,
    const char *mutation) {
    FILE *file;
    int success;
    int path_length;
    char results_file[192];

    if (valid == NULL || invalid == NULL || mutation == NULL) {
        fprintf(stderr, "Cannot export missing experiment results.\n");
        return 0;
    }
    if (!ensure_results_directory()) {
        fprintf(stderr, "Failed to create or access the results directory.\n");
        return 0;
    }

    path_length = snprintf(
        results_file,
        sizeof(results_file),
        RESULTS_FILE_FORMAT,
        KEM_LIBRARY_NAME,
        MLK_CONFIG_PARAMETER_SET,
        mutation,
        batches,
        batch_size);
    if (path_length < 0 || (size_t)path_length >= sizeof(results_file)) {
        fprintf(stderr, "Results file path is too long.\n");
        return 0;
    }

#ifdef _MSC_VER
    if (fopen_s(&file, results_file, "w") != 0) {
        file = NULL;
    }
#else
    file = fopen(results_file, "w");
#endif
    if (file == NULL) {
        perror("Failed to create results file");
        return 0;
    }

    success =
        fprintf(file,
                "{\n"
                "  \"algorithm\": \"%s\",\n"
                "  \"library\": \"%s\",\n"
                "  \"level\": %d,\n"
                "  \"mutation\": \"%s\",\n"
                "  \"N\": %zu,\n"
                "  \"B\": %zu,\n"
                "  \"valid\": ",
                KEM_ALGORITHM_NAME,
                KEM_LIBRARY_NAME,
                MLK_CONFIG_PARAMETER_SET,
                mutation,
                batches,
                batch_size) >= 0 &&
        write_array(file, valid, batches) &&
        fputs(",\n  \"invalid\": ", file) != EOF &&
        write_array(file, invalid, batches) &&
        fputs("\n}\n", file) != EOF;

    if (!success) {
        fprintf(stderr, "Failed to write results to %s.\n", results_file);
    }
    if (fclose(file) != 0) {
        perror("Failed to close results file");
        success = 0;
    }
    if (!success) {
        return 0;
    }

    printf("Results saved to %s\n", results_file);
    return 1;
}