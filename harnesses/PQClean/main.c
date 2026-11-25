#include "correctness.h"
#include "experiment.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char *argv[]) {
    if (argc == 2 && strcmp(argv[1], "--correctness") == 0) {
        return verify_correctness();
    }
    if (argc != 1) {
        fprintf(stderr, "Usage: %s [--correctness]\n", argv[0]);
        return EXIT_FAILURE;
    }

    return run();
}