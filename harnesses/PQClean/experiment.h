#ifndef EXPERIMENT_H
#define EXPERIMENT_H

#include <stddef.h>

/* N is the batch count; B is the ciphertext count in each batch. */
int run(const char *mutation, size_t batches, size_t batch_size);

#endif
