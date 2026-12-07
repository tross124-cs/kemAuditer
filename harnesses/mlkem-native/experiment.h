#ifndef KEMAUDITER_EXPERIMENT_H
#define KEMAUDITER_EXPERIMENT_H

#include <stddef.h>

/* N is the batch count; B is the ciphertext count in each batch. */
int run_one_sample(const char *sample, size_t batch_size);
int run_worker(size_t batch_size);

#endif
