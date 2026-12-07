#ifndef EXPERIMENT_H
#define EXPERIMENT_H

#include <stddef.h>

int run_one_sample(const char *sample, size_t batch_size);
int run_worker(size_t batch_size);

#endif
