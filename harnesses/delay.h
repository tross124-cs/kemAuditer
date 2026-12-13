#ifndef KEMAUDITER_DELAY_H
#define KEMAUDITER_DELAY_H

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

static inline int configured_delay_microseconds(unsigned long long *delay_us) {
    const char *value = getenv("KEMAUDITER_C_DELAY_US");
    char *end = NULL;

    if (delay_us == NULL) {
        fprintf(stderr, "Missing delay value output.\n");
        return 0;
    }
    if (value == NULL || value[0] == '\0') {
        *delay_us = 0;
        return 1;
    }
    for (const char *digit = value; *digit != '\0'; ++digit) {
        if (*digit < '0' || *digit > '9') {
            fprintf(stderr, "Invalid KEMAUDITER_C_DELAY_US microseconds value.\n");
            return 0;
        }
    }

    errno = 0;
    *delay_us = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0') {
        fprintf(stderr, "Invalid KEMAUDITER_C_DELAY_US microseconds value.\n");
        return 0;
    }
    if (*delay_us > (unsigned long long)INT_MAX * 1000ULL) {
        fprintf(
            stderr,
            "KEMAUDITER_C_DELAY_US must not exceed 2147483647000 microseconds.\n");
        return 0;
    }
    return 1;
}

static inline int delay_before_decapsulation(void) {
    unsigned long long delay_us;

    if (!configured_delay_microseconds(&delay_us)) {
        return 0;
    }
    if (delay_us == 0) {
        return 1;
    }

#ifdef _WIN32
    {
        LARGE_INTEGER frequency;
        LARGE_INTEGER start;
        LARGE_INTEGER now;
        long double target_ticks;

        if (!QueryPerformanceFrequency(&frequency) ||
                !QueryPerformanceCounter(&start)) {
            fprintf(stderr, "Failed to read the Windows performance counter.\n");
            return 0;
        }
        target_ticks = (long double)delay_us * frequency.QuadPart / 1000000.0L;
        do {
            if (!QueryPerformanceCounter(&now)) {
                fprintf(stderr, "Failed to read the Windows performance counter.\n");
                return 0;
            }
        } while ((long double)(now.QuadPart - start.QuadPart) < target_ticks);
    }
#else
    {
        struct timespec start;
        struct timespec now;
        long long target_ns = (long long)delay_us * 1000LL;

        if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
            perror("Failed to read the monotonic clock");
            return 0;
        }
        do {
            long long elapsed_ns;
            if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
                perror("Failed to read the monotonic clock");
                return 0;
            }
            elapsed_ns = (long long)(now.tv_sec - start.tv_sec) * 1000000000LL +
                         (long long)now.tv_nsec - (long long)start.tv_nsec;
        } while (elapsed_ns < target_ns);
    }
#endif
    return 1;
}

#endif
