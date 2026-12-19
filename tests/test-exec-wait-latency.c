/*
 * Wait for a spawned child after the parent wrote memory
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The execve in a spawned child discards the parent's memory, and that must not
 * cost time in proportion to what the parent wrote: spawning and reaping a
 * child that exits at once is timed before and after the parent writes MAP_MIB.
 *
 * Under elfuse this needs /tmp on APFS: elsewhere the slab file cannot be
 * cloned, the child's reset falls back to memset, and the time grows although
 * nothing is wrong. The guest cannot see which path ran, so the test cannot
 * skip itself; tests/test-matrix.sh skips it when /tmp is not on APFS. It
 * cannot see the host's load either, so growth over the limit has its own exit
 * status and the runner decides whether load explains it.
 */

#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>

#include "test-harness.h"

int passes = 0, fails = 0;

extern char **environ;

#define MAP_MIB 128
#define MAP_LEN ((size_t) MAP_MIB << 20)

/* Measured at this size under elfuse: a reset that copies the pages it zeroes
 * grows the time by more than 130 ms, one that discards them by under 14 ms.
 */
#define MAX_GROWTH_MS 50.0

/* Exit status for growth over the limit; test_latency in tests/test-matrix.sh
 * reads it.
 */
#define EXIT_OVER_LIMIT 2

static double now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec * 1e3 + (double) t.tv_nsec / 1e6;
}

/* Fastest of three spawns of a child that exits at once, from before the
 * posix_spawn call to the reap. The call can return while the child is still
 * discarding the old image, so a clock started after it would miss part of
 * that.
 */
static double min_spawn_wait(char *self)
{
    double best = -1;
    for (int i = 0; i < 3; i++) {
        char *argv[] = {self, "exit", NULL};
        pid_t pid;
        int status;
        double t0 = now_ms();
        errno = posix_spawn(&pid, "/proc/self/exe", NULL, NULL, argv, environ);
        if (errno || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 0)
            return -1;
        double w = now_ms() - t0;
        if (best < 0 || w < best)
            best = w;
    }
    return best;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "exit"))
        return 0;

    double before = min_spawn_wait(argv[0]);

    volatile uint64_t *map = mmap(NULL, MAP_LEN, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    for (size_t i = 0; i < MAP_LEN / 8; i++)
        map[i] = i + 1;

    /* Measured again before it counts as growth: a loaded host can stall all
     * three spawns of one round.
     */
    double after = min_spawn_wait(argv[0]);
    if (after - before >= MAX_GROWTH_MS)
        after = min_spawn_wait(argv[0]);

    int over = 0;
    TEST("spawn time does not grow with written memory");
    if (before < 0 || after < 0) {
        FAIL("could not spawn and reap a child");
    } else if (after - before < MAX_GROWTH_MS) {
        PASS();
    } else {
        char msg[96];
        snprintf(msg, sizeof(msg), "%.1f ms before, %.1f ms after %d MiB",
                 before, after, MAP_MIB);
        FAIL(msg);
        over = 1;
    }

    SUMMARY("test-exec-wait-latency");
    return over ? EXIT_OVER_LIMIT : fails ? 1 : 0;
}
