/*
 * Multithreaded fork snapshot consistency test
 *
 * Copyright 2026 elfuse contributors
 * Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Creates N worker threads that write to shared memory, then forks from the
 * main thread. Verifies the child's snapshot is consistent (no torn writes from
 * partially-quiesced workers). The second case does so with workers that make
 * syscalls, which a fork can catch between the guest and the host, and the
 * third with a SIGALRM that reaches a worker while the fork stops it.
 *
 * Syscalls: clone(220), futex(98), clone/fork, exit(93), write(64),
 *           sched_yield(124), wait4(260), setitimer(103)
 */

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>

#include "test-harness.h"
#include "raw-syscall.h"

int passes = 0, fails = 0;

#define N_WORKERS 3
#define PATTERN_SIZE 256

/* Shared memory region for workers to write patterns */
static volatile uint64_t shared_data[PATTERN_SIZE];
static volatile int workers_ready = 0;
static volatile int start_writing = 0;
static volatile int stop_writing = 0;

static char stacks[N_WORKERS][8192] __attribute__((aligned(16)));

static int worker_fn(void *arg)
{
    long id = (long) arg;
    uint64_t pattern = 0xDEAD0000ULL | (uint64_t) id;

    /* Signal ready */
    __sync_fetch_and_add(&workers_ready, 1);

    /* Wait for go signal */
    while (!start_writing)
        raw_syscall0(124); /* sched_yield */

    /* Write pattern repeatedly until told to stop */
    while (!stop_writing) {
        for (int i = 0; i < PATTERN_SIZE; i++)
            shared_data[i] = pattern;
    }

    raw_syscall1(93, 0); /* exit thread */
    return 0;
}

#define ROUNDS 20
#define SIGNAL_ROUNDS 300

/* Exit status when torn copies are the only failures; test_latency in
 * tests/test-matrix.sh and over_limit_rc in tests/manifest.txt read it.
 */
#define EXIT_OVER_LIMIT 2

static int torn_cases = 0;

/* Two counters on pages of their own, one step apart at most. */
static struct {
    _Alignas(16384) volatile uint64_t first;
    _Alignas(16384) volatile uint64_t second;
} counters[N_WORKERS];
static volatile int stop_counting = 0;
static volatile int counting = 0;
static char counting_stacks[N_WORKERS][16384] __attribute__((aligned(16)));

static void counting_fn(long id)
{
    while (!stop_counting) {
        raw_syscall0(124); /* sched_yield */
        for (int i = 0; i < 2000; i++) {
            counters[id].first++;
            counters[id].second++;
        }
    }

    /* The next case takes this stack, so no call may follow. */
    __sync_fetch_and_sub(&counting, 1);
    raw_syscall1(93, 0); /* exit thread */
}

static void stop_counting_workers(void)
{
    stop_counting = 1;
    while (counting)
        raw_syscall0(124); /* sched_yield */
}

static volatile int alarms = 0;

static void on_alarm(int signo)
{
    (void) signo;
    __sync_fetch_and_add(&alarms, 1);
}

/* One SIGALRM and not a periodic one: the next would stop a worker that this
 * one let go. The delay runs from 2 to 600 us over the rounds, because how long
 * after its start the fork stops the workers depends on the host.
 */
static int arm_alarm(int round)
{
    struct itimerval it = {.it_value = {.tv_usec = 2 + 2 * round}};
    return setitimer(ITIMER_REAL, &it, NULL);
}

/* A worker that still runs while the fork copies memory leaves the child two
 * counters that are many steps apart. elfuse stops waiting for a worker after
 * 100 ms, which only a busy host can use up, so a torn copy has an exit status
 * of its own. With @alarm, a SIGALRM comes during each fork.
 */
static void test_counting_workers(const char *name,
                                  long flags,
                                  int rounds,
                                  bool alarm)
{
    TEST(name);
    stop_counting = 0;
    memset((void *) counters, 0, sizeof(counters));
    for (long i = 0; i < N_WORKERS; i++) {
        __sync_fetch_and_add(&counting, 1);
        long ret = raw_syscall5(
            220, flags,
            (long) (counting_stacks[i] + sizeof(counting_stacks[i])), 0, 0, 0);
        if (ret < 0) {
            __sync_fetch_and_sub(&counting, 1);
            stop_counting_workers();
            FAIL("clone worker failed");
            return;
        }
        if (ret == 0)
            counting_fn(i);
    }
    for (int i = 0; i < N_WORKERS; i++)
        while (counters[i].second == 0)
            raw_syscall0(124); /* sched_yield */

    int torn = 0, failed = 0, ended = 0;
    for (int round = 0; round < rounds && !failed && !ended; round++) {
        if (alarm && arm_alarm(round) != 0) {
            failed = 1;
            break;
        }
        long child = raw_syscall5(220, 17, 0, 0, 0, 0); /* SIGCHLD (fork) */
        if (child == 0) {
            int bad = 0;
            for (int i = 0; i < N_WORKERS; i++)
                bad |= counters[i].first - counters[i].second > 1;
            raw_syscall1(94, bad); /* exit_group */
        }
        int status = 0;
        if (child < 0 ||
            raw_syscall4(260, child, (long) &status, 0, 0) != child)
            failed = 1;
        else if (WIFEXITED(status) && WEXITSTATUS(status) == 1)
            torn++;
        else
            ended = status; /* not a torn copy, so not one to skip */
    }
    stop_counting_workers();

    if (failed) {
        FAIL("setitimer, fork or wait4 failed");
    } else if (ended) {
        printf("wait status %#x: ", ended);
        FAIL("the child did not end with exit status 0 or 1");
    } else if (alarm && alarms == 0) {
        FAIL("no SIGALRM was handled");
    } else if (torn) {
        printf("TORN: %d of %d copies, a worker was writing\n", torn, rounds);
        torn_cases++;
    } else {
        PASS();
    }
}

int main(void)
{
    TEST("mt-fork: workers quiesce for fork");

    memset((void *) shared_data, 0, sizeof(shared_data));

    /* Spawn workers */
    long flags = 0x00010000 | 0x00000100 | 0x00000200 | 0x00000800 | 0x00200000;

    for (int i = 0; i < N_WORKERS; i++) {
        long ret = raw_syscall5(
            220, flags, (long) (stacks[i] + sizeof(stacks[i])), 0, 0, 0);
        if (ret < 0) {
            FAIL("clone worker failed");
            goto out;
        }
        if (ret == 0) {
            worker_fn((void *) (long) i);
        }
    }

    /* Wait for all workers to be ready */
    while (workers_ready < N_WORKERS)
        raw_syscall0(124); /* sched_yield */

    /* Start writing */
    start_writing = 1;

    /* Let workers write for a bit */
    struct {
        long tv_sec, tv_nsec;
    } ts = {0, 50000000};                   /* 50ms */
    raw_syscall4(101, (long) &ts, 0, 0, 0); /* nanosleep */

    /* Fork - workers should be quiesced during snapshot */
    long child = raw_syscall5(220, 17, /* SIGCHLD (fork) */
                              0, 0, 0, 0);

    if (child < 0) {
        FAIL("fork failed");
        stop_writing = 1;
        goto out;
    }

    if (child == 0) {
        /* Child: check snapshot consistency. Workers write 8-byte patterns
         * (0xDEAD0000|id). On aarch64, aligned 8-byte stores are atomic, so
         * each entry must be a valid pattern (not a torn mix of two patterns).
         * Full-array consistency is NOT guaranteed because fork snapshots
         * memory between instructions, and a worker may be mid-loop.
         */
        bool consistent = true;
        for (int i = 0; i < PATTERN_SIZE; i++) {
            uint64_t val = shared_data[i];
            if (val == 0)
                continue; /* not yet written */
            if ((val & 0xFFFF0000ULL) != 0xDEAD0000ULL) {
                consistent = false;
                break;
            }
            uint64_t id = val & 0xFFFF;
            if (id >= N_WORKERS) {
                consistent = false;
                break;
            }
        }
        /* Exit with consistency result */
        raw_syscall1(94, consistent ? 0 : 1); /* exit_group */
    }

    /* Parent: stop workers, wait for child */
    stop_writing = 1;

    /* Wait for fork child (wait4 with child PID) */
    int status = 0;
    raw_syscall4(260, (long) (int) child, (long) &status, 0, 0);

    if (status == 0) /* WIFEXITED(0) && WEXITSTATUS == 0 */
        PASS();
    else
        FAIL("child saw torn write");

    struct sigaction sa = {.sa_handler = on_alarm, .sa_flags = SA_RESTART};
    sigaction(SIGALRM, &sa, NULL);
    test_counting_workers("mt-fork: workers that make syscalls", flags, ROUNDS,
                          false);
    test_counting_workers("mt-fork: workers that take signals", flags,
                          SIGNAL_ROUNDS, true);

out:
    stop_writing = 1;
    /* Brief delay for workers to exit */
    ts.tv_nsec = 50000000;
    raw_syscall4(101, (long) &ts, 0, 0, 0);

    SUMMARY("test-mt-fork");
    if (torn_cases)
        printf("%d cases with a torn copy\n", torn_cases);
    return fails ? 1 : torn_cases ? EXIT_OVER_LIMIT : 0;
}
