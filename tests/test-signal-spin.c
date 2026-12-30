/*
 * Signals to a thread that makes no syscall
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A signal kicks the vCPU out of the guest so that it can be delivered. A kick
 * that lands while the vCPU is still in the EL1 shim, on its way back from the
 * handler of the previous signal, cannot deliver there, and a loop with no
 * syscalls never gives it another chance. So the main thread spins on memory
 * alone, and a second thread sends each signal a few microseconds after the
 * last one was handled, at a delay that moves over that window.
 *
 * "syscall-loop" is the guest that test-gdbstub.sh interrupts: it runs until it
 * is killed, with a short spin after each syscall.
 *
 * Syscalls exercised: tgkill(131), rt_sigaction(134), rt_sigreturn(139),
 *                     sched_yield(124)
 */

#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define SIGNALS 20000
#define DELAY_STEPS 4000

/* A lost signal is never handled, so the limit only has to end the test, before
 * elfuse's 10 s watchdog does. It is far above any stall of a busy host.
 */
#define LIMIT_MS 5000

static _Atomic int handled;
static _Atomic bool done;
static pthread_t spinner;
static int sent, stranded;

static void on_signal(int signo)
{
    (void) signo;
    atomic_fetch_add_explicit(&handled, 1, memory_order_release);
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void *sender(void *arg)
{
    (void) arg;
    while (sent < SIGNALS && !stranded) {
        for (volatile int delay = sent * 7 % DELAY_STEPS; delay > 0; delay--)
            ;
        int before = atomic_load_explicit(&handled, memory_order_acquire);
        long start = now_ms();
        pthread_kill(spinner, SIGUSR1);
        sent++;
        while (atomic_load_explicit(&handled, memory_order_acquire) == before &&
               now_ms() - start < LIMIT_MS)
            ;
        if (atomic_load_explicit(&handled, memory_order_acquire) == before)
            stranded++;
    }
    atomic_store_explicit(&done, true, memory_order_release);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "syscall-loop")) {
        for (;;) {
            sched_yield();
            for (volatile int n = 0; n < 5000; n++)
                ;
        }
    }

    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGUSR1, &sa, NULL);
    spinner = pthread_self();

    TEST("signals to a spinning thread");
    pthread_t thread;
    errno = pthread_create(&thread, NULL, sender, NULL);
    if (errno != 0) {
        FAIL("pthread_create");
        SUMMARY("test-signal-spin");
        return 1;
    }
    while (!atomic_load_explicit(&done, memory_order_acquire))
        ;
    pthread_join(thread, NULL);
    if (stranded)
        printf("signal %d not handled in %d ms: ", sent, LIMIT_MS);
    EXPECT_TRUE(!stranded, "a signal waited for a syscall");

    SUMMARY("test-signal-spin");
    return fails ? 1 : 0;
}
