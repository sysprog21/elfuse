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
 * "syscall-loop", "sleep-loop" and "threads" are guests for test-gdbstub.sh,
 * which run until they are killed. The first makes a syscall, then spins for a
 * moment. The second is in a host wait nearly all the time. The third has a
 * thread of each kind that a GDB stop has to reach.
 *
 * Syscalls exercised: tgkill(131), rt_sigaction(134), rt_sigreturn(139),
 *                     sched_yield(124), setitimer(103), nanosleep(101)
 */

#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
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

/* What test-gdbstub.sh reads from the "threads" guest, at a fixed address. */
#define SHARED_ADDR 0x10000000UL

struct shared {
    volatile uint64_t stop_here;       /* address for a breakpoint */
    volatile uint64_t alarms;          /* SIGALRMs the main thread handled */
    volatile uint64_t spins, syscalls; /* move while their threads run */
};

#define SHARED ((struct shared *) SHARED_ADDR)

static void on_alarm(int signo)
{
    (void) signo;
    SHARED->alarms++;
}

static __attribute__((noinline)) void stop_here(void)
{
    __asm__ volatile("" ::: "memory");
}

static void *breakpoint_thread(void *arg)
{
    (void) arg;
    for (;;) {
        for (volatile int n = 0; n < 3000; n++)
            ;
        stop_here();
    }
    return NULL;
}

static void *syscall_thread(void *arg)
{
    (void) arg;
    for (;;) {
        sched_yield();
        SHARED->syscalls++;
    }
    return NULL;
}

/* The main thread makes no syscall, so only a kick can bring it a SIGALRM. */
static int run_threads(void)
{
    if (mmap((void *) SHARED_ADDR, 4096, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
        return 1;

    sigset_t set, old;
    sigfillset(&set);
    pthread_t thread;
    if (pthread_sigmask(SIG_BLOCK, &set, &old) != 0 ||
        pthread_create(&thread, NULL, breakpoint_thread, NULL) != 0 ||
        pthread_create(&thread, NULL, syscall_thread, NULL) != 0)
        return 1;
    pthread_sigmask(SIG_SETMASK, &old, NULL);

    struct sigaction sa = {.sa_handler = on_alarm};
    sigaction(SIGALRM, &sa, NULL);
    const struct itimerval it = {{0, 200}, {0, 200}};
    setitimer(ITIMER_REAL, &it, NULL);
    SHARED->stop_here = (uint64_t) stop_here;
    for (;;)
        SHARED->spins++;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "threads"))
        return run_threads();

    if (argc > 1 && !strcmp(argv[1], "syscall-loop")) {
        for (;;) {
            sched_yield();
            for (volatile int n = 0; n < 5000; n++)
                ;
        }
    }

    if (argc > 1 && !strcmp(argv[1], "sleep-loop")) {
        for (;;)
            nanosleep(&(struct timespec) {.tv_sec = 1}, NULL);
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
