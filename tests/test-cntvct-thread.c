/*
 * EL0 timer counter access on cloned vCPUs
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Linux exposes the virtual counter to EL0 on AArch64, and a read of the
 * physical one raises SIGILL. elfuse's vDSO fast path depends on CNTVCT_EL0, so
 * this test verifies worker vCPUs created by clone(CLONE_THREAD) and by
 * clone(CLONE_VM) get the same virtual-counter configuration as the bootstrap
 * vCPU.
 */

#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include "test-harness.h"

#if !defined(__aarch64__)
#error "test-cntvct-thread is aarch64-only"
#endif

int passes = 0, fails = 0;

typedef struct {
    uint64_t first;
    uint64_t second;
} timer_sample_t;

static inline uint64_t read_cntvct(void)
{
    uint64_t value;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(value));
    return value;
}

static void expect_timer_sample(const char *label, const timer_sample_t *sample)
{
    char msg[128];

    /* Today elfuse's trapped-MRS fallback returns 0 for CNTVCT_EL0, so the
     * nonzero check catches missing CNTKCTL_EL1.EL0VCTEN on cloned vCPUs. If a
     * CNTVCT_EL0 host fallback is added later, this regression test must grow a
     * stronger signal that EL0 direct counter access was configured.
     */
    snprintf(msg, sizeof(msg), "%s CNTVCT_EL0 was zero or non-monotonic",
             label);
    EXPECT_TRUE(sample->first != 0 && sample->second >= sample->first, msg);
}

static void *read_timer_thread(void *arg)
{
    timer_sample_t *sample = (timer_sample_t *) arg;

    sample->first = read_cntvct();
    sample->second = read_cntvct();

    return NULL;
}

static void test_main_vcpu_timers(void)
{
    TEST("main vCPU EL0 timers");

    timer_sample_t sample = {0};
    sample.first = read_cntvct();
    sample.second = read_cntvct();
    expect_timer_sample("main vCPU", &sample);
}

static void test_clone_thread_vcpu_timers(void)
{
    TEST("clone(CLONE_THREAD) vCPU EL0 timers");

    timer_sample_t sample = {0};
    pthread_t thread;
    int err = pthread_create(&thread, NULL, read_timer_thread, &sample);
    if (err != 0) {
        FAIL("pthread_create failed");
        return;
    }

    err = pthread_join(thread, NULL);
    if (err != 0) {
        FAIL("pthread_join failed");
        return;
    }

    expect_timer_sample("clone(CLONE_THREAD) vCPU", &sample);
}

static int read_timer_vm_child(void *arg)
{
    read_timer_thread(arg);
    return 0;
}

/* CLONE_VM without CLONE_THREAD: a child process that shares this memory. */
static void test_clone_vm_vcpu_timers(void)
{
    TEST("clone(CLONE_VM) vCPU EL0 timers");

    static _Alignas(16) char stack[64 * 1024];
    timer_sample_t sample = {0};
    pid_t pid = clone(read_timer_vm_child, stack + sizeof(stack),
                      CLONE_VM | SIGCHLD, &sample);
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0) {
        FAIL("clone or waitpid failed");
        return;
    }

    expect_timer_sample("clone(CLONE_VM) vCPU", &sample);
}

/* EL0 has no access to the physical counter: the read raises SIGILL. A child
 * reads it, so the default action ends the child and not the test.
 */
static void test_physical_counter(void)
{
    TEST("CNTPCT_EL0 read raises SIGILL");

    pid_t pid = fork();
    if (pid == 0) {
        __asm__ volatile("mrs xzr, cntpct_el0");
        _exit(0);
    }

    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) {
        FAIL("fork or waitpid failed");
        return;
    }
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGILL,
                "the read did not end the child with SIGILL");
}

static volatile sig_atomic_t sigill_count;
static siginfo_t sigill_info;

static void skip_sigill(int sig, siginfo_t *info, void *context)
{
    (void) sig;
    sigill_count++;
    sigill_info = *info;
    ((ucontext_t *) context)->uc_mcontext.pc += 4;
}

/* Skips one SIGILL. SA_RESETHAND restores the default action on delivery, so
 * another one ends the test.
 */
static void skip_next_sigill(void)
{
    struct sigaction sa = {
        .sa_sigaction = skip_sigill,
        .sa_flags = SA_SIGINFO | SA_RESETHAND,
    };
    sigill_count = 0;
    sigaction(SIGILL, &sa, NULL);
}

static bool got_sigill_at(uint64_t pc)
{
    signal(SIGILL, SIG_DFL); /* the read may have raised none */
    return sigill_count == 1 && sigill_info.si_code == ILL_ILLOPC &&
           (uint64_t) sigill_info.si_addr == pc;
}

/* Reads a counter into x3. *pc is the address of the read, and *x3 the register
 * after it.
 */
#define READ_COUNTER_X3(reg, pc, x3) \
    __asm__ volatile(                \
        "mov x3, #0x5a\n"            \
        "adr %0, 1f\n"               \
        "1: mrs x3, " reg            \
        "\n"                         \
        "mov %1, x3\n"               \
        : "=&r"(*(pc)), "=&r"(*(x3)) \
        :                            \
        : "x3", "memory")

/* The signal names the read itself, and the read leaves its register alone. */
static void test_physical_counter_handler(void)
{
    uint64_t pc, x3;

    TEST("CNTPCT_EL0 read into x3 reaches a SIGILL handler");
    skip_next_sigill();
    READ_COUNTER_X3("cntpct_el0", &pc, &x3);
    EXPECT_TRUE(got_sigill_at(pc) && x3 == 0x5a,
                "no SIGILL, or wrong si_code, si_addr or x3");

    /* CNTPCTSS_EL0, by number for old assemblers. Without FEAT_ECV it is an
     * undefined register, which raises the same signal.
     */
    TEST("CNTPCTSS_EL0 read into x3 reaches a SIGILL handler");
    skip_next_sigill();
    READ_COUNTER_X3("s3_3_c14_c0_5", &pc, &x3);
    EXPECT_TRUE(got_sigill_at(pc) && x3 == 0x5a,
                "no SIGILL, or wrong si_code, si_addr or x3");
}

int main(void)
{
    printf("test-cntvct-thread: EL0 timer cloned vCPU tests\n\n");

    test_main_vcpu_timers();
    test_clone_thread_vcpu_timers();
    test_clone_vm_vcpu_timers();
    test_physical_counter();
    test_physical_counter_handler();

    SUMMARY("test-cntvct-thread");
    return fails ? 1 : 0;
}
