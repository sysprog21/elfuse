/*
 * EL0 timer counter access on cloned and forked vCPUs
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Linux exposes the virtual counter to EL0 on AArch64, and a read of the
 * physical one raises SIGILL. elfuse's vDSO fast path depends on CNTVCT_EL0, so
 * this test verifies worker vCPUs created by clone(CLONE_THREAD) and by
 * clone(CLONE_VM), and the vCPU of a fork child, get the same virtual-counter
 * configuration as the bootstrap vCPU.
 *
 * A fork child also copies the vDSO clock anchor, a counter value paired with a
 * time. The fork case checks that the child's counter continues the parent's,
 * and that the vDSO clock agrees with the system call there. The last cases
 * check that a new anchor does not put the vDSO clock ahead of the system call.
 */

#include <elf.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test-harness.h"

#if !defined(__aarch64__)
#error "test-cntvct-thread is aarch64-only"
#endif

int passes = 0, fails = 0;

/* An anchor pairs a time with a counter value read a moment later, so a delay
 * between the two reads puts the vDSO clock behind by that much.
 */
#define MAX_CLOCK_ERROR_NS 1000000

/* elfuse's vDSO clock falls back to the system call when its anchor is this
 * many counter ticks old, about 0.17 s at the 24 MHz of Apple hardware. This is
 * elfuse's own limit, so it does not follow the counter frequency.
 */
#define MAX_ANCHOR_AGE_TICKS (1ULL << 22)

/* Longer than an anchor lives. Sleep instead of waiting for the counter, which
 * may read 0 when EL0 cannot access it.
 */
#define ANCHOR_EXPIRY_US 200000

/* See test_vdso_anchor. */
#define MAX_AHEAD_NS 1500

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

/* The counter runs at 24 MHz on Apple hardware and at 62.5 MHz or 1 GHz on an
 * emulated QEMU machine.
 */
static inline uint64_t ticks_per_ms(void)
{
    uint64_t frequency;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    return frequency / 1000;
}

/* elfuse names itself as the builder of the kernel. */
static bool running_on_elfuse(void)
{
    char version[256] = "";
    FILE *f = fopen("/proc/version", "r");
    if (!f)
        return false;
    bool found = fgets(version, sizeof(version), f) &&
                 strstr(version, "(elfuse@elfuse)");
    fclose(f);
    return found;
}

static void expect_timer_sample(const char *label, const timer_sample_t *sample)
{
    char msg[128];

    /* Today elfuse's trapped-MRS fallback returns 0 for CNTVCT_EL0, so the
     * nonzero check catches missing CNTKCTL_EL1.EL0VCTEN on cloned or forked
     * vCPUs. If a CNTVCT_EL0 host fallback is added later, this regression test
     * must grow a stronger signal that EL0 direct counter access was
     * configured.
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

typedef struct {
    timer_sample_t timer;
    int64_t clock_error_ns;
    uint64_t clock_read_end;
} child_sample_t;

static int64_t timespec_ns(const struct timespec *ts)
{
    return (int64_t) ts->tv_sec * 1000000000 + ts->tv_nsec;
}

typedef int (*clock_gettime_fn)(clockid_t, struct timespec *);
typedef int (*gettimeofday_fn)(struct timeval *, void *);

/* Static glibc before 2.31 does not set up its vDSO pointers, so
 * clock_gettime() in this binary can be the system call. Find the vDSO function
 * in the image itself.
 */
static void *find_vdso_function(const char *name)
{
    uintptr_t base = getauxval(AT_SYSINFO_EHDR);
    if (!base)
        return NULL;

    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *) base;
    const Elf64_Shdr *shdr = (const Elf64_Shdr *) (base + ehdr->e_shoff);
    for (int i = 0; i < ehdr->e_shnum; i++) {
        if (shdr[i].sh_type != SHT_DYNSYM)
            continue;
        const Elf64_Sym *sym = (const Elf64_Sym *) (base + shdr[i].sh_offset);
        const char *str =
            (const char *) (base + shdr[shdr[i].sh_link].sh_offset);
        for (size_t n = 0; n < shdr[i].sh_size / sizeof(*sym); n++)
            if (!strcmp(str + sym[n].st_name, name))
                return (void *) (base + sym[n].st_value);
    }
    return NULL;
}

/* How far the vDSO CLOCK_MONOTONIC lies outside two system calls around it, 0
 * when it is between them, INT64_MAX when a call fails. Being descheduled only
 * widens that interval. *read_end is the counter right after the vDSO call.
 */
static int64_t vdso_clock_error_ns(clock_gettime_fn vdso_clock_gettime,
                                   uint64_t *read_end)
{
    struct timespec before, vdso, after;

    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &before) != 0)
        return INT64_MAX;
    int err = vdso_clock_gettime(CLOCK_MONOTONIC, &vdso);
    *read_end = read_cntvct();
    if (err != 0 || syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &after) != 0)
        return INT64_MAX;

    if (timespec_ns(&vdso) < timespec_ns(&before))
        return timespec_ns(&before) - timespec_ns(&vdso);
    if (timespec_ns(&vdso) > timespec_ns(&after))
        return timespec_ns(&vdso) - timespec_ns(&after);
    return 0;
}

static void test_fork_child_vcpu_timers(void)
{
    TEST("fork child vCPU EL0 timers");

    clock_gettime_fn vdso_clock_gettime =
        (clock_gettime_fn) find_vdso_function("__kernel_clock_gettime");
    if (!vdso_clock_gettime) {
        FAIL("no __kernel_clock_gettime in the vDSO");
        return;
    }

    child_sample_t sample = {0};
    int fds[2];
    if (pipe(fds) != 0) {
        FAIL("pipe failed");
        return;
    }

    uint64_t parent_before = read_cntvct();

    /* The first vDSO call makes the anchor that the child copies. An old anchor
     * is not used, so make it right before the fork.
     */
    struct timespec ts;
    if (vdso_clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        FAIL("the parent's vDSO clock call failed");
        close(fds[0]);
        close(fds[1]);
        return;
    }

    pid_t pid = fork();
    if (pid < 0) {
        FAIL("fork failed");
        close(fds[0]);
        close(fds[1]);
        return;
    }
    if (pid == 0) {
        read_timer_thread(&sample.timer);
        sample.clock_error_ns =
            vdso_clock_error_ns(vdso_clock_gettime, &sample.clock_read_end);
        ssize_t n = write(fds[1], &sample, sizeof(sample));
        _exit(n == (ssize_t) sizeof(sample) ? 0 : 1);
    }

    close(fds[1]);
    ssize_t n = read(fds[0], &sample, sizeof(sample));
    close(fds[0]);

    int status = -1;
    if (waitpid(pid, &status, 0) != pid || status != 0 ||
        n != (ssize_t) sizeof(sample)) {
        FAIL("fork child sent no sample");
        return;
    }

    uint64_t parent_after = read_cntvct();
    expect_timer_sample("fork child vCPU", &sample.timer);

    TEST("fork child counter continues the parent's");
    EXPECT_TRUE(sample.timer.first >= parent_before &&
                    sample.timer.second <= parent_after,
                "child CNTVCT_EL0 outside the parent's readings");

    /* On elfuse, a match proves something only when the child could use the
     * copied anchor. After a slow fork, or when the child's counter reads 0,
     * the vDSO function makes the system call itself and always agrees with it.
     * It does so too under elfuse --verbose, which this check cannot tell
     * apart.
     */
    TEST("fork child vDSO clock matches the system call");
    if (sample.clock_error_ns == INT64_MAX) {
        FAIL("a clock call failed in the fork child");
    } else if (sample.clock_error_ns > MAX_CLOCK_ERROR_NS) {
        char msg[96];
        snprintf(msg, sizeof(msg), "vDSO clock is off by %lld ns",
                 (long long) sample.clock_error_ns);
        FAIL(msg);
    } else if (running_on_elfuse() &&
               sample.clock_read_end - parent_before >= MAX_ANCHOR_AGE_TICKS) {
        printf("SKIP: the child could not use the parent's clock anchor\n");
    } else {
        PASS();
    }
}

/* elfuse answers getpid inside the guest, except while it traces the calls
 * (--verbose) or owes a thread a ptrace stop. The vDSO clock then makes the
 * system call each time too, so a slow getpid shows that a slow clock read says
 * nothing about the anchor.
 */
static bool vdso_clock_disabled(uint64_t fastest_syscall)
{
    uint64_t fastest = UINT64_MAX;
    for (int i = 0; i < 100; i++) {
        uint64_t start = read_cntvct();
        syscall(SYS_getpid);
        uint64_t ticks = read_cntvct() - start;
        if (ticks < fastest)
            fastest = ticks;
    }
    return fastest >= fastest_syscall / 4;
}

/* An anchor that pairs a time with an older counter value runs ahead of the
 * system clock, and the clock steps back when elfuse renews it. elfuse does so
 * at the first vDSO call after MAX_ANCHOR_AGE_TICKS. Each round lets the named
 * function make a new anchor, then reads the vDSO clock and the system call in
 * turn: the system call must not return an earlier time.
 *
 * MAX_AHEAD_NS is 1 us because macOS returns whole microseconds, plus 0.5 us
 * because the vDSO clock gets ahead of a host clock that macOS slows, by up to
 * 500 ppm, to correct the time. That error grows with the age of the anchor, so
 * a pair counts only when it ended within 1 ms of the start of the round.
 *
 * Without a new anchor the vDSO function makes the system call itself, and the
 * two always agree. So on elfuse the first clock read of a round, right after
 * the named function, has to be much faster than a system call. One fast read
 * in all rounds is enough, because elfuse drops an anchor when the host pauses
 * while it is made.
 */
static void test_vdso_anchor(const char *label, bool use_gettimeofday)
{
    TEST(label);

    clock_gettime_fn vdso_clock_gettime =
        (clock_gettime_fn) find_vdso_function("__kernel_clock_gettime");
    gettimeofday_fn vdso_gettimeofday =
        (gettimeofday_fn) find_vdso_function("__kernel_gettimeofday");
    if (!vdso_clock_gettime || !vdso_gettimeofday) {
        FAIL("vDSO function not found");
        return;
    }

    const uint64_t max_compare_ticks = ticks_per_ms();
    uint64_t fastest_first_read = UINT64_MAX, fastest_syscall = UINT64_MAX;
    int64_t worst = INT64_MIN;
    for (int round = 0; round < 6; round++) {
        struct timespec vdso, sys;
        struct timeval tv;
        usleep(ANCHOR_EXPIRY_US);

        uint64_t start = read_cntvct();
        int err = use_gettimeofday ? vdso_gettimeofday(&tv, NULL)
                                   : vdso_clock_gettime(CLOCK_MONOTONIC, &vdso);
        for (int i = 0; err == 0 && i < 1000; i++) {
            uint64_t t0 = read_cntvct();
            err = vdso_clock_gettime(CLOCK_MONOTONIC, &vdso);
            uint64_t t1 = read_cntvct();
            if (err == 0)
                err = (int) syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &sys);
            uint64_t t2 = read_cntvct();
            if (err != 0)
                break;
            if (i == 0 && t1 - t0 < fastest_first_read)
                fastest_first_read = t1 - t0;
            if (t2 - t1 < fastest_syscall)
                fastest_syscall = t2 - t1;
            /* A pause before or inside the pair makes it too late to count. */
            if (t2 - start > max_compare_ticks)
                break;
            int64_t ahead = timespec_ns(&vdso) - timespec_ns(&sys);
            if (ahead > worst)
                worst = ahead;
        }
        if (err != 0) {
            FAIL("a clock call failed");
            return;
        }
    }

    if (worst > MAX_AHEAD_NS) {
        char msg[96];
        snprintf(msg, sizeof(msg), "vDSO clock is ahead by %lld ns",
                 (long long) worst);
        FAIL(msg);
    } else if (running_on_elfuse() &&
               fastest_first_read >= fastest_syscall / 4) {
        if (vdso_clock_disabled(fastest_syscall)) {
            printf("SKIP: --verbose or ptrace turns the vDSO clock off\n");
            return;
        }
        char msg[96];
        snprintf(msg, sizeof(msg),
                 "no new anchor: first read %llu ticks, system call %llu",
                 (unsigned long long) fastest_first_read,
                 (unsigned long long) fastest_syscall);
        FAIL(msg);
    } else if (worst == INT64_MIN) {
        printf("SKIP: every round was paused right after the new anchor\n");
    } else {
        PASS();
    }
}

int main(void)
{
    printf(
        "test-cntvct-thread: EL0 timer tests on cloned and forked vCPUs\n\n");

    test_main_vcpu_timers();
    test_clone_thread_vcpu_timers();
    test_clone_vm_vcpu_timers();
    test_physical_counter();
    test_fork_child_vcpu_timers();
    test_vdso_anchor("clock_gettime makes an anchor that is not ahead", false);
    test_vdso_anchor("gettimeofday makes an anchor that is not ahead", true);

    SUMMARY("test-cntvct-thread");
    return fails ? 1 : 0;
}
