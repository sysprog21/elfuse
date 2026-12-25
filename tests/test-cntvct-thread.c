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
 * and that the vDSO clock uses that anchor and agrees with the system call. The
 * last cases check that a new anchor does not put the vDSO clock ahead of the
 * system call.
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
#include <ucontext.h>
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

/* parent_before and parent_after are the parent's counter before it makes the
 * anchor and after the child has ended.
 */
typedef struct {
    timer_sample_t timer, clock_read;
    int64_t clock_error_ns;
    uint64_t fastest_syscall;
    uint64_t parent_before, parent_after;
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
 * widens that interval. *read is the counter right before and after the vDSO
 * call.
 */
static int64_t vdso_clock_error_ns(clock_gettime_fn vdso_clock_gettime,
                                   timer_sample_t *read)
{
    struct timespec before, vdso, after;

    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &before) != 0)
        return INT64_MAX;
    read->first = read_cntvct();
    int err = vdso_clock_gettime(CLOCK_MONOTONIC, &vdso);
    read->second = read_cntvct();
    if (err != 0 || syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &after) != 0)
        return INT64_MAX;

    if (timespec_ns(&vdso) < timespec_ns(&before))
        return timespec_ns(&before) - timespec_ns(&vdso);
    if (timespec_ns(&vdso) > timespec_ns(&after))
        return timespec_ns(&vdso) - timespec_ns(&after);
    return 0;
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

/* Forks a child that reads its counter and its vDSO clock.
 *
 * Returns false after a FAIL.
 */
static bool sample_fork_child(clock_gettime_fn vdso_clock_gettime,
                              child_sample_t *sample)
{
    int fds[2];
    if (pipe(fds) != 0) {
        FAIL("pipe failed");
        return false;
    }

    /* The child copies the parent's anchor and cannot use an old one. Let the
     * old one expire, so that the call below makes a new one.
     */
    usleep(ANCHOR_EXPIRY_US);
    uint64_t parent_before = read_cntvct();
    struct timespec ts;
    int err = vdso_clock_gettime(CLOCK_MONOTONIC, &ts);
    pid_t pid = err == 0 ? fork() : -1;
    if (pid < 0) {
        FAIL(err != 0 ? "the parent's vDSO clock call failed" : "fork failed");
        close(fds[0]);
        close(fds[1]);
        return false;
    }
    if (pid == 0) {
        memset(sample, 0, sizeof(*sample));
        read_timer_thread(&sample->timer);

        /* The first access to the vDSO page in a new process takes as long as a
         * system call. Do it with a clock that uses and makes no anchor.
         */
        vdso_clock_gettime(CLOCK_BOOTTIME, &ts);
        sample->clock_error_ns =
            vdso_clock_error_ns(vdso_clock_gettime, &sample->clock_read);
        sample->fastest_syscall = UINT64_MAX;
        for (int i = 0; i < 100; i++) {
            uint64_t start = read_cntvct();
            syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts);
            uint64_t ticks = read_cntvct() - start;
            if (ticks < sample->fastest_syscall)
                sample->fastest_syscall = ticks;
        }
        ssize_t n = write(fds[1], sample, sizeof(*sample));
        _exit(n == (ssize_t) sizeof(*sample) ? 0 : 1);
    }

    close(fds[1]);
    ssize_t n = read(fds[0], sample, sizeof(*sample));
    close(fds[0]);

    int status = -1;
    if (waitpid(pid, &status, 0) != pid || status != 0 ||
        n != (ssize_t) sizeof(*sample)) {
        FAIL("fork child sent no sample");
        return false;
    }
    sample->parent_before = parent_before;
    sample->parent_after = read_cntvct();
    return true;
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

    /* When the child cannot use the copied anchor, the vDSO function makes the
     * system call itself and always agrees with it. So on elfuse the child's
     * first clock read has to be much faster than a system call. A pause can
     * make it slow, and a slow fork can make it too late, so try more than one
     * child.
     */
    const bool on_elfuse = running_on_elfuse();
    child_sample_t sample;
    bool too_late, fast;
    int tries = 5;
    do {
        if (!sample_fork_child(vdso_clock_gettime, &sample))
            return;
        too_late = sample.clock_read.second - sample.parent_before >=
                   MAX_ANCHOR_AGE_TICKS;
        fast = sample.clock_read.second - sample.clock_read.first <
               sample.fastest_syscall / 4;
    } while (on_elfuse && sample.timer.first != 0 &&
             sample.clock_error_ns <= MAX_CLOCK_ERROR_NS &&
             (too_late || !fast) && --tries > 0);

    expect_timer_sample("fork child vCPU", &sample.timer);

    TEST("fork child counter continues the parent's");
    EXPECT_TRUE(sample.timer.first >= sample.parent_before &&
                    sample.timer.second <= sample.parent_after,
                "child CNTVCT_EL0 outside the parent's readings");

    TEST("fork child vDSO clock uses the parent's anchor");
    char msg[96];
    if (sample.clock_error_ns == INT64_MAX) {
        FAIL("a clock call failed in the fork child");
    } else if (sample.clock_error_ns > MAX_CLOCK_ERROR_NS) {
        snprintf(msg, sizeof(msg), "vDSO clock is off by %lld ns",
                 (long long) sample.clock_error_ns);
        FAIL(msg);
    } else if (!on_elfuse || (fast && !too_late)) {
        PASS();
    } else if (too_late) {
        printf("SKIP: the child could not use the parent's clock anchor\n");
    } else if (vdso_clock_disabled(sample.fastest_syscall)) {
        printf("SKIP: --verbose or ptrace turns the vDSO clock off\n");
    } else {
        snprintf(msg, sizeof(msg),
                 "anchor not used: first read %llu ticks, system call %llu",
                 (unsigned long long) (sample.clock_read.second -
                                       sample.clock_read.first),
                 (unsigned long long) sample.fastest_syscall);
        FAIL(msg);
    }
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
    test_physical_counter_handler();
    test_fork_child_vcpu_timers();
    test_vdso_anchor("clock_gettime makes an anchor that is not ahead", false);
    test_vdso_anchor("gettimeofday makes an anchor that is not ahead", true);

    SUMMARY("test-cntvct-thread");
    return fails ? 1 : 0;
}
