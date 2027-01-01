/*
 * ITIMER_REAL while the guest waits or makes no syscall
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * SIGALRM has to arrive when the timer expires, not when the guest makes its
 * next syscall. Each wait below runs far past the timer and has to end with
 * EINTR; the loops make no syscall at all. The rest checks what a timer that
 * runs beside the guest could get wrong: a signal after the disarm has
 * returned, one that is lost when an expired timer is armed again, one that
 * names a sender, a periodic timer that queues more than Linux does, and a call
 * just after the expiry that does not see the signal yet.
 *
 * No case fails because the host is busy: a missing SIGALRM shows as a wait
 * that runs to its timeout or a loop that runs to its end, not as a late one.
 *
 * "no-thread", "retry" and "overlap" are for elfuse with
 * ELFUSE_ITIMER_THREAD_FAULT, which test-itimer-no-thread sets. "fast-path"
 * makes the calls that test-itimer-fast-path counts in the statistics of the
 * shim.
 *
 * Syscalls exercised: setitimer(103), pselect6(72), ppoll(73), epoll_pwait(22),
 *                     nanosleep(101), clock_nanosleep(115), futex(98),
 *                     rt_sigtimedwait(137), signalfd4(74), rt_sigpending(136),
 *                     rt_sigprocmask(135), rt_sigreturn(139)
 */

#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define TIMER_US 100000
#define WAIT_S 5

static volatile sig_atomic_t alarms;

static void on_alarm(int signo)
{
    (void) signo;
    alarms++;
}

static long now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

/* setitimer, or the end of the test: with no timer a wait would only time out.
 */
static void set_timer(const struct itimerval *it, struct itimerval *old)
{
    if (setitimer(ITIMER_REAL, it, old) != 0) {
        perror("setitimer");
        exit(1);
    }
}

static void arm(long value_us, long interval_us)
{
    struct itimerval it = {
        .it_value = {value_us / 1000000, value_us % 1000000},
        .it_interval = {interval_us / 1000000, interval_us % 1000000},
    };
    set_timer(&it, NULL);
}

/* Spins on memory until @count alarms were handled. Reading the clock would not
 * do: the vDSO falls back to a syscall now and then. The bound is some seconds,
 * for a build where no alarm comes.
 */
static void spin_until_alarms(int count)
{
    for (volatile unsigned long n = 0; alarms < count && n < 4000000000UL; n++)
        ;
}

/* Spins without a syscall, which would settle an expired timer. */
static void spin_counter_us(uint64_t us)
{
    uint64_t freq, start, now;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(start));
    do {
        __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(now));
    } while (now - start < freq * us / 1000000);
}

static void spin_us(long us)
{
    long end = now_us() + us;
    while (now_us() < end)
        ;
}

static int wait_select(void)
{
    struct timeval tv = {.tv_sec = WAIT_S};
    return select(0, NULL, NULL, NULL, &tv);
}

static int wait_poll(void)
{
    return poll(NULL, 0, WAIT_S * 1000);
}

static int wait_epoll(void)
{
    struct epoll_event ev;
    int fd = epoll_create1(0);
    int rc = epoll_wait(fd, &ev, 1, WAIT_S * 1000);
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

static int wait_nanosleep(void)
{
    struct timespec ts = {.tv_sec = WAIT_S};
    return nanosleep(&ts, NULL);
}

static int wait_clock_nanosleep(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += WAIT_S;
    errno = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
    return errno ? -1 : 0;
}

static int wait_futex(void)
{
    static uint32_t word;
    struct timespec ts = {.tv_sec = WAIT_S};
    return syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, &ts, NULL, 0);
}

/* The timer is periodic, so that a host that stalls between the arm and the
 * wait loses the first alarm and not the one that ends the wait.
 */
static void test_wait(const char *name, int (*wait_call)(void))
{
    TEST(name);
    alarms = 0;
    long start = now_us();
    arm(TIMER_US, TIMER_US);
    int rc = wait_call();
    int err = errno;
    long took_us = now_us() - start;
    arm(0, 0);
    errno = err;
    EXPECT_TRUE(rc == -1 && err == EINTR && alarms >= 1 && took_us >= TIMER_US,
                "the alarm did not end the wait");
}

static void test_spin_handler(void)
{
    TEST("loop with no syscall");
    alarms = 0;
    arm(TIMER_US, 0);
    spin_until_alarms(1);
    int got = alarms;
    EXPECT_EQ(got, 1, "the handler did not run in the loop");
}

/* pause() and a loop, each ended by the default action. */
static void test_default_action(const char *name, bool spin)
{
    TEST(name);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGALRM, SIG_DFL);
        arm(TIMER_US, 0);
        for (volatile bool forever = true; forever;)
            if (!spin)
                pause();
        _exit(0);
    }
    int status = 0;
    long start = now_us();
    pid_t got;
    while ((got = waitpid(pid, &status, WNOHANG)) == 0 &&
           now_us() - start < WAIT_S * 1000000L)
        usleep(1000);
    if (got == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
    EXPECT_TRUE(
        got == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM,
        "SIGALRM did not end the child");
}

static void test_periodic(void)
{
    TEST("periodic timer in a loop");
    alarms = 0;
    long start = now_us();
    arm(10000, 10000);
    spin_until_alarms(20);
    int got = alarms;
    long took_us = now_us() - start;
    arm(0, 0);
    EXPECT_TRUE(got >= 20 && took_us >= 200000,
                "20 periods of 10 ms did not fire in the loop");
}

/* Linux starts the next period when SIGALRM is dequeued, so the periods that
 * pass while it is blocked are one signal and not a burst. One more can follow,
 * and one for each period that passes before the timer is off.
 */
static void test_periodic_blocked(void)
{
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);

    TEST("periods missed while blocked");
    alarms = 0;
    sigprocmask(SIG_BLOCK, &set, &old);
    arm(50000, 50000);
    long start = now_us();
    while (now_us() - start < 520000)
        usleep(1000);
    long open = now_us();
    sigprocmask(SIG_SETMASK, &old, NULL);
    getppid();
    getppid();
    int got = alarms;
    long periods = (now_us() - open) / 50000;
    EXPECT_TRUE(got >= 1 && got <= 2 + periods, "missed periods were queued");

    TEST("periods after the unblock");
    while (alarms < got + 2 && now_us() - open < WAIT_S * 1000000L)
        usleep(1000);
    int more = alarms - got;
    arm(0, 0);
    EXPECT_TRUE(more >= 2, "the timer stopped after the blocked periods");
}

static int take_sigtimedwait(const sigset_t *set, int fd)
{
    (void) fd;
    struct timespec limit = {.tv_sec = WAIT_S};
    return sigtimedwait(set, NULL, &limit);
}

static int take_signalfd(const sigset_t *set, int fd)
{
    (void) set;
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    struct signalfd_siginfo info;
    if (poll(&pfd, 1, WAIT_S * 1000) != 1 ||
        read(fd, &info, sizeof(info)) != sizeof(info))
        return -1;
    return (int) info.ssi_signo;
}

/* Each call that dequeues SIGALRM starts the next period, not only the delivery
 * to a handler.
 */
static void test_periodic_taken(const char *name,
                                int (*take)(const sigset_t *set, int fd))
{
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);
    sigprocmask(SIG_BLOCK, &set, &old);
    int fd = signalfd(-1, &set, SFD_CLOEXEC);

    TEST(name);
    int taken = 0;
    arm(10000, 10000);
    while (taken < 3 && take(&set, fd) == SIGALRM)
        taken++;
    arm(0, 0);
    EXPECT_EQ(taken, 3, "the timer stopped after a SIGALRM was taken");

    struct timespec none = {0};
    sigtimedwait(&set, NULL, &none);
    close(fd);
    sigprocmask(SIG_SETMASK, &old, NULL);
}

static bool see_sigtimedwait(const sigset_t *set, int fd)
{
    (void) fd;
    const struct timespec none = {0};
    return sigtimedwait(set, NULL, &none) == SIGALRM;
}

static bool see_sigpending(const sigset_t *set, int fd)
{
    (void) set, (void) fd;
    sigset_t pending;
    return sigpending(&pending) == 0 && sigismember(&pending, SIGALRM) == 1;
}

static bool see_signalfd(const sigset_t *set, int fd)
{
    (void) set;
    struct signalfd_siginfo info;
    return read(fd, &info, sizeof(info)) == sizeof(info);
}

static bool see_poll(const sigset_t *set, int fd)
{
    (void) set;
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    return poll(&pfd, 1, 0) == 1;
}

static bool see_select(const sigset_t *set, int fd)
{
    (void) set;
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    struct timeval none = {0};
    return select(fd + 1, &fds, NULL, NULL, &none) == 1;
}

static bool see_epoll(const sigset_t *set, int fd)
{
    (void) set;
    struct epoll_event ev = {.events = EPOLLIN};
    int ep = epoll_create1(0);
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
    int ready = epoll_wait(ep, &ev, 1, 0);
    close(ep);
    return ready == 1;
}

static bool see_unblock(const sigset_t *set, int fd)
{
    (void) fd;
    int before = alarms;
    sigprocmask(SIG_UNBLOCK, set, NULL);
    int after = alarms;
    sigprocmask(SIG_BLOCK, set, NULL);
    return after == before + 1;
}

/* A call just after the expiry finds the SIGALRM, or lets its handler run. Each
 * round has a signalfd of its own, as one stays ready in elfuse after another
 * call has taken the signal.
 */
static void test_expired(const char *name,
                         bool (*see)(const sigset_t *set, int fd))
{
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);
    sigprocmask(SIG_BLOCK, &set, &old);

    TEST(name);
    const struct timespec none = {0};
    int missed = 0;
    for (int i = 0; i < 2000; i++) {
        int fd = signalfd(-1, &set, SFD_CLOEXEC | SFD_NONBLOCK);
        arm(100, 0);
        spin_counter_us(110 + i % 50);
        missed += !see(&set, fd);
        arm(0, 0);
        sigtimedwait(&set, NULL, &none);
        close(fd);
    }
    if (missed)
        printf("%d of 2000 missed: ", missed);
    EXPECT_EQ(missed, 0, "the call missed an expiry that had passed");
    sigprocmask(SIG_SETMASK, &old, NULL);
}

/* A longer spin would let elfuse's host timer thread queue the signal first,
 * and the case would pass without the check at the return.
 */
static void on_alarm_expire_again(int signo)
{
    static int round;
    (void) signo;
    if (alarms++ == 0) {
        arm(100, 0);
        spin_counter_us(110 + round++ % 50);
    }
}

/* The return from the handler unblocks SIGALRM too. */
static void test_expired_in_handler(void)
{
    TEST("timer due in the handler");
    struct sigaction sa = {.sa_handler = on_alarm_expire_again}, old;
    sigaction(SIGALRM, &sa, &old);
    int missed = 0;
    for (int i = 0; i < 2000; i++) {
        alarms = 0;
        raise(SIGALRM);
        missed += alarms != 2;
        arm(0, 0);
    }
    sigaction(SIGALRM, &old, NULL);
    if (missed)
        printf("%d of 2000 missed: ", missed);
    EXPECT_EQ(missed, 0, "the handler did not run again when it returned");
}

static void test_disarm(void)
{
    TEST("no signal after the disarm");
    int late = 0;
    for (int i = 0; i < 2000; i++) {
        arm(20 + i % 50, 0);
        spin_us(20 + i % 37);
        arm(0, 0);
        int before = alarms;
        spin_us(50);
        late += alarms != before;
    }
    EXPECT_EQ(late, 0, "SIGALRM came after setitimer had returned");
}

/* An expiry that has passed sends its SIGALRM even when the next call on the
 * timer replaces it. An old value of zero says that it has passed.
 */
static void test_rearm_expired(void)
{
    TEST("expired timer armed again");
    int expired = 0, lost = 0;
    for (int i = 0; i < 200; i++) {
        struct itimerval far = {.it_value = {.tv_sec = WAIT_S}}, old;
        int before = alarms;
        arm(100, 0);
        spin_counter_us(110 + i % 50);
        set_timer(&far, &old);
        if (old.it_value.tv_sec == 0 && old.it_value.tv_usec == 0) {
            expired++;
            lost += alarms == before;
        }
        arm(0, 0);
    }
    EXPECT_TRUE(expired > 0 && lost == 0, "an expired timer sent no SIGALRM");
}

/* Linux sends the timer's SIGALRM from the kernel, not from the process. */
static void test_siginfo(void)
{
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);
    sigprocmask(SIG_BLOCK, &set, &old);

    TEST("SIGALRM comes from the kernel");
    struct timespec limit = {.tv_sec = WAIT_S};
    siginfo_t info = {0};
    arm(10000, 0);
    int got = sigtimedwait(&set, &info, &limit);
    EXPECT_TRUE(got == SIGALRM && info.si_code == SI_KERNEL &&
                    info.si_pid == 0 && info.si_uid == 0,
                "SIGALRM names a sender");
    sigprocmask(SIG_SETMASK, &old, NULL);
}

/* Without elfuse's ITIMER_REAL host thread nothing wakes sigwait at the expiry,
 * so the wait has to end by itself then and not at its 1 s recheck. The best of
 * some rounds counts, as a busy host can delay any one of them.
 */
static void test_sigwait(void)
{
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);
    sigprocmask(SIG_BLOCK, &set, NULL);

    TEST("sigwait without the thread");
    long best_us = -1;
    for (int i = 0; i < 5; i++) {
        long start = now_us();
        arm(10000, 0);
        int got = sigwaitinfo(&set, NULL);
        long took_us = now_us() - start;
        if (got == SIGALRM && (best_us < 0 || took_us < best_us))
            best_us = took_us;
    }
    EXPECT_TRUE(best_us >= 10000 && best_us < 500000,
                "a 10 ms timer did not end the wait on time");
}

/* The first timer finds no thread. The second one has to start it, as only the
 * thread can end a loop with no syscall.
 */
static void test_retry(void)
{
    TEST("the next timer starts the thread");
    alarms = 0;
    arm(60 * 1000000L, 0);
    arm(TIMER_US, 0);
    spin_until_alarms(1);
    int got = alarms;
    EXPECT_EQ(got, 1, "the handler did not run in the loop");
}

static _Atomic bool first_arms;

static void *arm_second(void *arg)
{
    (void) arg;
    while (!atomic_load_explicit(&first_arms, memory_order_acquire))
        ;
    spin_counter_us(300);
    arm(TIMER_US, 0);
    return NULL;
}

/* The second timer is armed while the start of the thread for the first one is
 * still failing, and must not count on that start.
 */
static void test_overlap(void)
{
    TEST("a timer armed during a failing start");
    alarms = 0;
    pthread_t thread;
    errno = pthread_create(&thread, NULL, arm_second, NULL);
    if (errno != 0) {
        FAIL("pthread_create");
        return;
    }
    atomic_store_explicit(&first_arms, true, memory_order_release);
    arm(TIMER_US, 0);
    pthread_join(thread, NULL);
    spin_until_alarms(1);
    int got = alarms;
    EXPECT_TRUE(got >= 1, "the handler did not run in the loop");
}

/* A timer that is armed but not due. The first one is waited for in a loop with
 * no syscall, which only the host thread can end, so that thread runs before
 * the calls are made.
 */
static void test_fast_path(void)
{
    TEST("calls beside an armed timer");
    alarms = 0;
    arm(1000, 0);
    spin_until_alarms(1);
    arm(60 * 1000000L, 0);
    long pid = getpid();
    int wrong = 0;
    for (int i = 0; i < 10000; i++)
        wrong += syscall(SYS_getpid) != pid;
    arm(0, 0);
    EXPECT_TRUE(alarms == 1 && wrong == 0, "no alarm, or a wrong pid");
}

int main(int argc, char **argv)
{
    struct sigaction sa = {.sa_handler = on_alarm};
    sigaction(SIGALRM, &sa, NULL);

    if (argc > 1 && !strcmp(argv[1], "no-thread")) {
        test_sigwait();
        SUMMARY("test-itimer-real");
        return fails ? 1 : 0;
    }
    if (argc > 1 && !strcmp(argv[1], "retry")) {
        test_retry();
        SUMMARY("test-itimer-real");
        return fails ? 1 : 0;
    }
    if (argc > 1 && !strcmp(argv[1], "overlap")) {
        test_overlap();
        SUMMARY("test-itimer-real");
        return fails ? 1 : 0;
    }
    if (argc > 1 && !strcmp(argv[1], "fast-path")) {
        test_fast_path();
        SUMMARY("test-itimer-real");
        return fails ? 1 : 0;
    }

    test_wait("select", wait_select);
    test_wait("poll", wait_poll);
    test_wait("epoll_wait", wait_epoll);
    test_wait("nanosleep", wait_nanosleep);
    test_wait("clock_nanosleep", wait_clock_nanosleep);
    test_wait("futex", wait_futex);
    test_spin_handler();
    test_default_action("pause, default action", false);
    test_default_action("loop, default action", true);
    test_periodic();
    test_periodic_blocked();
    test_periodic_taken("periods taken by sigtimedwait", take_sigtimedwait);
    test_periodic_taken("periods taken by signalfd", take_signalfd);
    test_expired("sigtimedwait polls a due timer", see_sigtimedwait);
    test_expired("sigpending after the expiry", see_sigpending);
    test_expired("signalfd read after the expiry", see_signalfd);
    test_expired("signalfd poll after the expiry", see_poll);
    test_expired("signalfd select after the expiry", see_select);
    test_expired("signalfd epoll after the expiry", see_epoll);
    test_expired("unblock after the expiry", see_unblock);
    test_expired_in_handler();
    test_disarm();
    test_rearm_expired();
    test_siginfo();

    SUMMARY("test-itimer-real");
    return fails ? 1 : 0;
}
