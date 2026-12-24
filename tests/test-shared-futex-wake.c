/*
 * A futex on shared memory is woken from another process
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A process-shared semaphore or lock parks its waiter on a word in a MAP_SHARED
 * mapping and is released from another process. Python's multiprocessing.Pool
 * hangs at exit without it. The word is shared either by a mapping inherited
 * across fork or by each process mapping the same file.
 *
 * Linux keys such a futex by the page behind the word, so FUTEX_WAKE finds the
 * waiter whether or not the word changed, and returns how many it woke. With
 * FUTEX_PRIVATE_FLAG on both sides nothing crosses. A waiter on such a word is
 * still met by every futex operation of its own process.
 */

#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

/* Exit status when late rounds are the only failures; test_latency in
 * tests/test-matrix.sh and over_limit_rc in tests/manifest.txt read it.
 */
#define EXIT_OVER_LIMIT 2

static int late_cases = 0;

static void *map_shared(int fd)
{
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                   MAP_SHARED | (fd < 0 ? MAP_ANONYMOUS : 0), fd, 0);
    return p == MAP_FAILED ? NULL : p;
}

static long futex(volatile uint32_t *word,
                  int op,
                  uint32_t val,
                  const struct timespec *ts)
{
    return syscall(SYS_futex, word, op, val, ts, NULL, 0);
}

static int64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t) t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* In a child: wait on *word while it is 0, for 5 s at most, and exit with 0
 * when the wait returned 0, else with 10, or 11 when it timed out.
 */
static void child_wait(volatile uint32_t *word, int op)
{
    struct timespec ts = {.tv_sec = 5};
    long rc = futex(word, op, 0, &ts);
    _exit(rc == 0 ? 0 : errno == ETIMEDOUT ? 11 : 10);
}

/* Wake one waiter at *word every 20 ms until @want were woken or 5 s passed.
 * The word is left as it is, so only a wake that finds the waiter ends its
 * wait.
 *
 * Returns the number woken.
 */
static long wake_until(volatile uint32_t *word, int op, long want)
{
    long woken = 0;
    for (int64_t end = now_ms() + 5000; woken < want && now_ms() < end;) {
        long rc = futex(word, op, 1, NULL);
        if (rc < 0)
            return rc;
        woken += rc;
        if (woken < want)
            usleep(20 * 1000);
    }
    return woken;
}

/* Give a child that is about to wait time to sleep on the word. elfuse ends
 * that sleep and starts the next every 100 ms, and a wake between the two finds
 * nobody, so this ends halfway through a sleep.
 */
static void let_it_park(void)
{
    usleep(250 * 1000);
}

/* Whether @child exited with @status. */
static int reaped_with(pid_t child, int status)
{
    int st = 0;
    return waitpid(child, &st, 0) == child && WIFEXITED(st) &&
           WEXITSTATUS(st) == status;
}

/* Publish @value as *@stage, with everything written before it. */
static void set_stage(volatile uint32_t *stage, uint32_t value)
{
    __atomic_store_n(stage, value, __ATOMIC_RELEASE);
}

/* Wait until *@stage reaches @want, for 5 s at most. What its writer wrote
 * before set_stage is then visible here.
 *
 * Returns whether it did.
 */
static int await_stage(volatile uint32_t *stage, uint32_t want)
{
    for (int64_t end = now_ms() + 5000;
         __atomic_load_n(stage, __ATOMIC_ACQUIRE) < want;) {
        if (now_ms() >= end)
            return 0;
        usleep(1000);
    }
    return 1;
}

/* Kill and reap @child, which a case gives up on. */
static void abandon(pid_t child)
{
    if (child > 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }
}

/* Reap both children, whatever the first one did.
 *
 * Returns whether each exited with 0.
 */
static int both_reaped(pid_t a, pid_t b)
{
    int a_ok = a > 0 && reaped_with(a, 0);
    int b_ok = b > 0 && reaped_with(b, 0);
    return a_ok && b_ok;
}

/* Rounds of a wake that has to arrive at once. A waiter asleep on a shared word
 * also returns at its next re-park, every 100 ms, so the wake comes
 * WAKE_AFTER_MS into the wait, 20 ms after a re-park: one that only the next
 * re-park sees takes about 80 ms. A round counts as late past LATE_MS, which
 * leaves a loaded host or an emulated guest time to schedule the waiter, and a
 * case is over the limit when more than 3 of ROUNDS are late.
 */
#define ROUNDS 10
#define WAKE_AFTER_MS 120
#define LATE_MS 60

/* @ms holds each round's latency, or -1 for a round that went wrong. */
static void expect_prompt(const int64_t *ms,
                          const char *broken_msg,
                          const char *late_msg)
{
    int late = 0, broken = 0;
    int64_t worst = 0;
    for (int i = 0; i < ROUNDS; i++) {
        if (ms[i] < 0)
            broken++;
        else if (ms[i] > LATE_MS)
            late++;
        if (ms[i] > worst)
            worst = ms[i];
    }
    printf("    %d of %d rounds over %d ms, worst %lld ms\n", late, ROUNDS,
           LATE_MS, (long long) worst);
    EXPECT_TRUE(broken == 0, broken_msg);
    if (late > 3) {
        printf("    LATE: %s\n", late_msg);
        late_cases++;
    } else {
        PASS();
    }
}

static void test_inherited_mapping(void)
{
    TEST("a wake reaches a mapping inherited across fork within 1 s");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    volatile int64_t *returned_ms = (volatile int64_t *) (word + 2);

    /* One wake only, after the child says it is about to wait, and the word
     * stays 0: once the waiter is parked, a single wake has to find it and end
     * its wait.
     */
    pid_t child = fork();
    if (child == 0) {
        set_stage(&word[1], 1);
        struct timespec ts = {.tv_sec = 5};
        long rc = futex(word, FUTEX_WAIT, 0, &ts);
        *returned_ms = now_ms();
        _exit(rc == 0 ? 0 : errno == ETIMEDOUT ? 11 : 10);
    }
    if (child < 0 || !await_stage(&word[1], 1)) {
        FAIL("the child did not start");
        abandon(child);
        munmap((void *) word, 4096);
        return;
    }
    let_it_park();
    int64_t woke_ms = now_ms();
    long woken = futex(word, FUTEX_WAKE, 1, NULL);
    EXPECT_TRUE(woken == 1, "the first FUTEX_WAKE did not return 1");
    if (woken != 1)
        wake_until(word, FUTEX_WAKE, 1);
    EXPECT_TRUE(child > 0 && reaped_with(child, 0),
                "the child's wait did not return 0");
    EXPECT_TRUE(*returned_ms >= woke_ms && *returned_ms - woke_ms <= 1000,
                "the child's wait did not return in the 1 s after the wake");
    munmap((void *) word, 4096);
}

static void test_bitset_wake_crosses(void)
{
    TEST("a FUTEX_WAKE_BITSET reaches a waiter in another process");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }

    /* A plain wait matches every mask, so a bitset wake from the parent has to
     * end it, with one call after the child is parked and the word left at 0.
     */
    pid_t child = fork();
    if (child == 0) {
        set_stage(&word[1], 1);
        child_wait(word, FUTEX_WAIT);
    }
    if (child < 0 || !await_stage(&word[1], 1)) {
        FAIL("the child did not start");
        abandon(child);
        munmap((void *) word, 4096);
        return;
    }
    let_it_park();
    long woken = syscall(SYS_futex, word, FUTEX_WAKE_BITSET, 1, NULL, NULL, 1);
    EXPECT_TRUE(woken == 1, "FUTEX_WAKE_BITSET did not return 1");
    if (woken != 1)
        wake_until(word, FUTEX_WAKE, 1);
    EXPECT_TRUE(child > 0 && reaped_with(child, 0),
                "the child's wait did not return 0");
    munmap((void *) word, 4096);
}

static void test_separate_mappings(void)
{
    TEST("a wake reaches another mapping of a shared file");
    char path[] = "/tmp/elfuse-futex-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0 || ftruncate(fd, 4096) != 0) {
        FAIL("temporary file");
        return;
    }
    pid_t child = fork();
    if (child == 0) {
        int cfd = open(path, O_RDWR);
        volatile uint32_t *mine = cfd < 0 ? NULL : map_shared(cfd);
        if (!mine)
            _exit(3);
        child_wait(mine, FUTEX_WAIT);
    }
    volatile uint32_t *word = map_shared(fd);
    long woken = word ? wake_until(word, FUTEX_WAKE, 1) : -1;
    EXPECT_TRUE(woken == 1, "FUTEX_WAKE did not return 1");
    EXPECT_TRUE(child > 0 && reaped_with(child, 0),
                "the child's wait did not return 0");
    if (word)
        munmap((void *) word, 4096);
    close(fd);
    unlink(path);
}

static void test_two_waiters(void)
{
    TEST("a wake counts the waiters of two processes");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    pid_t a = fork();
    if (a == 0)
        child_wait(word, FUTEX_WAIT);
    pid_t b = fork();
    if (b == 0)
        child_wait(word, FUTEX_WAIT);
    if (a < 0 || b < 0) {
        FAIL("fork");
        abandon(a);
        abandon(b);
        munmap((void *) word, 4096);
        return;
    }
    long woken = wake_until(word, FUTEX_WAKE, 2);
    EXPECT_TRUE(woken == 2, "the wakes did not add up to 2");
    EXPECT_TRUE(both_reaped(a, b), "a child's wait did not return 0");
    EXPECT_TRUE(futex(word, FUTEX_WAKE, 1, NULL) == 0,
                "a wake with nobody waiting did not return 0");
    munmap((void *) word, 4096);
}

static void test_one_wake_two_waiters(void)
{
    TEST("one wake for two reaches both waiting processes");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }

    /* The flags show only that both children have started; the pause gives them
     * time to park before the one wake. The word stays 0, so a waiter the wake
     * missed sleeps until its 5 s timeout.
     */
    pid_t kids[2];
    for (int i = 0; i < 2; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            set_stage(&word[1 + i], 1);
            child_wait(word, FUTEX_WAIT);
        }
    }
    if (kids[0] < 0 || kids[1] < 0 || !await_stage(&word[1], 1) ||
        !await_stage(&word[2], 1)) {
        FAIL("a child did not start");
        abandon(kids[0]);
        abandon(kids[1]);
        munmap((void *) word, 4096);
        return;
    }
    let_it_park();
    long woken = futex(word, FUTEX_WAKE, 2, NULL);
    EXPECT_TRUE(woken == 2, "FUTEX_WAKE(2) did not return 2");
    EXPECT_TRUE(both_reaped(kids[0], kids[1]),
                "a child's wait did not return 0");
    munmap((void *) word, 4096);
}

/* Waiters of the case below, in two children, since elfuse allows 64 threads in
 * one process, and how many of them one wake asks for.
 */
#define CROWD 70
#define CROWD_WAKE 65

static void *crowd_wait(void *arg)
{
    volatile uint32_t *word = arg;
    struct timespec ts = {.tv_sec = 5};
    __atomic_fetch_add(&word[1], 1, __ATOMIC_RELEASE);
    if (futex(word, FUTEX_WAIT, 0, &ts) == 0)
        __atomic_fetch_add(&word[2], 1, __ATOMIC_RELEASE);
    return NULL;
}

/* In a child: run half the crowd, and exit with 0 once all have returned. */
static void crowd_child(volatile uint32_t *word)
{
    pthread_t t[CROWD / 2];
    for (int i = 0; i < CROWD / 2; i++) {
        if (pthread_create(&t[i], NULL, crowd_wait, (void *) word) != 0)
            _exit(3);
    }
    for (int i = 0; i < CROWD / 2; i++)
        pthread_join(t[i], NULL);
    _exit(0);
}

static void test_wake_part_of_crowd(void)
{
    TEST("a wake for 65 of 70 waiters in other processes leaves the rest");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    pid_t a = fork();
    if (a == 0)
        crowd_child(word);
    pid_t b = fork();
    if (b == 0)
        crowd_child(word);
    if (a < 0 || b < 0 || !await_stage(&word[1], CROWD)) {
        FAIL("the waiters did not start");
        abandon(a);
        abandon(b);
        munmap((void *) word, 4096);
        return;
    }
    let_it_park();
    long woken = futex(word, FUTEX_WAKE, CROWD_WAKE, NULL);
    usleep(300 * 1000);
    uint32_t returned = __atomic_load_n(&word[2], __ATOMIC_ACQUIRE);

    /* The rest, which a changed word and a wake release. */
    __atomic_store_n(word, 1, __ATOMIC_RELEASE);
    futex(word, FUTEX_WAKE, INT_MAX, NULL);
    int reaped = both_reaped(a, b);
    EXPECT_TRUE(woken == CROWD_WAKE, "the wake did not report 65");

    /* Under elfuse a few of the counted can sleep on, when a re-park times out
     * just as the wake finds them.
     */
    EXPECT_TRUE(returned <= CROWD_WAKE, "the wake woke more than 65");
    EXPECT_TRUE(returned >= CROWD_WAKE - 5, "the wake woke far fewer than 65");
    EXPECT_TRUE(reaped, "a waiter's process did not exit");
    munmap((void *) word, 4096);
}

static volatile uint32_t *thread_word;
static int thread_op;
static long thread_rc;
static int64_t thread_done_ms;

static void *thread_wait(void *arg)
{
    (void) arg;
    struct timespec ts = {.tv_sec = 5};
    thread_rc = futex(thread_word, thread_op, 0, &ts);
    thread_done_ms = now_ms();
    return NULL;
}

/* Start a thread that waits on word[0] with @op and give it @ms to park. */
static int start_waiter_op(pthread_t *t,
                           volatile uint32_t *word,
                           int op,
                           int ms)
{
    thread_word = word;
    thread_op = op;
    thread_rc = -2;
    int rc = pthread_create(t, NULL, thread_wait, NULL);
    if (rc != 0) {
        errno = rc;
        return 0;
    }
    usleep((useconds_t) ms * 1000);
    return 1;
}

static int start_waiter(pthread_t *t, volatile uint32_t *word)
{
    return start_waiter_op(t, word, FUTEX_WAIT, 300);
}

/* Fork a child that waits on *word with @op for 600 ms, and expect the wait to
 * time out.
 */
static pid_t child_times_out(volatile uint32_t *word, int op)
{
    pid_t child = fork();
    if (child == 0) {
        struct timespec ts = {.tv_nsec = 600 * 1000 * 1000};
        long rc = futex(word, op, 0, &ts);
        _exit(rc == -1 && errno == ETIMEDOUT ? 0 : 10);
    }
    return child;
}

static void test_private_does_not_cross(void)
{
    TEST("FUTEX_PRIVATE_FLAG keeps a wait or a wake inside its process");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }

    /* A private wait: neither kind of wake from another process finds it. */
    pid_t child = child_times_out(word, FUTEX_WAIT_PRIVATE);
    long woken = 0;
    for (int i = 0; i < 20; i++) {
        woken += futex(word, FUTEX_WAKE_PRIVATE, 1, NULL);
        woken += futex(word, FUTEX_WAKE, 1, NULL);
        usleep(20 * 1000);
    }
    EXPECT_TRUE(woken == 0, "a wake found a private waiter elsewhere");
    EXPECT_TRUE(child > 0 && reaped_with(child, 0),
                "the child's private wait did not time out");

    /* A private wake that wakes only a private waiter of this process does not
     * reach a shared wait in another process; one that wakes a waiter of this
     * process asleep on the word would. The waiter here also makes the wake
     * reach the host: with none, the EL1 fast path answers it by itself.
     */
    child = child_times_out(word, FUTEX_WAIT);
    pthread_t t;
    if (!start_waiter_op(&t, word, FUTEX_WAIT_PRIVATE, 300)) {
        FAIL("pthread_create");
        return;
    }
    woken = futex(word, FUTEX_WAKE_PRIVATE, 2, NULL);
    pthread_join(t, NULL);
    EXPECT_TRUE(woken == 1 && thread_rc == 0,
                "a private wake did not wake just the waiter of its process");
    EXPECT_TRUE(child > 0 && reaped_with(child, 0),
                "a private wake ended a shared wait in another process");
    munmap((void *) word, 4096);
}

static void on_usr1(int sig)
{
    (void) sig;
}

struct signal_page {
    volatile uint32_t word;
    volatile uint32_t stage;
    volatile int64_t sent_ms;
    volatile int64_t ms[ROUNDS];
};

static void test_signal_ends_wait(void)
{
    TEST("a signal ends a wait on a shared word at once");
    struct signal_page *page = map_shared(-1);
    if (!page) {
        FAIL("mmap");
        return;
    }
    pid_t child = fork();
    if (child == 0) {
        struct sigaction sa = {.sa_handler = on_usr1};
        sigaction(SIGUSR1, &sa, NULL);
        for (int i = 0; i < ROUNDS; i++) {
            set_stage(&page->stage, 2 * i + 1);
            struct timespec ts = {.tv_sec = 5};
            long rc = futex(&page->word, FUTEX_WAIT, 0, &ts);
            page->ms[i] =
                rc == -1 && errno == EINTR ? now_ms() - page->sent_ms : -1;
        }
        _exit(0);
    }
    for (int i = 0; i < ROUNDS; i++) {
        if (child < 0 || !await_stage(&page->stage, 2 * i + 1)) {
            FAIL("the child did not reach its next wait");
            abandon(child);
            munmap(page, 4096);
            return;
        }
        usleep(WAKE_AFTER_MS * 1000);
        page->sent_ms = now_ms();
        kill(child, SIGUSR1);
    }
    int reaped = reaped_with(child, 0);
    int64_t ms[ROUNDS];
    for (int i = 0; i < ROUNDS; i++)
        ms[i] = reaped ? page->ms[i] : -1;
    expect_prompt(ms, "a wait did not report EINTR",
                  "the signal waited for a re-park to end the wait");
    munmap(page, 4096);
}

static void test_timeout(void)
{
    TEST("a wait on a shared word times out");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    struct timespec ts = {.tv_nsec = 200 * 1000 * 1000};
    int64_t t0 = now_ms();
    long rc = futex(word, FUTEX_WAIT, 0, &ts);
    int64_t waited = now_ms() - t0;
    EXPECT_TRUE(rc == -1 && errno == ETIMEDOUT, "no ETIMEDOUT");
    EXPECT_TRUE(waited >= 180 && waited < 2000, "not after about 200 ms");
    EXPECT_TRUE(futex(word, FUTEX_WAIT, 1, &ts) == -1 && errno == EAGAIN,
                "a word that differs did not report EAGAIN");
    munmap((void *) word, 4096);
}

/* Linux reads the word before the sleep and not again, so a waiter already
 * asleep does not notice that its page is gone.
 */
static void test_truncated_file(void)
{
    TEST("a wait goes on when the file behind its word is truncated");
    char path[] = "/tmp/elfuse-futex-XXXXXX";
    int fd = mkstemp(path);
    volatile uint32_t *stage = map_shared(-1);
    if (fd < 0 || !stage || ftruncate(fd, 4096) != 0) {
        FAIL("setup");
        return;
    }
    unlink(path);
    pid_t child = fork();
    if (child == 0) {
        volatile uint32_t *word = map_shared(fd);
        if (!word)
            _exit(3);
        set_stage(stage, 1);
        struct timespec ts = {.tv_sec = 1};
        long rc = futex(word, FUTEX_WAIT, 0, &ts);
        _exit(rc == 0 ? 10 : errno == ETIMEDOUT ? 0 : errno);
    }
    if (child < 0 || !await_stage(stage, 1)) {
        FAIL("the child did not start");
        abandon(child);
    } else {
        let_it_park();
        EXPECT_TRUE(ftruncate(fd, 0) == 0, "ftruncate");
        EXPECT_TRUE(reaped_with(child, 0), "the wait did not time out");
    }
    munmap((void *) stage, 4096);
    close(fd);
}

static void test_same_process_operations(void)
{
    TEST("operations of one process meet a waiter on a shared word");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    pthread_t t;

    /* FUTEX_WAKE_OP: set word[1] to 0 and wake one waiter of word[0]. */
    if (!start_waiter(&t, word)) {
        FAIL("pthread_create");
        return;
    }
    long rc = syscall(SYS_futex, word, FUTEX_WAKE_OP, 1, (void *) 1UL, word + 1,
                      FUTEX_OP(FUTEX_OP_SET, 0, FUTEX_OP_CMP_EQ, 1));
    pthread_join(t, NULL);
    EXPECT_TRUE(rc == 1 && thread_rc == 0, "FUTEX_WAKE_OP did not wake it");

    /* FUTEX_CMP_REQUEUE moves the waiter to word[1], where a wake finds it. */
    if (!start_waiter(&t, word)) {
        FAIL("pthread_create");
        return;
    }
    rc = syscall(SYS_futex, word, FUTEX_CMP_REQUEUE, 0, (void *) 1UL, word + 1,
                 0);
    /* A change of the old word is not a wake of the new one. */
    word[0] = 5;
    usleep(300 * 1000);
    long early = thread_rc;
    long woken = futex(word + 1, FUTEX_WAKE, 1, NULL);
    pthread_join(t, NULL);
    EXPECT_TRUE(early == -2,
                "a requeued waiter returned when its old word changed");
    EXPECT_TRUE(rc == 1 && woken == 1 && thread_rc == 0,
                "a requeued waiter was not woken at its new word");

    /* A broadcast from this process counts its one waiter once. Darwin keeps
     * the woken waiter on record until it runs, where a wake that went on to
     * ask the word for more would count it again.
     */
    word[0] = 0;
    if (!start_waiter(&t, word)) {
        FAIL("pthread_create");
        return;
    }
    woken = futex(word, FUTEX_WAKE, INT_MAX, NULL);
    pthread_join(t, NULL);
    EXPECT_TRUE(woken == 1 && thread_rc == 0,
                "a broadcast did not report its one waiter once");

    /* One FUTEX_WAKE from this process finds the waiter, once it is parked, and
     * ends its sleep at once.
     */
    int64_t ms[ROUNDS];
    for (int i = 0; i < ROUNDS; i++) {
        if (!start_waiter_op(&t, word, FUTEX_WAIT, WAKE_AFTER_MS)) {
            FAIL("pthread_create");
            return;
        }
        int64_t t0 = now_ms();
        woken = futex(word, FUTEX_WAKE, 1, NULL);
        pthread_join(t, NULL);
        ms[i] = woken == 1 && thread_rc == 0 ? thread_done_ms - t0 : -1;
    }
    expect_prompt(ms,
                  "a single FUTEX_WAKE did not wake a waiter of this process",
                  "a waiter of this process waited for a re-park to wake");
    munmap((void *) word, 4096);
}

static void test_requeue_then_signal(void)
{
    TEST("a signal to a requeued waiter leaves its old word's waiters asleep");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    struct sigaction sa = {.sa_handler = on_usr1};
    sigaction(SIGUSR1, &sa, NULL);

    /* FUTEX_REQUEUE moves the waiter from word[0] to word[1]. A child then
     * waits on word[0], which nobody changes or wakes, and the 300 ms pause
     * gives it time to park before a signal reaches the moved waiter: that wait
     * ends with EINTR, and the child's has to time out.
     */
    pthread_t t;
    if (!start_waiter(&t, word)) {
        FAIL("pthread_create");
        return;
    }
    long moved =
        syscall(SYS_futex, word, FUTEX_REQUEUE, 0, (void *) 1UL, word + 1, 0);
    usleep(100 * 1000);
    pid_t child = child_times_out(word, FUTEX_WAIT);
    usleep(300 * 1000);
    pthread_kill(t, SIGUSR1);
    usleep(100 * 1000);
    long woken = futex(word + 1, FUTEX_WAKE, 1, NULL);
    pthread_join(t, NULL);
    EXPECT_TRUE(moved == 1, "FUTEX_REQUEUE did not move the waiter");
    EXPECT_TRUE(woken == 0 && thread_rc == -1,
                "the signal did not end the moved waiter's wait");
    EXPECT_TRUE(child > 0 && reaped_with(child, 0),
                "a signal to a requeued waiter woke a waiter of its old word");
    munmap((void *) word, 4096);
}

static void *thread_wait_mask1(void *arg)
{
    (void) arg;
    /* A CLOCK_REALTIME deadline: elfuse reads a monotonic one as realtime. */
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 1;
    thread_rc =
        syscall(SYS_futex, thread_word,
                FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME, 0, &ts, NULL, 1);
    return NULL;
}

static void test_bitset_in_process(void)
{
    TEST("a bitset wake of one process skips a waiter of another mask");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    thread_word = word;
    thread_rc = -2;
    pthread_t t;
    int rc = pthread_create(&t, NULL, thread_wait_mask1, NULL);
    if (rc != 0) {
        errno = rc;
        FAIL("pthread_create");
        return;
    }
    usleep(300 * 1000);
    long other = syscall(SYS_futex, word, FUTEX_WAKE_BITSET, 1, NULL, NULL, 2);
    long same = syscall(SYS_futex, word, FUTEX_WAKE_BITSET, 1, NULL, NULL, 1);
    pthread_join(t, NULL);
    EXPECT_TRUE(other == 0, "a wake with mask 2 counted a wait with mask 1");
    EXPECT_TRUE(same == 1 && thread_rc == 0,
                "a wake with mask 1 did not end the wait with mask 1");
    munmap((void *) word, 4096);
}

/* Exit-time wakes: a thread that dies holding a process-shared robust mutex,
 * and a thread whose clear_child_tid word sits in shared memory. Linux sends
 * both wakes without FUTEX_PRIVATE_FLAG, so a waiter in another process wakes
 * at once. The word changes in both cases, so a waiter asleep on the shared
 * word that misses the wake still returns at its next re-park, and the round
 * counts as late. One that waits in its bucket alone, as in a build without the
 * shared calls, waits out its 2 s deadline, and the round counts as broken.
 */
struct exit_page {
    pthread_mutex_t mutex;
    volatile uint32_t tid;
    volatile uint32_t stage;
    volatile int64_t died_ms;
};

static struct exit_page *exit_page;

static void *owner_dies(void *arg)
{
    (void) arg;
    pthread_mutex_lock(&exit_page->mutex);
    set_stage(&exit_page->stage, 1);
    if (!await_stage(&exit_page->stage, 2))
        _exit(4);
    usleep(WAKE_AFTER_MS * 1000);
    exit_page->died_ms = now_ms();
    return NULL;
}

static void *tid_dies(void *arg)
{
    (void) arg;
    exit_page->tid = (uint32_t) syscall(SYS_gettid);
    syscall(SYS_set_tid_address, &exit_page->tid);
    set_stage(&exit_page->stage, 1);
    if (!await_stage(&exit_page->stage, 2))
        _exit(4);
    usleep(WAKE_AFTER_MS * 1000);
    exit_page->died_ms = now_ms();
    return NULL;
}

/* Fork a child whose thread runs @body and dies.
 *
 * Returns how many ms after the death this process's wait returned, or -1 when
 * it went wrong, which can leave a robust mutex locked or unrecoverable.
 */
static int64_t exit_round(void *(*body)(void *), int robust)
{
    set_stage(&exit_page->stage, 0);
    exit_page->tid = 0;
    pid_t child = fork();
    if (child == 0) {
        /* glibc gives the stack back before the exit sends its wake, and the
         * default size follows RLIMIT_STACK, which make 3.81 raises to 64 MiB.
         * That much takes elfuse longer than LATE_MS.
         */
        pthread_t t;
        pthread_attr_t attr;
        if (pthread_attr_init(&attr) != 0 ||
            pthread_attr_setstacksize(&attr, 256 * 1024) != 0 ||
            pthread_create(&t, &attr, body, NULL) != 0)
            _exit(3);
        /* The tid thread cannot be joined: its tid word is not glibc's. */
        _exit(await_stage(&exit_page->stage, 3) ? 0 : 4);
    }
    if (child < 0 || !await_stage(&exit_page->stage, 1)) {
        abandon(child);
        return -1;
    }
    uint32_t tid = exit_page->tid;
    set_stage(&exit_page->stage, 2);
    int ok;
    if (robust) {
        /* A deadline, so a wake that never comes fails instead of hanging. */
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_sec += 2;
        int rc = pthread_mutex_timedlock(&exit_page->mutex, &until);
        ok = rc == EOWNERDEAD &&
             pthread_mutex_consistent(&exit_page->mutex) == 0;
        if (rc == 0 || rc == EOWNERDEAD)
            ok = pthread_mutex_unlock(&exit_page->mutex) == 0 && ok;
    } else {
        struct timespec ts = {.tv_sec = 2};
        long rc = futex(&exit_page->tid, FUTEX_WAIT, tid, &ts);
        ok = rc == 0 || (rc == -1 && errno == EAGAIN);
        ok = ok && exit_page->tid == 0;
    }
    int64_t returned_ms = now_ms();
    set_stage(&exit_page->stage, 3);
    int reaped = reaped_with(child, 0);
    ok = ok && reaped;
    /* Read once the child is reaped, which makes its write visible here. */
    return ok ? returned_ms - exit_page->died_ms : -1;
}

/* Set up the robust process-shared mutex of exit_page.
 *
 * Returns 0 or an errno.
 */
static int init_robust_mutex(void)
{
    pthread_mutexattr_t a;
    int rc = pthread_mutexattr_init(&a);
    if (rc != 0)
        return rc;
    rc = pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
    if (rc == 0)
        rc = pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
    if (rc == 0)
        rc = pthread_mutex_init(&exit_page->mutex, &a);
    pthread_mutexattr_destroy(&a);
    return rc;
}

static void exit_wake_case(void *(*body)(void *), int robust)
{
    exit_page = map_shared(-1);
    if (!exit_page) {
        FAIL("mmap");
        return;
    }
    int rc = robust ? init_robust_mutex() : 0;
    if (rc != 0) {
        errno = rc;
        FAIL("robust mutex setup");
        munmap(exit_page, 4096);
        return;
    }

    /* A round that went wrong ends the case, since the next one needs the mutex
     * recovered and unlocked. The rounds not run count as wrong too.
     */
    int64_t ms[ROUNDS];
    int ok = 1;
    for (int i = 0; i < ROUNDS; i++) {
        ms[i] = ok ? exit_round(body, robust) : -1;
        ok = ms[i] >= 0;
    }
    expect_prompt(ms, "a round did not see the death",
                  "the wake at the death did not cross processes");
    if (robust && ok && (rc = pthread_mutex_destroy(&exit_page->mutex)) != 0) {
        errno = rc;
        FAIL("pthread_mutex_destroy");
    }
    munmap(exit_page, 4096);
}

static void test_requeue_crosses(void)
{
    TEST("a wake reaches a waiter requeued onto a shared word");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }

    /* A waiter of this process moves to word[1], where a child wakes it. The
     * word stays 0, so only a wake can end the wait. elfuse can count a wake
     * that lands as one of the waiter's sleeps runs out, and the waiter then
     * sleeps on, so the child repeats it until the wait is over.
     */
    pthread_t t;
    if (!start_waiter(&t, word)) {
        FAIL("pthread_create");
        return;
    }
    long moved = syscall(SYS_futex, word, FUTEX_CMP_REQUEUE, 0, (void *) 1UL,
                         word + 1, 0);
    pid_t child = fork();
    if (child == 0) {
        bool counted = false;
        for (int64_t end = now_ms() + 8000; !word[2] && now_ms() < end;) {
            counted |= futex(word + 1, FUTEX_WAKE, 1, NULL) == 1;
            usleep(20 * 1000);
        }
        _exit(counted ? 0 : 1);
    }
    pthread_join(t, NULL);
    set_stage(&word[2], 1);
    EXPECT_TRUE(moved == 1 && child > 0 && reaped_with(child, 0),
                "the child's wake did not find the moved waiter");
    EXPECT_TRUE(thread_rc == 0, "the moved waiter's wait did not return 0");

    /* A requeue here of a child's waiter. Linux moves it, and the wake of
     * word[1] ends its wait; elfuse wakes it at the requeue. Both are repeated
     * for the same reason.
     */
    child = fork();
    if (child == 0)
        child_wait(word, FUTEX_WAIT);
    siginfo_t info = {0};
    for (int64_t end = now_ms() + 4000;
         child > 0 && info.si_pid == 0 && now_ms() < end;) {
        usleep(20 * 1000);
        syscall(SYS_futex, word, FUTEX_CMP_REQUEUE, 0, (void *) 1UL, word + 1,
                0);
        futex(word + 1, FUTEX_WAKE, 1, NULL);
        waitid(P_PID, (id_t) child, &info, WEXITED | WNOHANG | WNOWAIT);
    }
    EXPECT_TRUE(child > 0 && reaped_with(child, 0),
                "a requeue and a wake left another process's waiter asleep");
    munmap((void *) word, 4096);
}

static void *failing_execs(void *arg)
{
    (void) arg;
    char *argv[] = {"nonexistent", NULL}, *envp[] = {NULL};
    for (;;)
        execve("/nonexistent", argv, envp);
    return NULL;
}

/* elfuse runs a thread's execve on the main thread and ends that thread's wait
 * for it. A wake that already counted the waiter must not get lost when the
 * execve then fails. The deadline is absolute, so elfuse restarts the wait.
 */
static void test_wake_during_failing_execs(void)
{
    TEST("a wake reaches a waiter whose other thread fails to execve");
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    pid_t child = fork();
    if (child == 0) {
        pthread_t t;
        if (pthread_create(&t, NULL, failing_execs, NULL) != 0)
            _exit(3);
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_sec += 3;
        set_stage(&word[1], 1);
        long rc =
            syscall(SYS_futex, word, FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                    0, &until, NULL, FUTEX_BITSET_MATCH_ANY);
        _exit(rc == 0 ? 0 : errno == ETIMEDOUT ? 11 : 10);
    }
    if (child < 0 || !await_stage(&word[1], 1)) {
        FAIL("the child did not start");
        abandon(child);
    } else {
        let_it_park();
        EXPECT_TRUE(wake_until(word, FUTEX_WAKE, 1) == 1,
                    "no wake found the waiter");
        EXPECT_TRUE(reaped_with(child, 0),
                    "the wake that counted the waiter did not end its wait");
    }
    munmap((void *) word, 4096);
}

static void test_robust_owner_died(void)
{
    TEST("a robust mutex owner's death wakes a waiter in another process");
    exit_wake_case(owner_dies, 1);
}

static void test_cleartid(void)
{
    TEST("a thread's exit wakes a waiter on its tid word in another process");
    exit_wake_case(tid_dies, 0);
}

/* Untimed waits whose first sleeps on the word fail, each in its own child. The
 * test-futex-sleep-fault lane runs these with ELFUSE_FUTEX_SLEEP_FAULT, which
 * fails the first 10 sleeps of each process: about 1 s of them, with a 100 ms
 * pause after each. A wake 300 ms in finds nobody asleep on the word, which
 * fails the lane when the variable has no effect.
 */
static void untimed_wait_case(int change_word)
{
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    pid_t child = fork();
    if (child == 0) {
        set_stage(&word[1], 1);
        long rc = futex(word, FUTEX_WAIT, 0, NULL);
        set_stage(&word[1], 2);
        _exit(rc == 0 ? 0 : 10);
    }
    if (child < 0 || !await_stage(&word[1], 1)) {
        FAIL("the child did not start");
        abandon(child);
        munmap((void *) word, 4096);
        return;
    }
    usleep(300 * 1000);
    if (change_word) {
        __atomic_store_n(word, 1, __ATOMIC_RELEASE);
        EXPECT_TRUE(futex(word, FUTEX_WAKE, 1, NULL) == 0,
                    "a wake found a waiter whose sleeps should fail");
    } else {
        EXPECT_TRUE(wake_until(word, FUTEX_WAKE, 1) == 1,
                    "no wake found the waiter");
    }
    if (await_stage(&word[1], 2)) {
        EXPECT_TRUE(reaped_with(child, 0), "the wait did not return 0");
    } else {
        FAIL("the wait did not return in 5 s");
        abandon(child);
    }
    munmap((void *) word, 4096);
}

/* A signal to a waiter that rests on its condvar after a failed sleep has no
 * reason to wake the word. The other waiter starts 1500 ms earlier, so its own
 * failed sleeps are over and it sleeps on the word when the signal comes.
 */
static void signal_while_resting_case(void)
{
    volatile uint32_t *word = map_shared(-1);
    if (!word) {
        FAIL("mmap");
        return;
    }
    pid_t other = fork();
    if (other == 0) {
        struct timespec ts = {.tv_sec = 3};
        long rc = futex(word, FUTEX_WAIT, 0, &ts);
        _exit(rc == -1 && errno == ETIMEDOUT ? 0 : 10);
    }
    usleep(1500 * 1000);
    pid_t rests = fork();
    if (rests == 0) {
        struct sigaction sa = {.sa_handler = on_usr1};
        sigaction(SIGUSR1, &sa, NULL);
        set_stage(&word[1], 1);
        struct timespec ts = {.tv_sec = 5};
        long rc = futex(word, FUTEX_WAIT, 0, &ts);
        _exit(rc == -1 && errno == EINTR ? 0 : 10);
    }
    if (other < 0 || rests < 0 || !await_stage(&word[1], 1)) {
        FAIL("the children did not start");
        abandon(other);
        abandon(rests);
        munmap((void *) word, 4096);
        return;
    }
    usleep(350 * 1000);
    kill(rests, SIGUSR1);
    EXPECT_TRUE(reaped_with(rests, 0), "the signal did not end the wait");
    EXPECT_TRUE(reaped_with(other, 0),
                "the signal ended another process's wait on the word");
    munmap((void *) word, 4096);
}

static int run_sleep_fault(void)
{
    printf(
        "test-shared-futex-wake sleep-fault: sleeps on the word that fail\n");
    TEST("a changed word ends an untimed wait whose sleeps fail");
    untimed_wait_case(1);
    TEST("a wake finds the waiter once its sleeps work again");
    untimed_wait_case(0);
    TEST("a signal between failed sleeps wakes nobody else on the word");
    signal_while_resting_case();
    SUMMARY("test-shared-futex-wake sleep-fault");
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    int sleep_fault = argc > 1 && strcmp(argv[1], "sleep-fault") == 0;
    if (!sleep_fault)
        printf("test-shared-futex-wake: wake across processes\n");

    /* elfuse carries these wakes with a call macOS 14.4 added. Its runner sets
     * the variable on an older host; whoever builds elfuse without the call
     * sets it by hand.
     */
    const char *local_only = getenv("ELFUSE_NO_CROSS_PROCESS_FUTEX");
    if (local_only && strcmp(local_only, "1") == 0) {
        printf(
            "  SKIP the wakes across processes: "
            "ELFUSE_NO_CROSS_PROCESS_FUTEX=1 (no wait-on-address in this "
            "elfuse)\n");
        if (sleep_fault)
            return 0;
    } else if (sleep_fault) {
        return run_sleep_fault();
    } else {
        test_inherited_mapping();
        test_bitset_wake_crosses();
        test_separate_mappings();
        test_two_waiters();
        test_one_wake_two_waiters();
        test_wake_part_of_crowd();
        test_requeue_crosses();
        test_wake_during_failing_execs();
        test_robust_owner_died();
        test_cleartid();
    }
    test_private_does_not_cross();
    test_signal_ends_wait();
    test_timeout();
    test_truncated_file();
    test_same_process_operations();
    test_requeue_then_signal();
    test_bitset_in_process();
    SUMMARY("test-shared-futex-wake");
    if (late_cases)
        printf("%d cases over the limit of %d ms\n", late_cases, LATE_MS);
    return fails ? 1 : late_cases ? EXIT_OVER_LIMIT : 0;
}
