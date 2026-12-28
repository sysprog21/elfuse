/*
 * A dup taken while a sibling flips O_NONBLOCK agrees with the description
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * O_NONBLOCK belongs to the open file description, so every name for one must
 * report the same value. elfuse keeps that in a per-fd shadow and sweeps the
 * aliases on F_SETFL, which leaves one window: an alias built from a snapshot
 * taken before it is published is not in the table when the sweep runs, so the
 * sweep cannot reach it and the publish restores the stale value. Nothing later
 * notices, because F_SETFL stamps no new generation.
 *
 * Concretely: T1 snapshots a blocking pipe on its way into dup(). T2 sets
 * O_NONBLOCK and sweeps the aliases that exist. T1 publishes. The new name
 * reports blocking and waits in io_xfer where the guest asked for EAGAIN, on a
 * description whose other names are nonblocking.
 *
 * The comparison happens only at quiescence, and that is the whole design of
 * this test. Reading two names while a third thread is still flipping the flag
 * cannot tell a stale alias from a value that changed between the two reads --
 * an earlier version of this test did exactly that and reported disagreements
 * on a tree that had none. So each round dups a batch, parks the flipper, and
 * waits for it to acknowledge; only then must every name agree, because no
 * writer remains and the last sweep covered every slot that existed.
 *
 * The second case is a dup against a close of its source. When the dup wins and
 * the close then frees the source's number, the alias can take that very
 * number, and must still carry the description's flag. In the third case
 * another name stays open and sets the flag at that moment, so the dup has to
 * take the flag from that name. The fourth is the third with a dup2 onto that
 * other name.
 *
 * The fifth is a dup of an epoll descriptor, whose slot elfuse fills in another
 * way, against a single F_SETFL.
 *
 * The last case has no race: the owner that F_SETOWN names belongs to the
 * description too, also on the files elfuse makes itself.
 *
 * Passes on real Linux, where one description simply has one flag.
 *
 * Syscalls exercised: pipe2(59), dup(23), fcntl(25), close(57), clone(220),
 *                     futex(98), sched_yield(124)
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

/* 700 x 24 dups, about two seconds. The window is a few instructions wide, so
 * one round hits it rarely: at 60 rounds a deliberately broken tree was caught
 * in one run out of three, which is not a gate. Sized from that measurement so
 * a regression is caught essentially every run, and the loop exits as soon as
 * it finds one.
 */
#define ROUNDS 700
#define BATCH 24

/* The matrix runner kills a test at 30 seconds, and a loaded host can stretch
 * 700 rounds past that. Stop at the budget with fewer rounds instead.
 */
#define BUDGET_SEC 12

/* What each of the four later cases gets, so that all fit the 30 seconds. */
#define LATER_BUDGET_SEC 4

/* Fewer rounds than this and the window was barely sampled, so a pass would say
 * nothing: report the host as too slow rather than a green result.
 */
#define MIN_ROUNDS 100

static int pipe_rd, pipe_wr;

static bool over_budget(const struct timespec *t0, int seconds)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec - t0->tv_sec > seconds ||
           (now.tv_sec - t0->tv_sec == seconds && now.tv_nsec >= t0->tv_nsec);
}

/* pause_ack counts both edges of each request. Main waits for the flipper to
 * observe the release before requesting the next pause, so one wait cannot
 * absorb two rounds.
 */
static atomic_int stop, pause_req;
static atomic_uint pause_ack;
static int stale_round = -1, stale_alias = -1, stale_src = -1;

static void *flipper(void *arg)
{
    (void) arg;
    while (!atomic_load(&stop)) {
        if (atomic_load(&pause_req)) {
            /* Publish the ack only once per request, after the last write. */
            atomic_fetch_add(&pause_ack, 1u);
            while (atomic_load(&pause_req) && !atomic_load(&stop))
                sched_yield();
            atomic_fetch_add(&pause_ack, 1u);
            continue;
        }
        int fl = fcntl(pipe_wr, F_GETFL);
        if (fl >= 0)
            (void) fcntl(pipe_wr, F_SETFL, fl ^ O_NONBLOCK);
    }
    atomic_fetch_add(&pause_ack, 1u);
    return NULL;
}

/* Spin until the flipper has counted @want edges. False if the budget ran out
 * first, sampled every 1024 spins to keep the clock off the hot path.
 */
static bool wait_ack(unsigned want, const struct timespec *t0)
{
    for (unsigned spins = 0;
         atomic_load(&pause_ack) < want && !atomic_load(&stop); spins++) {
        if ((spins & 1023u) == 1023u && over_budget(t0, BUDGET_SEC))
            return false;
        sched_yield();
    }
    return true;
}

/* One round of a race: the closer, and the setter when there is one, wait for
 * @go.
 */
struct contest {
    int source, name;
    bool set;
    atomic_int ready;
    atomic_bool go;
};

static void contest_wait(struct contest *c)
{
    atomic_fetch_add(&c->ready, 1);
    while (!atomic_load(&c->go))
        ;
}

static void *contest_close(void *arg)
{
    struct contest *c = arg;
    contest_wait(c);
    close(c->source);
    return NULL;
}

/* Dup the read end of a nonblocking pipe while a sibling closes it, and count
 * in @won the dups that got a descriptor. In every second round a lower number
 * is free, so that the dup does not get the one that the close frees.
 *
 * Returns how many of those lost O_NONBLOCK, or -1 when a call failed. EBADF
 * from the dup is the closer winning, not a failure.
 */
static int dups_against_close(int *won)
{
    int lost = 0;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    *won = 0;
    for (int i = 0; i < 2000 && !over_budget(&t0, LATER_BUDGET_SEC); i++) {
        int p[2];
        pthread_t t;
        int lower = i % 2 ? dup(STDOUT_FILENO) : -1;
        if (pipe2(p, O_NONBLOCK) != 0)
            return -1;
        if (lower >= 0)
            close(lower);
        struct contest c = {.source = p[0]};
        int err = pthread_create(&t, NULL, contest_close, &c);
        if (err != 0) {
            close(p[0]);
            close(p[1]);
            errno = err;
            return -1;
        }
        while (atomic_load(&c.ready) < 1)
            ;
        atomic_store(&c.go, true);
        int d = dup(p[0]);
        int dup_errno = errno;
        pthread_join(t, NULL);
        if (d < 0 && dup_errno != EBADF) {
            close(p[1]);
            errno = dup_errno;
            return -1;
        }
        if (d >= 0) {
            int fl = fcntl(d, F_GETFL);
            if (fl < 0)
                return -1;
            (*won)++;
            lost += !(fl & O_NONBLOCK);
            close(d);
        }
        close(p[1]);
    }
    return lost;
}

static void *contest_set(void *arg)
{
    struct contest *c = arg;
    contest_wait(c);
    c->set = fcntl(c->name, F_SETFL, O_NONBLOCK) == 0;
    return NULL;
}

/* Dup one of two names of a blocking pipe while a sibling closes that name and
 * another sets O_NONBLOCK through the other name. With @onto the dup is a dup2
 * onto that other name. Count in @won the dups that got a descriptor, without
 * the rounds where F_SETFL failed: elfuse can answer EBADF while a dup2
 * replaces the name.
 *
 * Returns how many of those disagree with the other name, or -1 with errno set
 * when a call failed.
 */
static int dups_against_close_and_set(bool onto, int *won)
{
    int stale = 0;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    *won = 0;
    for (int i = 0; i < 2000 && !over_budget(&t0, LATER_BUDGET_SEC); i++) {
        int p[2];
        pthread_t t[2];
        if (pipe(p) != 0)
            return -1;
        struct contest c = {.source = p[0], .name = dup(p[0])};
        if (c.name < 0)
            return -1;
        int err = pthread_create(&t[0], NULL, contest_close, &c);
        if (err != 0) {
            errno = err;
            return -1;
        }
        err = pthread_create(&t[1], NULL, contest_set, &c);
        while (!err && atomic_load(&c.ready) < 2)
            ;
        atomic_store(&c.go, true);
        int d = -1;
        if (!err)
            d = onto ? dup2(c.source, c.name) : dup(c.source);
        int dup_errno = errno;
        pthread_join(t[0], NULL);
        if (!err)
            pthread_join(t[1], NULL);
        if (err != 0 || (d < 0 && dup_errno != EBADF)) {
            errno = err ? err : dup_errno;
            return -1;
        }
        if (d >= 0) {
            int fl = fcntl(d, F_GETFL);
            if (fl < 0)
                return -1;
            *won += c.set;
            stale += c.set && !(fl & O_NONBLOCK);
            if (!onto)
                close(d);
        }
        close(c.name);
        close(p[1]);
    }
    return stale;
}

/* Sets O_NONBLOCK on the descriptor of each round, a little later in each. */
static atomic_int set_fd, set_round, set_done;

static void *set_once_a_round(void *arg)
{
    (void) arg;
    for (int round = 1;; round++) {
        while (atomic_load(&set_round) < round)
            ;
        int fd = atomic_load(&set_fd);
        if (fd < 0)
            return NULL;
        for (volatile int i = 0; i < round % 400 * 4; i++)
            ;
        fcntl(fd, F_SETFL, O_NONBLOCK);
        atomic_store(&set_done, round);
    }
}

/* Dup an epoll descriptor while a sibling sets O_NONBLOCK on it once.
 *
 * Returns how many dups do not have the flag then, or -1 when a call failed.
 */
static int epoll_dups_against_set(int *rounds)
{
    int stale = 0;
    pthread_t t;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    *rounds = 0;
    if (pthread_create(&t, NULL, set_once_a_round, NULL) != 0)
        return -1;
    while (stale >= 0 && *rounds < 40000 &&
           !over_budget(&t0, LATER_BUDGET_SEC)) {
        int epfd = epoll_create1(0);
        atomic_store(&set_fd, epfd);
        if (epfd < 0)
            break;
        atomic_store(&set_round, ++*rounds);
        int copy = dup(epfd);
        while (atomic_load(&set_done) < *rounds)
            ;
        int fl = fcntl(copy, F_GETFL);
        stale = fl < 0 ? -1 : stale + !(fl & O_NONBLOCK);
        close(copy);
        close(epfd);
    }
    atomic_store(&set_fd, -1);
    atomic_fetch_add(&set_round, 1);
    pthread_join(t, NULL);
    return stale;
}

/* Whether a dup of @fd has the owner @fd was given. Closes @fd. */
static bool dup_keeps_owner(int fd)
{
    bool ok = fcntl(fd, F_SETOWN, getpid()) == 0;
    int copy = dup(fd);
    ok = ok && fcntl(copy, F_GETOWN) == getpid();
    close(copy);
    close(fd);
    return ok;
}

int main(void)
{
    int fds[2];
    if (pipe(fds) != 0) {
        FAIL("pipe failed");
        SUMMARY("test-dup-setfl-race");
        return 1;
    }
    pipe_rd = fds[0];
    pipe_wr = fds[1];

    pthread_t t;
    if (pthread_create(&t, NULL, flipper, NULL) != 0) {
        FAIL("pthread_create failed");
        SUMMARY("test-dup-setfl-race");
        return 1;
    }

    int dups[BATCH];
    int dups_taken = 0;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    for (int r = 0;
         r < ROUNDS && stale_round < 0 && !over_budget(&t0, BUDGET_SEC); r++) {
        int n = 0;
        for (int i = 0; i < BATCH; i++) {
            int d = dup(pipe_wr);
            if (d >= 0)
                dups[n++] = d;
        }

        /* Park the flipper and wait for it to say so. From here nothing can
         * write the flag, so any name that still disagrees kept a value the
         * description has moved past.
         */
        unsigned want = atomic_load(&pause_ack) + 1u;
        atomic_store(&pause_req, 1);
        bool parked = wait_ack(want, &t0);

        /* An unparked flipper still writes the flag, so comparing proves
         * nothing.
         */
        if (parked) {
            dups_taken += n;
            int src = fcntl(pipe_wr, F_GETFL);
            for (int i = 0; i < n; i++) {
                int alias = fcntl(dups[i], F_GETFL);
                if (src >= 0 && alias >= 0 && ((src ^ alias) & O_NONBLOCK) &&
                    stale_round < 0) {
                    stale_round = r;
                    stale_alias = alias & O_NONBLOCK;
                    stale_src = src & O_NONBLOCK;
                }
            }
        }

        atomic_store(&pause_req, 0);
        bool released = parked && wait_ack(want + 1u, &t0);
        for (int i = 0; i < n; i++)
            close(dups[i]);
        if (!released)
            break;
    }

    atomic_store(&stop, 1);
    atomic_store(&pause_req, 0);
    pthread_join(t, NULL);

    if (stale_round >= 0)
        printf("    round %d: alias O_NONBLOCK=%d, description=%d\n",
               stale_round, stale_alias ? 1 : 0, stale_src ? 1 : 0);

    TEST("every dup taken during an F_SETFL sweep sees the description's flag");
    EXPECT_TRUE(stale_round < 0,
                "a dup kept an O_NONBLOCK the description had moved past");

    /* Count what the rounds actually produced, not that they ran. Asserting on
     * a counter the loop bumps unconditionally says only that the loop body
     * executed; a dup() failing every time would still have passed it. The
     * budget can also end the loop early, so the count is what shows the window
     * was sampled.
     */
    TEST("the race window was sampled enough times to mean something");
    EXPECT_TRUE(dups_taken >= MIN_ROUNDS * BATCH || stale_round >= 0,
                "host too slow or the pause handshake stalled");

    close(pipe_rd);
    close(pipe_wr);
    int won, lost = dups_against_close(&won);
    printf("    %d dups won against the close, %d without O_NONBLOCK\n", won,
           lost);
    TEST("a dup keeps O_NONBLOCK when its source is closed meanwhile");
    if (lost < 0)
        FAIL("a call failed");
    else
        EXPECT_TRUE(won >= MIN_ROUNDS && lost == 0,
                    "the flag is gone, or too few dups won to tell");

    for (int onto = 0; onto < 2; onto++) {
        int stale = dups_against_close_and_set(onto, &won);
        printf("    %d dups won against the close, %d with an old flag\n", won,
               stale);
        TEST(onto ? "a dup2 onto the other name keeps the flag set there"
                  : "a dup sees a flag set through another name as its source "
                    "closes");
        if (stale < 0)
            FAIL("a call failed");
        else
            EXPECT_TRUE(won >= MIN_ROUNDS && stale == 0,
                        "the old flag stays, or too few dups won to tell");
    }

    int rounds, stale = epoll_dups_against_set(&rounds);
    printf("    %d dups of an epoll descriptor, %d with an old flag\n", rounds,
           stale);
    TEST("a dup of an epoll descriptor sees a flag set meanwhile");
    EXPECT_TRUE(rounds >= MIN_ROUNDS && stale == 0,
                "the old flag stays, or a call failed");

    TEST("a dup has the owner of an eventfd and of an epoll descriptor");
    EXPECT_TRUE(
        dup_keeps_owner(eventfd(0, 0)) && dup_keeps_owner(epoll_create1(0)),
        "the dup has none");

    SUMMARY("test-dup-setfl-race");
    return fails ? 1 : 0;
}
