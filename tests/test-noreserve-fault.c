/*
 * First touch of MAP_NORESERVE memory
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * elfuse maps such memory at the first touch, up to 2 MiB at a time. A fill
 * must not discard bytes the guest already stored in that block, whether an
 * older mapping holds them or another thread wrote them during the fill, and
 * must not open an address that is a hole or PROT_NONE.
 */

#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define BLOCK ((size_t) 2 << 20)
#define PAGE ((size_t) 4096)
#define HOLE ((size_t) 64 << 10)

#define ROUNDS 1000
#define HOLE_ROUNDS 200

/* A thread that loses the race for one page many times in a row must not use up
 * a retry budget.
 */
#define SAME_PAGE_ROUNDS 4000

static _Thread_local sigjmp_buf fault_jmp;
static _Thread_local volatile sig_atomic_t fault_armed;
static _Thread_local volatile sig_atomic_t fault_code;

static void on_segv(int sig, siginfo_t *si, void *uc)
{
    (void) uc;
    if (!fault_armed) {
        /* Not a probe: the access faults again and ends the test. */
        signal(sig, SIG_DFL);
        return;
    }
    fault_code = si->si_code;
    siglongjmp(fault_jmp, 1);
}

enum access { LOAD, STORE, FETCH, CLEAN };

/* The si_code of the SIGSEGV that one access raises, or 0 for none. Saving the
 * signal mask would take a system call, which makes a racing access come too
 * late, so SA_NODEFER keeps the mask.
 */
static int access_fault(volatile uint8_t *p, enum access access)
{
    fault_code = 0;
    if (sigsetjmp(fault_jmp, 0) == 0) {
        fault_armed = 1;
        switch (access) {
        case LOAD:
            (void) *p;
            break;
        case STORE:
            *p = 1;
            break;
        case FETCH:
            ((void (*)(void))(uintptr_t) p)();
            break;
        case CLEAN:
            __asm__ volatile("dc civac, %0" : : "r"(p) : "memory");
            break;
        }
    }
    fault_armed = 0;
    return fault_code;
}

/* Map two blocks and return the 2 MiB boundary inside them. *raw is what to
 * unmap.
 */
static uint8_t *map_block(int prot, void **raw)
{
    *raw = mmap(NULL, 2 * BLOCK, prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (*raw == MAP_FAILED)
        return NULL;
    return (uint8_t *) (((uintptr_t) *raw + BLOCK - 1) & ~(BLOCK - 1));
}

/* Map one page at the start of a block that holds nothing else. Find the block
 * with PROT_NONE, since elfuse zeroes other memory when it is unmapped. Without
 * MAP_FIXED or MAP_FIXED_NOREPLACE, which elfuse maps at once and not at the
 * touch.
 */
static uint8_t *map_lone_page(int prot)
{
    void *raw;
    uint8_t *p = map_block(PROT_NONE, &raw);
    if (!p || munmap(raw, 2 * BLOCK) != 0)
        return NULL;
    void *page =
        mmap(p, PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return page == p ? p : NULL;
}

static void test_neighbor_kept(void)
{
    TEST("new mapping keeps its neighbor");
    void *raw;
    uint8_t *p = map_block(PROT_READ | PROT_WRITE, &raw);
    if (!p) {
        FAIL("mmap");
        return;
    }
    memset(p, 0x5a, 2 * HOLE);

    /* Without MAP_FIXED, which elfuse maps at once and not at the touch. */
    void *again = MAP_FAILED;
    if (munmap(p + HOLE, HOLE) == 0)
        again = mmap(p + HOLE, HOLE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (again != p + HOLE) {
        FAIL("the hole was not mapped again");
    } else {
        volatile uint8_t *v = p;
        size_t bad = 0;
        for (size_t i = HOLE; i < 2 * HOLE; i++)
            bad += v[i] != 0;
        for (size_t i = 0; i < HOLE; i++)
            bad += v[i] != 0x5a;
        EXPECT_TRUE(bad == 0, "wrong bytes");
    }
    munmap(raw, 2 * BLOCK);
}

static void test_prot_none(void)
{
    TEST("PROT_NONE refuses and keeps bytes");
    void *raw;
    volatile uint8_t *p = map_block(PROT_READ | PROT_WRITE, &raw);
    if (!p) {
        FAIL("mmap");
        return;
    }
    p[0] = 0x5a;
    if (mprotect((void *) p, PAGE, PROT_NONE) != 0)
        FAIL("mprotect");
    else if (access_fault(p, LOAD) != SEGV_ACCERR)
        FAIL("a read did not raise SEGV_ACCERR");
    else if (mprotect((void *) p, PAGE, PROT_READ) != 0)
        FAIL("mprotect back");
    else
        EXPECT_TRUE(p[0] == 0x5a, "the read discarded the byte");
    munmap(raw, 2 * BLOCK);
}

/* The page is shared with a child that has stored to it, and this process has
 * not touched it. A refused access must not fill it: that would clear the byte.
 */
static void test_refused(void)
{
    TEST("refused access does not fill a page");
    int stored[2], fetched[2];
    volatile uint8_t *p =
        mmap(NULL, PAGE, PROT_READ, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE,
             -1, 0);
    if (p == MAP_FAILED || pipe(stored) != 0 || pipe(fetched) != 0) {
        FAIL("setup");
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        FAIL("fork");
        return;
    }
    char c = 0;
    if (pid == 0) {
        close(fetched[1]);
        if (mprotect((void *) p, PAGE, PROT_READ | PROT_WRITE) != 0)
            _exit(2);
        *p = 0x5a;
        if (write(stored[1], &c, 1) != 1 || read(fetched[0], &c, 1) != 0)
            _exit(2);
        _exit(*p == 0x5a ? 0 : 1);
    }
    close(stored[1]);
    int fetch = 0, store = 0;
    if (read(stored[0], &c, 1) == 1) {
        fetch = access_fault(p, FETCH);
        store = access_fault(p, STORE);
    }
    close(fetched[1]);
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) > 1)
        FAIL("the child did not run");
    else if (fetch != SEGV_ACCERR || store != SEGV_ACCERR)
        FAIL("a refused access did not raise SEGV_ACCERR");
    else
        EXPECT_TRUE(WEXITSTATUS(status) == 0, "the byte was cleared");
    close(stored[0]);
    close(fetched[0]);
    munmap((void *) p, PAGE);
}

/* The CPU reports cache maintenance as a write, but it needs only read
 * permission.
 */
static void test_cache_clean(void)
{
    TEST("cache clean of a read-only page");
    void *raw;
    uint8_t *p = map_block(PROT_READ, &raw);
    if (!p) {
        FAIL("mmap");
        return;
    }
    EXPECT_TRUE(access_fault(p, CLEAN) == 0, "DC CIVAC raised SIGSEGV");
    munmap(raw, 2 * BLOCK);
}

/* Two threads meet at a fresh mapping each round. */
static uint8_t *volatile target;
static atomic_int wrong;
static atomic_uint arrivals;

/* Wait for the other thread. Both leave at once, where a pthread barrier would
 * let the last one run ahead while it wakes the first, and nothing would race.
 */
static void meet(void)
{
    unsigned n = atomic_fetch_add_explicit(&arrivals, 1, memory_order_acq_rel);
    unsigned both = (n | 1) + 1;
    for (unsigned spins = 1;
         atomic_load_explicit(&arrivals, memory_order_acquire) < both; spins++)
        if (spins % 4096 == 0)
            sched_yield();
}

/* Meet, then pick the page to store to. In even rounds both threads fault at
 * once. In odd ones this one comes later, by a step more each time, and stores
 * to the end of the block, which a fill reaches last.
 */
static volatile uint8_t *target_page(int r)
{
    meet();
    if (r % 2 == 0)
        return target + PAGE;
    for (volatile int i = 0; i < r * 16; i++)
        ;
    return target + BLOCK - PAGE;
}

/* Store to one page at one PC with the same registers in every round, so that
 * nothing but the new mapping tells one fault from the next. The round count is
 * in memory for that reason.
 */
static volatile int same_page_round;

static void *same_page_peer(void *arg)
{
    (void) arg;
    for (same_page_round = 0; same_page_round < SAME_PAGE_ROUNDS;
         same_page_round++) {
        meet();
        register volatile uint8_t *p __asm__("x0") = target + PAGE;
        register uint32_t val __asm__("w1") = 0xee;
        __asm__ volatile(
            "mov x2, xzr\n mov x3, xzr\n mov x4, xzr\n mov x5, xzr\n"
            "mov x6, xzr\n mov x7, xzr\n mov x8, xzr\n mov x9, xzr\n"
            "mov x10, xzr\n mov x11, xzr\n mov x12, xzr\n mov x13, xzr\n"
            "mov x14, xzr\n mov x15, xzr\n mov x16, xzr\n mov x17, xzr\n"
            "strb %w1, [%0]"
            :
            : "r"(p), "r"(val)
            : "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
              "x12", "x13", "x14", "x15", "x16", "x17", "memory");
        meet();
        if (target[PAGE] != 0xee)
            atomic_fetch_add_explicit(&wrong, 1, memory_order_relaxed);
        meet();
    }
    return NULL;
}

static void *store_peer(void *arg)
{
    (void) arg;
    for (int r = 0; r < ROUNDS; r++) {
        volatile uint8_t *p = target_page(r);
        *p = 0xee;
        meet();
        if (*p != 0xee)
            atomic_fetch_add_explicit(&wrong, 1, memory_order_relaxed);
        meet();
    }
    return NULL;
}

/* End the test: the peer waits in meet, so there is no way to go on. */
static void give_up(const char *why)
{
    FAIL(why);
    SUMMARY("test-noreserve-fault");
    fflush(stdout);
    _exit(1);
}

static void store_main(uint8_t *p)
{
    volatile uint8_t *v = p;
    meet();
    *v = 0x11;
    meet();
    if (*v != 0x11)
        atomic_fetch_add_explicit(&wrong, 1, memory_order_relaxed);
    meet();
}

/* Load from one page while the other thread changes its permissions. */
static void *reprotect_peer(void *arg)
{
    (void) arg;
    for (int r = 0; r < SAME_PAGE_ROUNDS; r++) {
        meet();
        if (access_fault(target + PAGE, LOAD) != 0)
            atomic_fetch_add_explicit(&wrong, 1, memory_order_relaxed);
        meet();
    }
    return NULL;
}

/* For 64 rounds in turn, the mprotect maps the page itself or changes one that
 * the store before it has filled.
 */
static void reprotect_main(uint8_t *p)
{
    static int round;
    bool fill = round++ / 64 % 2 != 0;
    meet();
    if (fill)
        *(volatile uint8_t *) p = 1;
    if (mprotect(p, 2 * PAGE, PROT_READ) != 0)
        atomic_fetch_add_explicit(&wrong, 1, memory_order_relaxed);
    meet();
}

/* The write is refused whether or not the read has filled the page yet. */
static void *refused_peer(void *arg)
{
    (void) arg;
    for (int r = 0; r < ROUNDS; r++) {
        meet();
        if (access_fault(target, STORE) != SEGV_ACCERR)
            atomic_fetch_add_explicit(&wrong, 1, memory_order_relaxed);
        meet();
    }
    return NULL;
}

static void refused_main(uint8_t *p)
{
    meet();
    if (access_fault(p, LOAD) != 0)
        atomic_fetch_add_explicit(&wrong, 1, memory_order_relaxed);
    meet();
}

/* Read a hole in the block until the fill of its lone page is over. */
static atomic_bool filled;

static void *hole_peer(void *arg)
{
    (void) arg;
    for (int r = 0; r < HOLE_ROUNDS; r++) {
        meet();
        bool last;
        do {
            last = atomic_load_explicit(&filled, memory_order_acquire);
            if (access_fault(target + BLOCK - HOLE, LOAD) != SEGV_MAPERR)
                atomic_fetch_add_explicit(&wrong, 1, memory_order_relaxed);
        } while (!last);
        meet();
    }
    return NULL;
}

static void hole_main(uint8_t *p)
{
    atomic_store_explicit(&filled, false, memory_order_relaxed);
    meet();
    *(volatile uint8_t *) p = 1;
    atomic_store_explicit(&filled, true, memory_order_release);
    meet();
}

/* With lone_page, leave each round's page mapped. An munmap can keep the page
 * table of a partly mapped block, and a fill that finds one skips the case
 * under test, so every round needs a block that was never filled.
 */
static void race(const char *name,
                 int rounds,
                 bool lone_page,
                 int prot,
                 void *(*peer)(void *),
                 void (*body)(uint8_t *))
{
    TEST(name);
    fflush(stdout);
    pthread_t t;
    atomic_store_explicit(&arrivals, 0, memory_order_relaxed);
    atomic_store_explicit(&wrong, 0, memory_order_relaxed);
    errno = pthread_create(&t, NULL, peer, NULL);
    if (errno != 0) {
        FAIL("pthread_create");
        return;
    }
    uint8_t *first = NULL;
    for (int r = 0; r < rounds; r++) {
        void *raw;
        uint8_t *p = lone_page ? map_lone_page(prot) : map_block(prot, &raw);
        if (!p)
            give_up("mmap");

        /* elfuse counts retries per page, so these rounds need one address. */
        if (!first)
            first = p;
        if (!lone_page && p != first)
            give_up("the mapping moved");
        target = p;
        body(p);
        if (!lone_page)
            munmap(raw, 2 * BLOCK);
    }
    pthread_join(t, NULL);
    int n = atomic_load_explicit(&wrong, memory_order_relaxed);
    if (n)
        printf("[%d wrong] ", n);
    EXPECT_TRUE(n == 0, "wrong result in a race");
}

int main(void)
{
    /* A thread killed by a wrong SIGSEGV leaves the other one waiting in meet.
     */
    alarm(30);

    struct sigaction sa = {.sa_sigaction = on_segv,
                           .sa_flags = SA_SIGINFO | SA_NODEFER};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    test_neighbor_kept();
    test_prot_none();
    test_refused();
    test_cache_clean();
    race("no store lost to a fill", ROUNDS, false, PROT_READ | PROT_WRITE,
         store_peer, store_main);
    race("refused write is SEGV_ACCERR", ROUNDS, false, PROT_READ, refused_peer,
         refused_main);
    race("many races for one page", SAME_PAGE_ROUNDS, false,
         PROT_READ | PROT_WRITE, same_page_peer, store_main);
    race("many races against mprotect", SAME_PAGE_ROUNDS, false,
         PROT_READ | PROT_WRITE, reprotect_peer, reprotect_main);
    race("hole stays closed during a fill", HOLE_ROUNDS, true,
         PROT_READ | PROT_WRITE, hole_peer, hole_main);

    SUMMARY("test-noreserve-fault");
    return fails ? 1 : 0;
}
