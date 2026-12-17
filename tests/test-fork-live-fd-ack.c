/*
 * A grandchild's memory against its parent's writes after fork
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A fork child forks a grandchild and writes the shared word as soon as fork
 * returns. The grandchild has to read the value from before the fork. A second
 * child forks a grandchild over untouched memory, then maps a file MAP_SHARED
 * there, writes it and forks again, which copies the file's bytes into the slab
 * file with pwrite. That grandchild has to read zeros there.
 *
 * The lane makes the grandchild map the child's live slab file, holds it before
 * it maps, and gives the fork socket room for the whole payload, so only the
 * child's wait for that mapping keeps the write out of the grandchild.
 */

#if !defined(__aarch64__)
#error "test-fork-live-fd-ack is aarch64-only"
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define EARLY_MARK 0x4541524c594d524bULL
#define LATE_MARK 0x4c4154454d41524bULL

/* Exit codes of the grandchild, passed on by the child. */
enum {
    KEPT = 0,
    SAW_LATE = 2,
    LOST = 3,
    CHILD_ERROR = 4,
};

static int wait_status(pid_t pid)
{
    int status;
    if (waitpid(pid, &status, 0) != pid)
        return CHILD_ERROR;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

/* Fork; the new process exits KEPT when *@word holds EARLY_MARK, SAW_LATE when
 * it holds LATE_MARK, and LOST otherwise. It runs in registers only, because
 * without the wait its stack would show the caller's writes after the fork too.
 *
 * Returns the pid, or a negative errno.
 */
static long fork_and_check(volatile uint64_t *word)
{
    long ret;
    __asm__ volatile(
        "mov x0, #17\n\t" /* SIGCHLD */
        "mov x1, #0\n\t"
        "mov x2, #0\n\t"
        "mov x3, #0\n\t"
        "mov x4, #0\n\t"
        "mov x8, #220\n\t" /* clone */
        "svc #0\n\t"
        "cbnz x0, 1f\n\t"
        "ldr x1, [%1]\n\t"
        "mov x0, #0\n\t" /* KEPT */
        "cmp x1, %2\n\t"
        "b.eq 2f\n\t"
        "mov x0, #2\n\t" /* SAW_LATE */
        "cmp x1, %3\n\t"
        "b.eq 2f\n\t"
        "mov x0, #3\n" /* LOST */
        "2:\n\t"
        "mov x8, #94\n\t" /* exit_group */
        "svc #0\n"
        "1:\n\t"
        "mov %0, x0"
        : "=r"(ret)
        : "r"(word), "r"(EARLY_MARK), "r"(LATE_MARK)
        : "x0", "x1", "x2", "x3", "x4", "x8", "memory", "cc");
    return ret;
}

/* Runs in the first child, whose fork sends its live slab file. */
static int child(volatile uint64_t *word)
{
    long pid = fork_and_check(word);
    *word = LATE_MARK;
    if (pid < 0)
        return CHILD_ERROR;
    return wait_status((pid_t) pid);
}

#define SPAN 0x10000

/* Runs in the second child. The grandchild waits on @go before it reads. */
static int overlay_child(void)
{
    unsigned char *r = mmap(NULL, SPAN, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int go[2];
    if (r == MAP_FAILED || pipe(go) < 0)
        return CHILD_ERROR;

    pid_t pid = fork();
    if (pid == 0) {
        char b;
        close(go[1]); /* a dead parent then ends the read with EOF */
        if (read(go[0], &b, 1) != 1)
            _exit(CHILD_ERROR);
        for (size_t i = 0; i < SPAN; i++)
            if (r[i])
                _exit(SAW_LATE);
        _exit(KEPT);
    }
    close(go[0]);
    if (pid < 0)
        return CHILD_ERROR;

    char path[] = "/tmp/test-fork-live-fd-ack-XXXXXX";
    int fd = mkstemp(path);
    int rc = CHILD_ERROR;
    if (fd >= 0) {
        unlink(path);
        if (ftruncate(fd, SPAN) == 0 &&
            mmap(r, SPAN, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd,
                 0) == r) {
            memset(r, 0x5a, SPAN);
            pid_t sync = fork();
            if (sync == 0)
                _exit(0);
            if (sync > 0 && wait_status(sync) == 0)
                rc = KEPT;
        }
    }
    if (write(go[1], "g", 1) != 1)
        rc = CHILD_ERROR;
    int grc = wait_status(pid);
    return rc == KEPT ? grc : rc;
}

int main(void)
{
    volatile uint64_t *word = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (word == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    *word = EARLY_MARK;

    pid_t pid = fork();
    if (pid == 0)
        _exit(child(word));

    TEST("grandchild misses its parent's write after fork");
    int rc = pid < 0 ? CHILD_ERROR : wait_status(pid);
    if (rc == KEPT) {
        PASS();
    } else if (rc == SAW_LATE) {
        FAIL("the child's write after fork reached the grandchild");
    } else if (rc == LOST) {
        FAIL("the grandchild lost the bytes it had at fork");
    } else {
        char msg[64];
        snprintf(msg, sizeof(msg), "the grandchild ended with status %d", rc);
        FAIL(msg);
    }

    pid = fork();
    if (pid == 0)
        _exit(overlay_child());

    TEST("grandchild misses a later file overlay sync");
    rc = pid < 0 ? CHILD_ERROR : wait_status(pid);
    if (rc == KEPT) {
        PASS();
    } else if (rc == SAW_LATE) {
        FAIL("the overlay bytes copied after fork reached the grandchild");
    } else {
        char msg[64];
        snprintf(msg, sizeof(msg), "the grandchild ended with status %d", rc);
        FAIL(msg);
    }

    SUMMARY("test-fork-live-fd-ack");
    return fails ? 1 : 0;
}
