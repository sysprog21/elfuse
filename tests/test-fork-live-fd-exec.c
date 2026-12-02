/*
 * A grandchild's memory across its parent's mmap and execve
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A fork child forks a grandchild, replaces part of a mapping, then calls
 * execve. The grandchild must keep its own copy, including pages that it first
 * reads after the execve.
 *
 * The lane sets ELFUSE_FORK_CLONE_FAULT=nested, so the grandchild maps the
 * child's live slab file and not a clone of it. A hole punched in that file
 * would zero the pages the grandchild has not copied.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

extern char **environ;

#define MAP_LEN ((size_t) 4 << 20)
#define WORDS (MAP_LEN / 8)
#define TOP_MARK 0x544f504d41524b21ULL
#define CHILD_MARK 0x4348494c444d524bULL

/* Exit codes of the grandchild, passed on by the child. */
enum {
    KEPT = 0,
    LOST_BYTES = 2,
    NO_SIGNAL = 3,
    CHILD_ERROR = 4,
};

static void fill(volatile uint64_t *p, size_t from, size_t to, uint64_t mark)
{
    for (size_t i = from; i < to; i++)
        p[i] = mark ^ i;
}

static int wait_status(pid_t pid)
{
    int status;
    if (waitpid(pid, &status, 0) != pid)
        return CHILD_ERROR;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

/* Wait until the child's new image runs, then read the mapping for the first
 * time.
 */
static int grandchild(const volatile uint64_t *map, int fd)
{
    char c;
    if (read(fd, &c, 1) != 1)
        return NO_SIGNAL;
    for (size_t i = 0; i < WORDS; i++) {
        if (map[i] != ((i < WORDS / 2 ? TOP_MARK : CHILD_MARK) ^ i))
            return LOST_BYTES;
    }
    return KEPT;
}

/* Runs in the first child: fork the grandchild, then replace this image. */
static int child(char *self, volatile uint64_t *map)
{
    int fds[2];
    fill(map, WORDS / 2, WORDS, CHILD_MARK);
    if (pipe(fds) != 0)
        return CHILD_ERROR;
    pid_t pid = fork();
    if (pid < 0)
        return CHILD_ERROR;
    if (pid == 0) {
        close(fds[1]);
        _exit(grandchild(map, fds[0]));
    }
    close(fds[0]);

    /* Replace 2 MiB after sending the live fd. Leave both ends for execve to
     * clear, so writes here cannot give the grandchild a copy of them.
     */
    volatile uint64_t *middle = map + WORDS / 4;
    if (mmap((void *) middle, MAP_LEN / 2, PROT_READ | PROT_WRITE,
             MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != middle)
        return CHILD_ERROR;
    for (size_t i = 0; i < WORDS / 2; i++) {
        if (middle[i] != 0)
            return CHILD_ERROR;
    }

    char fd_arg[16], pid_arg[16];
    snprintf(fd_arg, sizeof(fd_arg), "%d", fds[1]);
    snprintf(pid_arg, sizeof(pid_arg), "%d", (int) pid);
    char *argv[] = {self, "reset", fd_arg, pid_arg, NULL};
    execve("/proc/self/exe", argv, environ);
    return CHILD_ERROR;
}

int main(int argc, char **argv)
{
    /* The child's new image: let the grandchild go on, and report for it. */
    if (argc > 3 && !strcmp(argv[1], "reset")) {
        if (write(atoi(argv[2]), "x", 1) != 1)
            return CHILD_ERROR;
        return wait_status(atoi(argv[3]));
    }

    volatile uint64_t *map = mmap(NULL, MAP_LEN, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    fill(map, 0, WORDS, TOP_MARK);

    pid_t pid = fork();
    if (pid == 0)
        _exit(child(argv[0], map));

    TEST("grandchild keeps its memory across mmap and execve");
    int rc = pid < 0 ? CHILD_ERROR : wait_status(pid);
    if (rc == KEPT) {
        PASS();
    } else if (rc == LOST_BYTES) {
        FAIL("the child's mmap or execve changed the grandchild's mapping");
    } else {
        char msg[64];
        snprintf(msg, sizeof(msg), "the grandchild ended with status %d", rc);
        FAIL(msg);
    }

    SUMMARY("test-fork-live-fd-exec");
    return fails ? 1 : 0;
}
