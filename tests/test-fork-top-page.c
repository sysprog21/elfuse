/*
 * Fixed mappings near the top of the address space, across fork
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * elfuse loads the dynamic linker 4 GiB below the end of the guest's memory.
 * This test maps one page there, as a linker would lie, and more 1 MiB below
 * the end, and checks that a fork child and a grandchild keep them.
 *
 * The test matrix also runs it with elfuse's region-copy fork and bounds the
 * size of the regions the child receives: one range over both places would send
 * nearly 4 GiB. With the argument past-eof it checks only shared mappings that
 * reach past the end of their file.
 */

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define PAGE ((size_t) 4096)
#define BELOW_TOP ((size_t) 1 << 20)
#define LINKER_BELOW_TOP ((size_t) 4 << 30)
#define FILE_LEN (4 * PAGE)
#define COPY_PIECE ((size_t) 1 << 20)
#define MARK 0x5a

/* The address 1 MiB below the end of the guest: 1 TiB or, on hosts that allow
 * less, 256 GiB or 64 GiB. An end past the guest's own is refused.
 */
static unsigned char *find_top(void)
{
    static const size_t tops[] = {(size_t) 1 << 40, (size_t) 1 << 38,
                                  (size_t) 1 << 36};
    for (size_t i = 0; i < sizeof(tops) / sizeof(tops[0]); i++) {
        void *at = (void *) (tops[i] - BELOW_TOP);
        void *p =
            mmap(at, PAGE, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == at)
            return p;
        if (p != MAP_FAILED)
            munmap(p, PAGE);
    }
    return NULL;
}

/* An unlinked file of FILE_LEN bytes, all MARK. Returns the fd, or -1. */
static int marked_file(void)
{
    char name[] = "/tmp/test-fork-top-page-XXXXXX";
    unsigned char bytes[FILE_LEN];
    int fd = mkstemp(name);
    if (fd < 0)
        return -1;
    unlink(name);
    memset(bytes, MARK, sizeof(bytes));
    if (write(fd, bytes, sizeof(bytes)) != (ssize_t) sizeof(bytes)) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool exited_0(pid_t pid)
{
    int status;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

/* Whether a child, and a child of its own, read MARK at @at. */
static bool descendants_read(volatile unsigned char *at)
{
    pid_t child = fork();
    if (child == 0) {
        if (*at != MARK)
            _exit(1);
        pid_t grandchild = fork();
        if (grandchild == 0)
            _exit(*at == MARK ? 0 : 1);
        _exit(exited_0(grandchild) ? 0 : 1);
    }
    return exited_0(child);
}

/* Whether a child reads MARK at @at once it has made the page readable. */
static bool child_opens(unsigned char *at)
{
    pid_t child = fork();
    if (child == 0)
        _exit(mprotect(at, PAGE, PROT_READ) == 0 && *at == MARK ? 0 : 1);
    return exited_0(child);
}

/* Whether a grandchild that reads @at dies with SIGBUS. */
static bool grandchild_gets_sigbus(volatile unsigned char *at)
{
    pid_t child = fork();
    if (child == 0) {
        int status;
        pid_t grandchild = fork();
        if (grandchild == 0) {
            (void) *at;
            _exit(0);
        }
        _exit(grandchild > 0 && waitpid(grandchild, &status, 0) == grandchild &&
                      WIFSIGNALED(status) && WTERMSIG(status) == SIGBUS
                  ? 0
                  : 1);
    }
    return exited_0(child);
}

static void test_past_eof(unsigned char *top)
{
    TEST("shared mapping past the end of its file");
    int fd = marked_file();
    void *p = mmap(top, 2 * FILE_LEN, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_FIXED, fd, 0);
    close(fd);
    EXPECT_TRUE(p == top && descendants_read(top),
                "fork failed, or the file's bytes are lost");
    TEST("a grandchild gets SIGBUS past the end of the file");
    EXPECT_TRUE(p == top && grandchild_gets_sigbus(top + FILE_LEN),
                "no SIGBUS");
}

/* One page past the end of a file. On a host with 16 KiB pages the file covers
 * the three pages after it too. The region copy sends 1 MiB at a time from the
 * lowest page on, and its second piece starts two pages above @file.
 */
static void test_past_eof_tail(unsigned char *file)
{
    TEST("pages after a mapping past the end of its file");
    unsigned char *low = file + 2 * PAGE - COPY_PIECE;
    unsigned char *high = file + 4 * PAGE;
    const int anon = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
    int fd = marked_file();
    bool mapped =
        mmap(low, PAGE, PROT_READ | PROT_WRITE, anon, -1, 0) == low &&
        mmap(high, PAGE, PROT_READ | PROT_WRITE, anon, -1, 0) == high &&
        mmap(file, PAGE, PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_FIXED_NOREPLACE, fd, FILE_LEN) == file;
    close(fd);
    if (mapped)
        *high = MARK;
    EXPECT_TRUE(mapped && descendants_read(high), "fork failed");
}

int main(int argc, char **argv)
{
    printf("test-fork-top-page: starting\n");

    TEST("page 1 MiB below the end of guest memory");
    unsigned char *top = find_top();
    EXPECT_TRUE(top, "mmap failed");
    if (!top)
        return 1;

    if (argc > 1 && strcmp(argv[1], "past-eof") == 0) {
        test_past_eof_tail(top - 2 * COPY_PIECE);
        test_past_eof(top);
        SUMMARY("test-fork-top-page");
        return fails ? 1 : 0;
    }

    TEST("page in the dynamic linker's place");
    unsigned char *linker = top + BELOW_TOP - LINKER_BELOW_TOP;
    EXPECT_TRUE(mmap(linker, PAGE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1,
                     0) == linker,
                "mmap failed");
    if (fails)
        return 1;

    top[0] = linker[0] = MARK;
    TEST("child and grandchild keep the page");
    EXPECT_TRUE(descendants_read(top), "page lost across fork");
    TEST("child and grandchild keep the linker's page");
    EXPECT_TRUE(descendants_read(linker), "page lost across fork");

    /* Both calls read the file into a mapping that nothing could touch yet. */
    TEST("child reads a PROT_NONE file mapping after MADV_DONTNEED");
    int fd = marked_file();
    unsigned char *file = mmap(top + FILE_LEN, FILE_LEN, PROT_NONE,
                               MAP_PRIVATE | MAP_FIXED, fd, 0);
    EXPECT_TRUE(file == top + FILE_LEN &&
                    madvise(file, FILE_LEN, MADV_DONTNEED) == 0 &&
                    child_opens(file),
                "the file's bytes are lost");

    TEST("child reads a PROT_NONE shared mapping after msync of another");
    file = mmap(file, FILE_LEN, PROT_NONE, MAP_SHARED | MAP_FIXED, fd, 0);
    void *other =
        mmap(NULL, FILE_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    EXPECT_TRUE(file == top + FILE_LEN && other != MAP_FAILED &&
                    msync(other, FILE_LEN, MS_SYNC) == 0 && child_opens(file),
                "the file's bytes are lost");

    SUMMARY("test-fork-top-page");
    return fails ? 1 : 0;
}
