/*
 * Bytes left behind in PROT_NONE memory
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * mprotect to PROT_NONE keeps a page's bytes, and opening it again shows them.
 * Dropping the mapping, or replacing it, or the whole image, discards them: the
 * next mapping at that address reads as zeros. Each case writes a mapping,
 * drops it one way, then reserves the address PROT_NONE and opens it, which is
 * the one kind of mapping elfuse does not zero itself.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

extern char **environ;

/* Where every case maps. The image after the exec gets it in argv. */
static void *addr;
#define LEN ((size_t) 4 << 20)

/* The new image's own mappings took addr, which a random layout allows. */
#define CHECK_ADDR_IN_USE 3
#define MARK 0x4e4f4e454d41524bULL

static int map_at(int prot, int fixed_flag)
{
    void *p =
        mmap(addr, LEN, prot, MAP_PRIVATE | MAP_ANONYMOUS | fixed_flag, -1, 0);
    return p == addr ? 0 : -1;
}

static int map_written(void)
{
    if (map_at(PROT_READ | PROT_WRITE, MAP_FIXED_NOREPLACE) < 0)
        return -1;
    volatile uint64_t *p = addr;
    for (size_t i = 0; i < LEN / 8; i++)
        p[i] = MARK;
    return 0;
}

/* Open the mapping at addr and count the words that are not @want. */
static long open_and_count(uint64_t want)
{
    if (mprotect(addr, LEN, PROT_READ) != 0)
        return -1;
    const volatile uint64_t *p = addr;
    long other = 0;
    for (size_t i = 0; i < LEN / 8; i++)
        other += p[i] != want;
    return other;
}

/* Whether the kernel refuses to write one byte to @p. */
static bool read_faults(void *p)
{
    int fds[2];
    if (pipe(fds) != 0)
        return false;
    bool faults =
        write(fds[1], "x", 1) == 1 && read(fds[0], p, 1) < 0 && errno == EFAULT;
    close(fds[0]);
    close(fds[1]);
    return faults;
}

/* Report @other, the result of open_and_count, and unmap addr. */
static void expect_none(const char *name, long other)
{
    TEST(name);
    if (other == 0)
        PASS();
    else if (other < 0)
        FAIL("could not set up the mapping");
    else
        FAIL("wrong bytes after the mapping was opened");
    munmap(addr, LEN);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "check")) {
        addr = (void *) (uintptr_t) strtoull(argv[2], NULL, 16);
        if (map_at(PROT_NONE, MAP_FIXED_NOREPLACE) < 0)
            return errno == EEXIST ? CHECK_ADDR_IN_USE : 2;
        long other = open_and_count(0);
        return other < 0 ? 2 : other > 0;
    }

    addr = mmap(NULL, LEN, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr == MAP_FAILED || munmap(addr, LEN) != 0) {
        perror("mmap");
        return 1;
    }

    long n = -1;
    if (map_written() == 0 && mprotect(addr, LEN, PROT_NONE) == 0)
        n = open_and_count(MARK);
    expect_none("mprotect to PROT_NONE and back keeps the bytes", n);

    n = -1;
    if (map_written() == 0 && map_at(PROT_NONE, MAP_FIXED) == 0)
        n = open_and_count(0);
    expect_none("MAP_FIXED PROT_NONE over a mapping discards them", n);

    n = -1;
    if (map_written() == 0 && mprotect(addr, LEN, PROT_NONE) == 0 &&
        map_at(PROT_NONE, MAP_FIXED) == 0)
        n = open_and_count(0);
    expect_none("MAP_FIXED over PROT_NONE memory discards them", n);

    n = -1;
    if (map_written() == 0 && mprotect(addr, LEN, PROT_NONE) == 0 &&
        munmap(addr, LEN) == 0 && map_at(PROT_NONE, MAP_FIXED_NOREPLACE) == 0)
        n = open_and_count(0);
    expect_none("munmap of PROT_NONE memory discards them", n);

    /* MAP_NORESERVE, or Linux splits the mapping where it was opened and mremap
     * refuses to grow it.
     */
    n = -1;
    char *opened = (char *) addr + LEN / 4;
    if (mmap(addr, LEN / 2, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE,
             -1, 0) == addr &&
        mprotect(opened, LEN / 4, PROT_READ | PROT_WRITE) == 0) {
        memset(opened, 1, LEN / 4);
        if (mprotect(opened, LEN / 4, PROT_NONE) == 0 &&
            mremap(addr, LEN / 2, LEN, 0) == addr && munmap(addr, LEN) == 0 &&
            map_at(PROT_NONE, MAP_FIXED_NOREPLACE) == 0)
            n = open_and_count(0);
    }
    expect_none("munmap after growing it in place discards them", n);

    n = -1;
    bool in_use = false;
    if (map_written() == 0 && mprotect(addr, LEN, PROT_NONE) == 0) {
        char arg[32];
        snprintf(arg, sizeof(arg), "%lx", (unsigned long) (uintptr_t) addr);
        pid_t pid = fork();
        if (pid == 0) {
            char *check_argv[] = {argv[0], "check", arg, NULL};
            execve("/proc/self/exe", check_argv, environ);
            _exit(2);
        }
        int status;
        if (pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
            WEXITSTATUS(status) != 2) {
            in_use = WEXITSTATUS(status) == CHECK_ADDR_IN_USE;
            n = WEXITSTATUS(status);
        }
    }
    if (in_use) {
        TEST("execve discards PROT_NONE memory");
        printf("SKIP (address in use)\n");
        munmap(addr, LEN);
    } else {
        expect_none("execve discards PROT_NONE memory", n);
    }

    /* The break goes up by LEN, then back down to a page that stays. */
    n = -1;
    bool shrunk = false, released_faults = false;
    void *mapped = addr;
    char *old_brk = (char *) syscall(SYS_brk, 0);
    char *heap =
        (char *) (((uintptr_t) old_brk + 0xffff) & ~(uintptr_t) 0xffff);
    char *top = heap + 4096 + LEN - 100;
    if ((char *) syscall(SYS_brk, top) == top) {
        memset(heap, 1, 4096 + LEN);
        if ((char *) syscall(SYS_brk, heap + 100) == heap + 100) {
            addr = heap + 4096;
            shrunk = true;
            released_faults = read_faults(addr);
            if (heap[200] == 1 && map_at(PROT_NONE, MAP_FIXED_NOREPLACE) == 0)
                n = open_and_count(0);
        }
    }
    expect_none("shrinking the heap discards its pages", n);
    TEST("shrinking the heap unmaps its pages");
    if (!shrunk)
        FAIL("could not shrink the heap");
    else if (released_faults)
        PASS();
    else
        FAIL("a released page can still be written");

    /* The new break cuts through a file mapped into the heap. */
    TEST("shrinking the heap keeps a file page below the break");
    FILE *file = tmpfile();
    char page[4096], back = 0;
    memset(page, 'f', sizeof(page));
    for (int i = 0; file && i < 16; i++)
        fwrite(page, sizeof(page), 1, file);
    if (!file || fflush(file) != 0 || (char *) syscall(SYS_brk, top) != top ||
        mmap(heap + 0x10000, 0x10000, PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_FIXED, fileno(file), 0) != heap + 0x10000 ||
        (char *) syscall(SYS_brk, heap + 0x11000) != heap + 0x11000) {
        FAIL("could not set up the mapping");
    } else {
        bool kept = !memcmp(heap + 0x10000, page, sizeof(page));
        heap[0x10000] = 'w';
        if (kept && pread(fileno(file), &back, 1, 0) == 1 && back == 'w')
            PASS();
        else
            FAIL("the page lost the file");
    }
    syscall(SYS_brk, old_brk);
    addr = mapped;

    /* Two reservations, the first opened and closed before the second is made,
     * are one mapping to mremap once both are open.
     */
    TEST("mremap takes both halves of a reservation");
    char *half = (char *) addr + LEN / 2;
    if (mmap(addr, LEN / 2, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1,
             0) != addr ||
        mprotect(addr, LEN / 2, PROT_READ | PROT_WRITE) != 0) {
        FAIL("could not set up the mapping");
    } else {
        *(char *) addr = 1;
        void *moved = MAP_FAILED;
        if (mprotect(addr, LEN / 2, PROT_NONE) != 0 ||
            mmap(half, LEN / 2, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1,
                 0) != half ||
            mprotect(addr, LEN, PROT_READ | PROT_WRITE) != 0) {
            FAIL("could not set up the second half");
        } else {
            moved = mremap(addr, LEN, 2 * LEN, MREMAP_MAYMOVE);
            if (moved != MAP_FAILED && *(char *) moved == 1)
                PASS();
            else
                FAIL("mremap refused or lost the bytes");
        }
        munmap(addr, LEN);
        if (moved != MAP_FAILED)
            munmap(moved, 2 * LEN);
    }

    /* Each opened page splits the filler twice, which fills elfuse's table of
     * 4096 regions, so opening part of addr cannot be recorded as a split.
     * Last, because elfuse grows the heap no further after that.
     */
    n = -1;
    size_t filler_len = (size_t) 4200 * 4096;
    char *filler = MAP_FAILED;
    if (map_at(PROT_NONE, MAP_FIXED_NOREPLACE) == 0)
        filler = mmap(NULL, filler_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS,
                      -1, 0);
    if (filler != MAP_FAILED) {
        for (size_t off = 4096; off < filler_len; off += 8192)
            mprotect(filler + off, 4096, PROT_READ | PROT_WRITE);
        if (mprotect(opened, LEN / 4, PROT_READ | PROT_WRITE) == 0) {
            memset(opened, 1, LEN / 4);
            if (munmap(addr, LEN) == 0 && munmap(filler, filler_len) == 0 &&
                map_at(PROT_NONE, MAP_FIXED_NOREPLACE) == 0)
                n = open_and_count(0);
        }
    }
    expect_none("munmap with a full region table discards them", n);

    SUMMARY("test-prot-none-zero");
    return fails ? 1 : 0;
}
