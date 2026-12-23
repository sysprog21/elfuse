/*
 * Fixed page inside an executable mapping, across fork
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A dynamic loader maps a library's data segment fixed into the library's
 * executable reservation. This test does the same with one page, after a fixed
 * page just above the heap, and checks that a fork child keeps both.
 *
 * The test matrix runs it with elfuse's region-copy fork and bounds the size of
 * the regions the child receives: a copy range that covers both pages would
 * also send everything between them.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define PAGE ((size_t) 4096)
#define LIB_LEN ((size_t) 2 << 20)
#define ANON (MAP_PRIVATE | MAP_ANONYMOUS)

int main(void)
{
    printf("test-fork-rx-span: starting\n");

    TEST("page above the heap and page inside an executable mapping");
    uintptr_t brk_now = (uintptr_t) sbrk(0);
    void *near_at = (void *) ((brk_now + LIB_LEN + PAGE - 1) & -PAGE);
    unsigned char *near_heap = mmap(near_at, PAGE, PROT_READ | PROT_WRITE,
                                    ANON | MAP_FIXED_NOREPLACE, -1, 0);
    unsigned char *lib =
        mmap(NULL, LIB_LEN, PROT_READ | PROT_EXEC, ANON, -1, 0);
    unsigned char *data = MAP_FAILED;
    if (lib != MAP_FAILED)
        data = mmap(lib + LIB_LEN / 2, PAGE, PROT_READ | PROT_WRITE,
                    ANON | MAP_FIXED, -1, 0);
    int placed = near_heap == near_at && data != MAP_FAILED;
    EXPECT_TRUE(placed, "mmap failed");

    if (placed) {
        TEST("child keeps both pages");
        near_heap[0] = 0x5a;
        data[0] = 0xa5;
        pid_t child = fork();
        if (child == 0)
            _exit(near_heap[0] == 0x5a && data[0] == 0xa5 ? 0 : 1);
        int status = 0;
        EXPECT_TRUE(child > 0 && waitpid(child, &status, 0) == child &&
                        WIFEXITED(status) && WEXITSTATUS(status) == 0,
                    "page lost across fork");
    }

    SUMMARY("test-fork-rx-span");
    return fails ? 1 : 0;
}
