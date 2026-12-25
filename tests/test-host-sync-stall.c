/*
 * Guest memory writes while the host flushes its file systems, and fork after
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * macOS flushes every file system each 30 s. If guest memory were a mapped
 * file, a flush with 512 MiB or more of it in memory would hold up the first
 * write to each new page for 1 to 5 s, and a fork that clones the file would
 * take as long (issue #559). The lane runs sync on the host once this program
 * says it is ready, and the program fails when one write or one fork took
 * MAX_STALL_MS or longer. It then exits 2 when nothing else went wrong, so that
 * the lane can excuse a loaded host.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define FILL_LEN ((size_t) 640 << 20)
#define MAP_LEN ((size_t) 1024 << 20)
#define HOST_PAGE 16384
#define RUN_MS 5000

/* In the last MiB of a 1 TiB guest. Without a dirty page there, the flush of
 * the mapped file was fast. An M1 or M2 host gives the guest 64 GiB, where the
 * stall is too short to tell from a hiccup, so the test skips itself.
 */
#define TOP_ADDR (((uintptr_t) 1 << 40) - ((uintptr_t) 1 << 20))
#define TOP_LEN ((size_t) 64 << 10)
/* The stall took 1055 ms or more, a hiccup of a busy host up to 382 ms. */
#define MAX_STALL_MS 800

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000 + (uint64_t) ts.tv_nsec;
}

int main(void)
{
    volatile uint8_t *p = mmap(NULL, MAP_LEN, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    volatile uint8_t *top =
        mmap((void *) TOP_ADDR, TOP_LEN, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    if (top == MAP_FAILED) {
        printf("skipped: the guest has less than 1 TiB (%s)\n",
               strerror(errno));
        return errno == ENOMEM ? 77 : 1;
    }
    for (size_t off = 0; off < TOP_LEN; off += HOST_PAGE)
        top[off] = 1;
    for (size_t off = 0; off < FILL_LEN; off += HOST_PAGE)
        p[off] = 1;
    printf("ready\n");
    fflush(stdout);

    uint64_t start = now_ns(), longest = 0;
    for (size_t off = FILL_LEN; off < MAP_LEN; off += HOST_PAGE) {
        uint64_t before = now_ns();
        if (before - start >= RUN_MS * 1000000ULL)
            break;
        p[off] = 1;
        uint64_t took = now_ns() - before;
        if (took > longest)
            longest = took;
        usleep(200);
    }

    int stalls = 0;
    printf("longest write %llu ms\n", (unsigned long long) longest / 1000000);
    TEST("no guest write waits for a host flush");
    stalls += longest >= MAX_STALL_MS * 1000000ULL;
    EXPECT_TRUE(longest < MAX_STALL_MS * 1000000ULL, "a write stalled");

    longest = 0;
    bool forked = true;
    for (int i = 0; i < 3; i++) {
        top[0]++;
        uint64_t before = now_ns();
        pid_t pid = fork();
        if (pid == 0)
            _exit(0);
        uint64_t took = now_ns() - before;
        if (took > longest)
            longest = took;
        int status;
        forked &= pid > 0 && waitpid(pid, &status, 0) == pid && status == 0;
    }
    printf("longest fork %llu ms\n", (unsigned long long) longest / 1000000);
    TEST("fork works with the memory in use");
    EXPECT_TRUE(forked, "a fork failed");
    TEST("fork does not slow down with the memory in use");
    stalls += longest >= MAX_STALL_MS * 1000000ULL;
    EXPECT_TRUE(longest < MAX_STALL_MS * 1000000ULL, "a fork stalled");

    SUMMARY("test-host-sync-stall");
    if (fails == 0)
        return 0;
    return fails == stalls ? 2 : 1;
}
