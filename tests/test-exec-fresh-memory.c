/*
 * Memory a new image starts with after execve beside a fork
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The image an execve installs must start on zeroed memory. Checked in two
 * places the old image and its parent wrote and that no syscall zeroes for the
 * new one: the stack, and the address of the parent's mapping, reserved
 * PROT_NONE and then opened. In the fork+execve case the child reads and writes
 * those pages first, so the guest has them mapped when the exec discards them.
 * The parent must keep its own bytes throughout, and so must a child that is
 * alive when the parent itself calls execve.
 */

#include <errno.h>
#include <spawn.h>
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

#define MAP_MIB 128
#define MAP_LEN ((size_t) MAP_MIB << 20)

/* Above 8 GiB, where elfuse's mmap starts, inside the smallest elfuse guest of
 * 64 GiB, and far below where a randomized Linux layout puts the stack and the
 * mmap area, so no image takes it by chance.
 */
#define MAP_ADDR ((uintptr_t) 16 << 30)
#define STAIN_WORDS (512 * 1024 / 8)
#define STACK_MARK 0x5354414b4d41524bULL
#define MAP_MARK 0x4d41504d41524b21ULL
#define CHILD_MARK 0x4348494c444d524bULL

/* Exit codes of the "check" image. */
enum {
    CHECK_OK = 0,
    CHECK_BAD_ARGS = 2,
    CHECK_NO_STACK = 3,
    CHECK_STACK_MARK = 4,
    CHECK_MMAP_FAILED = 5,
    CHECK_MAP_NOT_ZERO = 6,
    CHECK_PIPE = 7,
    CHECK_ADDR_IN_USE = 8,
};

/* Fill STAIN_WORDS of stack below the caller with @mark. */
__attribute__((noinline)) static void stain_stack(uint64_t mark)
{
    volatile uint64_t buf[STAIN_WORDS];
    for (size_t i = 0; i < STAIN_WORDS; i++)
        buf[i] = mark;
    __asm__ volatile("" : : "r"(buf) : "memory");
}

static void fill(volatile uint64_t *p, size_t len, uint64_t mark)
{
    for (size_t i = 0; i < len / 8; i++)
        p[i] = mark;
}

/* Find the [stack] mapping in /proc/self/maps. */
static int stack_range(uintptr_t *lo, uintptr_t *hi)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return -1;
    char line[256];
    int found = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "[stack]") &&
            sscanf(line, "%lx-%lx", (unsigned long *) lo,
                   (unsigned long *) hi) == 2) {
            found = 0;
            break;
        }
    }
    fclose(f);
    return found;
}

/* Scan the stack below this frame: a page of margin keeps the scan out of its
 * own spills.
 */
__attribute__((noinline)) static int stack_has_mark(uintptr_t lo)
{
    uintptr_t sp = (uintptr_t) __builtin_frame_address(0) - 4096;
    for (const volatile uint64_t *w = (const uint64_t *) lo; (uintptr_t) w < sp;
         w++) {
        uint64_t v = *w;
        if (v == STACK_MARK || v == CHILD_MARK)
            return 1;
    }
    return 0;
}

/* The guest's stores to a stack page are what write(2) reads, and what read(2)
 * stores is what the guest then loads.
 */
__attribute__((noinline)) static int stack_pipe_agrees(void)
{
    static uint8_t back[4096];
    volatile uint8_t buf[64 * 1024];
    int fds[2];
    if (pipe(fds) != 0)
        return 0;
    int ok = 1;
    /* The chunk number is in the pattern, so another chunk's page differs. */
    for (size_t off = 0; ok && off < sizeof(buf); off += sizeof(back)) {
        size_t chunk = off / sizeof(back);
        for (size_t i = 0; i < sizeof(back); i++)
            buf[off + i] = (uint8_t) (i * 7 + chunk);
        if (write(fds[1], (const void *) &buf[off], sizeof(back)) !=
                (ssize_t) sizeof(back) ||
            read(fds[0], back, sizeof(back)) != (ssize_t) sizeof(back)) {
            ok = 0;
            break;
        }
        for (size_t i = 0; i < sizeof(back); i++) {
            if (back[i] != (uint8_t) (i * 7 + chunk))
                ok = 0;
            back[i] = (uint8_t) (i * 13 + chunk);
        }
        if (write(fds[1], back, sizeof(back)) != (ssize_t) sizeof(back) ||
            read(fds[0], (void *) &buf[off], sizeof(back)) !=
                (ssize_t) sizeof(back)) {
            ok = 0;
            break;
        }
        for (size_t i = 0; i < sizeof(back); i++) {
            if (buf[off + i] != (uint8_t) (i * 13 + chunk))
                ok = 0;
        }
    }
    close(fds[0]);
    close(fds[1]);
    return ok;
}

/* The new image: argv is "check", then the address the parent mapped. */
static int check_image(const char *addr_arg)
{
    uintptr_t addr = (uintptr_t) strtoull(addr_arg, NULL, 16);
    if (!addr)
        return CHECK_BAD_ARGS;

    uintptr_t lo, hi;
    if (stack_range(&lo, &hi) < 0)
        return CHECK_NO_STACK;
    if (stack_has_mark(lo))
        return CHECK_STACK_MARK;
    if (!stack_pipe_agrees())
        return CHECK_PIPE;

    /* Taken counts as a failure: a skip would drop this check unseen after a
     * layout change. Not mapped readable at once, because elfuse's mmap zeroes
     * such a mapping itself and would hide what the reset left there.
     */
    void *m = mmap((void *) addr, MAP_LEN, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (m == MAP_FAILED && errno == EEXIST)
        return CHECK_ADDR_IN_USE;
    if (m == MAP_FAILED || (uintptr_t) m != addr ||
        mprotect(m, MAP_LEN, PROT_READ) != 0)
        return CHECK_MMAP_FAILED;
    const volatile uint64_t *p = m;
    for (size_t i = 0; i < MAP_LEN / 8; i++) {
        if (p[i])
            return CHECK_MAP_NOT_ZERO;
    }
    return CHECK_OK;
}

static int wait_status(pid_t pid)
{
    int status;
    if (waitpid(pid, &status, 0) != pid)
        return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

/* Report a "check" image's exit code @rc under @name, -1 for one that was never
 * started or reaped.
 */
static void expect_clean(const char *name, int rc)
{
    static const char *const why[] = {
        [CHECK_BAD_ARGS] = "the new image got no address",
        [CHECK_NO_STACK] = "no [stack] line in /proc/self/maps",
        [CHECK_STACK_MARK] = "the new image's stack holds the old bytes",
        [CHECK_MMAP_FAILED] = "could not map the parent's address again",
        [CHECK_MAP_NOT_ZERO] = "a fresh mapping holds the old bytes",
        [CHECK_PIPE] = "guest and host disagree on a stack page",
        [CHECK_ADDR_IN_USE] = "the new image already maps the parent's address",
    };
    TEST(name);
    if (rc == CHECK_OK) {
        PASS();
        return;
    }
    if (rc < 0) {
        FAIL("could not start or reap the new image");
        return;
    }
    char msg[96];
    if (rc > 0 && rc < (int) (sizeof(why) / sizeof(why[0])) && why[rc])
        snprintf(msg, sizeof(msg), "%s", why[rc]);
    else
        snprintf(msg, sizeof(msg), "the new image ended with status %d", rc);
    FAIL(msg);
}

static int all_marked(const volatile uint64_t *map)
{
    size_t kept = 0;
    while (kept < MAP_LEN / 8 && map[kept] == MAP_MARK)
        kept++;
    return kept == MAP_LEN / 8;
}

/* The image the first process ends as: argv is "last", the address the old one
 * had mapped, its child, the pipe the child waits on, and the counts so far.
 */
static int last_image(char **argv)
{
    pid_t child = atoi(argv[3]);
    int wake = atoi(argv[4]);
    passes = atoi(argv[5]);
    fails = atoi(argv[6]);
    expect_clean("image beside a live child starts zeroed",
                 check_image(argv[2]));
    TEST("the live child keeps its own bytes");
    close(wake);
    EXPECT_TRUE(wait_status(child) == 0, "the parent's exec changed them");
    SUMMARY("test-exec-fresh-memory");
    return fails ? 1 : 0;
}

/* Returns only when the execve could not run. */
static void exec_beside_child(char *self,
                              char *addr,
                              const volatile uint64_t *map)
{
    int fds[2];
    pid_t pid = pipe(fds) == 0 ? fork() : -1;
    if (pid < 0)
        return;
    if (pid == 0) {
        char c;
        close(fds[1]);
        _exit(read(fds[0], &c, 1) != 0 || !all_marked(map));
    }
    close(fds[0]);
    char num[4][16];
    const int val[] = {pid, fds[1], passes, fails};
    for (int i = 0; i < 4; i++)
        snprintf(num[i], sizeof(num[i]), "%d", val[i]);
    char *argv[] = {self, "last", addr, num[0], num[1], num[2], num[3], NULL};
    fflush(stdout);
    execve("/proc/self/exe", argv, environ);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "check"))
        return check_image(argv[2]);
    if (argc > 6 && !strcmp(argv[1], "last"))
        return last_image(argv);

    volatile uint64_t *map =
        mmap((void *) MAP_ADDR, MAP_LEN, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (map == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    fill(map, MAP_LEN, MAP_MARK);
    stain_stack(STACK_MARK);

    char addr[32];
    snprintf(addr, sizeof(addr), "%lx", (unsigned long) (uintptr_t) map);
    char *check_argv[] = {argv[0], "check", addr, NULL};

    pid_t pid;
    int rc = -1;
    errno =
        posix_spawn(&pid, "/proc/self/exe", NULL, NULL, check_argv, environ);
    if (!errno)
        rc = wait_status(pid);
    expect_clean("posix_spawn image starts zeroed", rc);

    /* The child reads half the mapping and overwrites the other half, so both
     * kinds of page are live in it when execve discards them.
     */
    pid = fork();
    if (pid == 0) {
        for (size_t i = 0; i < MAP_LEN / 16; i += 512)
            (void) map[i];
        fill(map + MAP_LEN / 16, MAP_LEN / 2, CHILD_MARK);
        stain_stack(CHILD_MARK);
        execve("/proc/self/exe", check_argv, environ);
        _exit(127);
    }
    expect_clean("fork+execve image starts zeroed",
                 pid < 0 ? -1 : wait_status(pid));

    TEST("the parent keeps its own bytes");
    EXPECT_TRUE(all_marked(map), "a child's exec changed the parent's mapping");

    exec_beside_child(argv[0], addr, map);
    TEST("image beside a live child starts zeroed");
    FAIL("could not start the child or the new image");
    SUMMARY("test-exec-fresh-memory");
    return fails ? 1 : 0;
}
