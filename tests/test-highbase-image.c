/*
 * ET_EXEC linked above the low heap and stack
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Linked at 0x34800000, the address box64 uses. Linux starts such an image
 * directly and from execve.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

/* Start of the image, from the GNU linker. */
extern char __executable_start[];

#define EXEC_STATUS 42
#define DATA_BYTE 0x5a

/* Larger than a 2 MiB block, so it reaches past the first one of the image. */
static unsigned char bss[3 * 1024 * 1024];
static volatile int data_word = 0x1234;

/* Set once test_heap has grown the break and filled it. Larger than the heap
 * mapped at startup, so the grow maps new blocks.
 */
static unsigned char *heap;
#define HEAP_LEN (8 * 1024 * 1024)
#define HEAP_BYTE 0x77

/* Mappings the later tests leave in place for test_grandchild: low_hint at
 * 0x400000, above_heap and low_fixed from test_low_hint, the four from
 * test_remap_and_fixed, and the executable ones from test_exec_mappings and
 * test_exec_remap.
 */
#define LOW_HINT_LEN (128 * 1024 * 1024)
#define BLOCK (2 << 20)
#define EXEC_MAPS 16
#define EXEC_LEN (64 * 1024 * 1024)
#define REMAP_LEN (16 * 1024 * 1024)
static unsigned char *low_hint, *above_heap, *low_fixed;
static unsigned char *grown, *moved, *exec_low, *high, *exec_moved;
static unsigned char *exec_maps[EXEC_MAPS];

/* Nonzero when the image and the heap still hold what the test put there. */
static int image_intact(void)
{
    if (data_word != 0x1234)
        return 0;
    if (heap && (heap[0] != HEAP_BYTE || heap[HEAP_LEN - 1] != HEAP_BYTE))
        return 0;
    for (size_t i = 0; i < sizeof(bss); i += 4096) {
        if (bss[i] != DATA_BYTE)
            return 0;
    }
    return bss[sizeof(bss) - 1] == DATA_BYTE;
}

static int exited_with(pid_t pid, int code)
{
    int status = 0;
    pid_t ret;
    do {
        ret = waitpid(pid, &status, 0);
    } while (ret < 0 && errno == EINTR);
    return ret == pid && WIFEXITED(status) && WEXITSTATUS(status) == code;
}

static void test_link_address(void)
{
    TEST("image linked at 0x34800000");
    uintptr_t pc = (uintptr_t) &test_link_address;
    EXPECT_TRUE(pc >= 0x34800000ULL && pc < 0x40000000ULL,
                "test binary not linked at the high address");
}

static void test_heap_above_image(void)
{
    TEST("heap starts above the image");
    uintptr_t brk_now = (uintptr_t) sbrk(0);
    EXPECT_TRUE(brk_now >= (uintptr_t) (bss + sizeof(bss)),
                "heap placed below the image");
}

static void test_heap(void)
{
    TEST("brk grows and the heap is usable");
    unsigned char *grown = sbrk(HEAP_LEN);
    if (grown == (void *) -1) {
        FAIL("sbrk failed");
        return;
    }
    memset(grown, HEAP_BYTE, HEAP_LEN);
    heap = grown;
    EXPECT_TRUE(image_intact(), "heap write was lost or reached the image");
}

/* The heap of a high image lies in the mmap RX area, where a mapping can end up
 * above it. The chunks are below glibc's mmap threshold, so malloc tries the
 * break first.
 */
static void test_heap_meets_mapping(void)
{
    TEST("break stays below a mapping above the heap");
    const size_t page = 4096;
    unsigned char *brk_now = sbrk(0);
    uintptr_t above = ((uintptr_t) brk_now + (1 << 20) + page - 1) & -page;
    unsigned char *wall =
        mmap((void *) above, page, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (wall == MAP_FAILED) {
        FAIL("mmap above the heap failed");
        return;
    }
    memset(wall, DATA_BYTE, page);
    int refused = sbrk(2 << 20) == (void *) -1 && errno == ENOMEM;
    EXPECT_TRUE(refused && sbrk(0) == brk_now, "break moved into the mapping");

    TEST("malloc continues past the mapping");
    const size_t len = 100 * 1024;
    int above_wall = 0;
    for (int i = 0; i < 40; i++) {
        unsigned char *p = malloc(len);
        if (!p) {
            FAIL("malloc failed");
            return;
        }
        memset(p, 0xff, len);
        above_wall |= p > wall;
    }
    EXPECT_TRUE(above_wall && wall[0] == DATA_BYTE &&
                    wall[page - 1] == DATA_BYTE && image_intact(),
                "malloc stayed below the mapping or wrote over it");
    munmap(wall, page);
}

static int overlaps(uintptr_t lo, size_t len, uintptr_t start, uintptr_t end)
{
    return lo < end && lo + len > start;
}

/* The test matrix sets HIGHBASE_STACK_END in the elfuse lanes only. */
static int elfuse_lane(void)
{
    const char *check = getenv("HIGHBASE_STACK_END");
    return check && *check;
}

/* elfuse's high layout ends the stack at MMAP_BASE (8 GiB); Linux places the
 * stack elsewhere.
 */
static int stack_end_ok(uintptr_t end)
{
    return !elfuse_lane() || end == 0x200000000UL;
}

/* The [stack] line of /proc/self/maps, or 0 when there is none. */
static int stack_range(uintptr_t *start, uintptr_t *end)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return 0;
    char line[512];
    int found = 0;
    while (!found && fgets(line, sizeof(line), f)) {
        unsigned long lo, hi;
        if (strstr(line, "[stack]") && sscanf(line, "%lx-%lx", &lo, &hi) == 2) {
            *start = lo;
            *end = hi;
            found = 1;
        }
    }
    fclose(f);
    return found;
}

static void test_stack_end(void)
{
    TEST("stack ends where the layout puts it");
    uintptr_t stack_start, stack_end;
    EXPECT_TRUE(
        stack_range(&stack_start, &stack_end) && stack_end_ok(stack_end),
        "stack does not end at 8 GiB");
}

/* 1 GiB, more than the space between the mmap RX area's start and the image, so
 * the later mappings have to go somewhere else. Each maps this program's file,
 * so its first bytes are the ELF magic that test_grandchild reads.
 */
static void test_exec_mappings(const char *self)
{
    TEST("executable mappings stay off the image, heap and stack");
    uintptr_t stack_start, stack_end;
    if (!stack_range(&stack_start, &stack_end)) {
        FAIL("no [stack] line in /proc/self/maps");
        return;
    }
    int fd = open(self, O_RDONLY);
    if (fd < 0) {
        FAIL("open of the image file failed");
        return;
    }
    int ok = 1;
    for (int i = 0; i < EXEC_MAPS && ok; i++) {
        void *p =
            mmap(NULL, EXEC_LEN, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
        if (p == MAP_FAILED) {
            close(fd);
            FAIL("mmap(PROT_EXEC) failed");
            return;
        }
        exec_maps[i] = p;
        uintptr_t lo = (uintptr_t) p;
        ok = !overlaps(lo, EXEC_LEN, (uintptr_t) __executable_start,
                       (uintptr_t) sbrk(0)) &&
             !overlaps(lo, EXEC_LEN, stack_start, stack_end);
    }
    close(fd);
    EXPECT_TRUE(ok && image_intact(), "mapping overlaps the image or stack");

    TEST("brk still grows after the executable mappings");
    void *old = sbrk(1 << 20);
    EXPECT_TRUE(old != (void *) -1, "break stopped at an executable mapping");
    if (old != (void *) -1)
        sbrk(-(1 << 20));
}

/* box64 maps an x86_64 ET_EXEC with a hint at its link address: gcc's cc1 spans
 * 42 MiB from 0x400000. 128 MiB also covers 120 to 128 MiB, where the stack of
 * a low image sits.
 */
static void test_low_hint(void)
{
    TEST("128 MiB mmap hinted at 0x400000 lands there");
    const uintptr_t hint = 0x400000;
    unsigned char *p = mmap((void *) hint, LOW_HINT_LEN, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        FAIL("mmap failed");
        return;
    }
    p[0] = DATA_BYTE;
    p[LOW_HINT_LEN - 1] = DATA_BYTE;
    if ((uintptr_t) p != hint) {
        munmap(p, LOW_HINT_LEN);
        FAIL("low range not free at the hint");
        return;
    }
    low_hint = p;
    EXPECT_TRUE(image_intact(), "mapping at the hint reached the image");

    /* Above the break and below 8 GiB: the fork copy reaches it only through
     * the span above the image. 2 MiB-aligned, as elfuse rounds a hint up to
     * its 16 KiB host page.
     */
    const size_t page = 4096;
    uintptr_t above = ((uintptr_t) sbrk(0) + (64 << 20) + BLOCK - 1) & -BLOCK;
    unsigned char *q = mmap((void *) above, page, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (q == MAP_FAILED || (uintptr_t) q != above) {
        FAIL("mmap above the heap did not land at the hint");
        if (q != MAP_FAILED)
            munmap(q, page);
        return;
    }
    q[0] = DATA_BYTE;
    above_heap = q;

    /* Fixed, between the low mapping and the mmap RX area: no hint placed it,
     * so only the fixed path can record it for the fork copy.
     */
    const uintptr_t fixed = 0xc000000;
    unsigned char *r =
        mmap((void *) fixed, page, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (r == MAP_FAILED || (uintptr_t) r != fixed) {
        FAIL("MAP_FIXED_NOREPLACE below the image failed");
        if (r != MAP_FAILED)
            munmap(r, page);
        return;
    }
    r[0] = DATA_BYTE;
    low_fixed = r;

    TEST("child keeps the low, above-heap and fixed mappings");
    pid_t child = fork();
    if (child == 0)
        _exit(p[0] == DATA_BYTE && p[LOW_HINT_LEN - 1] == DATA_BYTE &&
                      q[0] == DATA_BYTE && r[0] == DATA_BYTE
                  ? 0
                  : 1);
    EXPECT_TRUE(child > 0 && exited_with(child, 0), "mapping lost across fork");
}

/* Whether a forked child reads @want at @p. */
static int child_reads(const void *p, const void *want, size_t len)
{
    pid_t child = fork();
    if (child == 0)
        _exit(memcmp(p, want, len) ? 1 : 0);
    return child > 0 && exited_with(child, 0);
}

/* Whether a grandchild reads @want at @p, which under the region copy takes the
 * layout the parent hands to the child, not only the bytes.
 */
static int grandchild_reads(const void *p, const void *want, size_t len)
{
    pid_t child = fork();
    if (child == 0)
        _exit(child_reads(p, want, len) ? 0 : 1);
    return child > 0 && exited_with(child, 0);
}

/* mremap, and fixed mappings on both sides of 8 GiB. The copy sends each side's
 * span from its lowest start to its highest end, so every step maps above the
 * last and forks before the next: only the step's own mark brings it in.
 */
static void test_remap_and_fixed(const char *self)
{
    const int prot = PROT_READ | PROT_WRITE;
    const int anon = MAP_PRIVATE | MAP_ANONYMOUS;
    const unsigned char byte = DATA_BYTE;

    TEST("child keeps a low mapping mremap grew");
    unsigned char *a = mmap((void *) 0xd000000, BLOCK, prot,
                            anon | MAP_FIXED_NOREPLACE, -1, 0);
    unsigned char *g = MAP_FAILED;
    if (a != MAP_FAILED) {
        g = mremap(a, BLOCK, 2 * BLOCK, 0);
        if (g == MAP_FAILED)
            munmap(a, BLOCK);
    }
    if (a == MAP_FAILED) {
        FAIL("mmap at 0xd000000 failed");
    } else if (g == MAP_FAILED) {
        FAIL("mremap did not grow the mapping at 0xd000000 in place");
    } else {
        g[2 * BLOCK - 1] = byte;
        grown = g;
        EXPECT_TRUE(child_reads(g + 2 * BLOCK - 1, &byte, 1),
                    "grown part lost across fork");
    }

    TEST("child keeps a low mapping mremap moved");
    unsigned char *src = mmap(NULL, BLOCK, prot, anon, -1, 0);
    unsigned char *m = MAP_FAILED;
    if (src != MAP_FAILED) {
        src[0] = byte;
        m = mremap(src, BLOCK, BLOCK, MREMAP_MAYMOVE | MREMAP_FIXED,
                   (void *) 0xe000000);
        if (m == MAP_FAILED)
            munmap(src, BLOCK);
    }
    if (src == MAP_FAILED) {
        FAIL("mmap of the mremap source failed");
    } else if (m == MAP_FAILED) {
        FAIL("mremap to 0xe000000 failed");
    } else {
        moved = m;
        EXPECT_TRUE(child_reads(m, &byte, 1), "moved mapping lost across fork");
    }

    TEST("child keeps a fixed PROT_EXEC mapping below the mmap RX area");
    int fd = open(self, O_RDONLY);
    unsigned char *x = MAP_FAILED;
    if (fd >= 0) {
        x = mmap((void *) 0xf000000, 4096, PROT_READ | PROT_EXEC,
                 MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, 0);
        close(fd);
    }
    if (x == MAP_FAILED) {
        FAIL("PROT_EXEC mapping of the image file at 0xf000000 failed");
    } else {
        exec_low = x;
        EXPECT_TRUE(child_reads(x, "\177ELF", 4), "mapping lost across fork");
    }

    TEST("child keeps a fixed mapping above 8 GiB");
    unsigned char *h = mmap((void *) 0x204000000, BLOCK, prot,
                            anon | MAP_FIXED_NOREPLACE, -1, 0);
    if (h == MAP_FAILED) {
        FAIL("mmap at 0x204000000 failed");
    } else {
        h[BLOCK - 1] = byte;
        high = h;
        EXPECT_TRUE(child_reads(h + BLOCK - 1, &byte, 1),
                    "mapping lost across fork");
    }
}

/* An executable mapping that mremap has to move. test_exec_mappings left no
 * hole below the image that fits it, and it fits between the break and
 * above_heap, where it would stop brk.
 */
static void test_exec_remap(const char *self)
{
    TEST("mremap moves an executable mapping off the image, heap and stack");
    uintptr_t stack_start, stack_end;
    if (!stack_range(&stack_start, &stack_end)) {
        FAIL("no [stack] line in /proc/self/maps");
        return;
    }
    int fd = open(self, O_RDONLY);
    if (fd < 0) {
        FAIL("open of the image file failed");
        return;
    }
    unsigned char *p =
        mmap(NULL, REMAP_LEN, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
        FAIL("mmap(PROT_EXEC) failed");
        return;
    }
    /* A page right after it keeps it from growing in place. */
    void *guard =
        mmap(p + REMAP_LEN, 4096, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (guard == MAP_FAILED && errno != EEXIST) {
        FAIL("mmap of the guard page failed");
        return;
    }
    unsigned char *m = mremap(p, REMAP_LEN, 2 * REMAP_LEN, MREMAP_MAYMOVE);
    if (m == MAP_FAILED) {
        FAIL("mremap(MREMAP_MAYMOVE) failed");
        return;
    }
    exec_moved = m;
    uintptr_t lo = (uintptr_t) m;
    EXPECT_TRUE(m != p &&
                    !overlaps(lo, 2 * REMAP_LEN, (uintptr_t) __executable_start,
                              (uintptr_t) sbrk(0)) &&
                    !overlaps(lo, 2 * REMAP_LEN, stack_start, stack_end),
                "moved mapping overlaps the image, heap or stack");

    TEST("brk still grows after the move");
    void *old = sbrk(1 << 20);
    EXPECT_TRUE(old != (void *) -1, "break stopped at the moved mapping");
    if (old != (void *) -1)
        sbrk(-(1 << 20));

    TEST("child keeps the moved executable mapping");
    EXPECT_TRUE(child_reads(m, "\177ELF", 4), "mapping lost across fork");

    /* The fork child inherits the layout, so it places the same mapping off the
     * break too.
     */
    TEST("child places an executable mapping off the break");
    pid_t child = fork();
    if (child == 0) {
        void *x = mmap(NULL, 2 * REMAP_LEN, PROT_READ | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        _exit(x != MAP_FAILED && sbrk(1 << 20) != (void *) -1 ? 0 : 1);
    }
    EXPECT_TRUE(child > 0 && exited_with(child, 0),
                "break stopped at the child's mapping");
}

/* Nonzero when every mapping the earlier tests left holds what they wrote. */
static int mappings_intact(void)
{
    if (!low_hint || low_hint[0] != DATA_BYTE ||
        low_hint[LOW_HINT_LEN - 1] != DATA_BYTE)
        return 0;
    if (!above_heap || above_heap[0] != DATA_BYTE || !low_fixed ||
        low_fixed[0] != DATA_BYTE)
        return 0;
    if (!grown || grown[2 * BLOCK - 1] != DATA_BYTE || !moved ||
        moved[0] != DATA_BYTE || !high || high[BLOCK - 1] != DATA_BYTE)
        return 0;
    if (!exec_low || memcmp(exec_low, "\177ELF", 4) || !exec_moved ||
        memcmp(exec_moved, "\177ELF", 4))
        return 0;
    for (int i = 0; i < EXEC_MAPS; i++) {
        if (!exec_maps[i] || memcmp(exec_maps[i], "\177ELF", 4))
            return 0;
    }
    return image_intact();
}

/* The parent sends a child the bytes, but only the layout it hands over lets
 * that child send them again: a grandchild reads them through the child's
 * marks.
 */
static void test_grandchild(void)
{
    TEST("grandchild keeps every mapping");
    pid_t child = fork();
    if (child < 0) {
        FAIL("fork failed");
        return;
    }
    if (child == 0) {
        pid_t grandchild = fork();
        if (grandchild < 0)
            _exit(2);
        if (grandchild == 0)
            _exit(mappings_intact() ? 0 : 1);
        _exit(exited_with(grandchild, 0) ? 0 : 3);
    }
    EXPECT_TRUE(mappings_intact() && exited_with(child, 0),
                "mapping lost in the grandchild");
}

static void test_nested_fork(void)
{
    TEST("child and grandchild keep image and heap");
    pid_t child = fork();
    if (child < 0) {
        FAIL("fork failed");
        return;
    }
    if (child == 0) {
        if (!image_intact())
            _exit(1);
        pid_t grandchild = fork();
        if (grandchild < 0)
            _exit(2);
        if (grandchild == 0)
            _exit(image_intact() ? 0 : 1);
        _exit(exited_with(grandchild, 0) ? 0 : 3);
    }
    EXPECT_TRUE(exited_with(child, 0), "image or heap lost across fork");
}

static void test_execve(const char *self)
{
    TEST("execve of a high image");
    pid_t child = fork();
    if (child < 0) {
        FAIL("fork failed");
        return;
    }
    if (child == 0) {
        execl(self, self, "exec-child", (char *) NULL);
        _exit(1);
    }
    EXPECT_TRUE(exited_with(child, EXEC_STATUS), "execve failed");
}

/* exec-arg, a low image built next to this one, execs this image again, so the
 * chain crosses both ways: high to low, then low to high.
 */
static void test_execve_low(const char *self)
{
    TEST("execve to a low image and back");
    char helper[4096];
    const char *slash = strrchr(self, '/');
    int dir_len = slash ? (int) (slash - self) : 1;
    snprintf(helper, sizeof(helper), "%.*s/exec-arg", dir_len,
             slash ? self : ".");
    pid_t child = fork();
    if (child < 0) {
        FAIL("fork failed");
        return;
    }
    if (child == 0) {
        execl(helper, helper, self, self, "exec-child", (char *) NULL);
        _exit(1);
    }
    EXPECT_TRUE(exited_with(child, EXEC_STATUS), "execve chain failed");
}

/* Where the window elfuse takes high-VA backing from ends: 16 MiB below the end
 * of [shim-data], or 0 when an elfuse lane finds no such line. Linux has no
 * such line, and any address will do there, so this falls back to the value of
 * a 1 TiB elfuse guest.
 */
static uintptr_t backing_top(void)
{
    uintptr_t top = elfuse_lane() ? 0 : 0xfeff000000UL;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return top;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long lo, hi;
        if (strstr(line, "[shim-data]") &&
            sscanf(line, "%lx-%lx", &lo, &hi) == 2)
            top = hi - 0x1000000UL;
    }
    fclose(f);
    return top;
}

/* A fixed page just under that window's end, above mmap_limit, which the copy
 * has to send. Last, since a mark raised to it would make every later
 * region-copy fork send nearly all of the guest's memory.
 */
static void test_fixed_near_backing_top(void)
{
    TEST("child keeps a fixed page under the high-VA backing window's end");
    uintptr_t top = backing_top();
    if (!top) {
        FAIL("no [shim-data] line in /proc/self/maps");
        return;
    }
    void *want_at = (void *) (top - 4096);
    unsigned char *page =
        mmap(want_at, 4096, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (page == MAP_FAILED) {
        FAIL("MAP_FIXED_NOREPLACE under the window's end failed");
        return;
    }
    if ((void *) page != want_at) {
        munmap(page, 4096);
        FAIL("MAP_FIXED_NOREPLACE placed the page elsewhere");
        return;
    }
    memset(page, DATA_BYTE, 4096);
    unsigned char want[4096];
    memset(want, DATA_BYTE, sizeof(want));
    EXPECT_TRUE(child_reads(page, want, sizeof(want)),
                "child lost the fixed page");

    TEST("grandchild keeps that page");
    EXPECT_TRUE(grandchild_reads(page, want, sizeof(want)),
                "grandchild lost the fixed page");
    munmap(page, 4096);
}

/* The image an execve started gets the layout the first one got: the heap after
 * the image, a break that grows into writable memory, the stack above it, and
 * the range at 0x400000 free.
 */
static int exec_child_layout_ok(void)
{
    if (!image_intact() ||
        (uintptr_t) sbrk(0) < (uintptr_t) (bss + sizeof(bss)))
        return 0;
    unsigned char *grown = sbrk(HEAP_LEN);
    if (grown == (void *) -1)
        return 0;
    memset(grown, HEAP_BYTE, HEAP_LEN);
    heap = grown;
    uintptr_t stack_start, stack_end;
    if (!image_intact() || !stack_range(&stack_start, &stack_end) ||
        stack_start < (uintptr_t) sbrk(0) || !stack_end_ok(stack_end))
        return 0;
    void *p = mmap((void *) 0x400000, LOW_HINT_LEN, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == (void *) 0x400000;
}

int main(int argc, char **argv)
{
    memset(bss, DATA_BYTE, sizeof(bss));
    if (argc > 1 && !strcmp(argv[1], "exec-child"))
        return exec_child_layout_ok() ? EXEC_STATUS : 1;

    printf("test-highbase-image: starting\n");
    test_link_address();
    test_heap_above_image();
    test_heap();
    test_stack_end();

    /* Before the executable mappings, which would raise the range every later
     * fork copies: about 1 GiB that stays, as the marks never shrink.
     */
    test_nested_fork();
    test_heap_meets_mapping();
    test_low_hint();
    test_execve(argv[0]);
    test_execve_low(argv[0]);
    test_remap_and_fixed(argv[0]);
    test_exec_mappings(argv[0]);
    test_exec_remap(argv[0]);
    test_grandchild();
    test_fixed_near_backing_top();

    SUMMARY("test-highbase-image");
    return fails ? 1 : 0;
}
