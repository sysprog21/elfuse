/*
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * guest_get_used_regions on the two spans it clips to a floor: the one above
 * the image to brk_current, the one above mmap_limit to mmap_next. Also on the
 * two spans beside the image, and on a high image and its stack, when the mmap
 * RX range covers part of them. And on what is mapped from the dynamic linker's
 * base up, the vDSO page, and the number of regions at most. Then one copy from
 * slab to slab with a stale region table. Runs on the host against the real
 * guest.c and fork-state.c, without a VM.
 */

#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "core/guest.h"
#include "core/host-sigbus.h"
#include "core/vdso.h"
#include "debug/log.h"
#include "runtime/fork-state.h"
#include "runtime/thread.h"
#include "syscall/linux-wire.h"
#include "syscall/proc.h"
#include "utils.h"

#include "test-harness.h"

int passes = 0, fails = 0;

/* guest.c and fork-state.c externs, reduced to what the test needs. */
void log_impl(int level, const char *file, int line, const char *fmt, ...)
{
    (void) level;
    (void) file;
    (void) line;
    (void) fmt;
}

static host_sigbus_recovery_t sigbus_recovery;

host_sigbus_recovery_t *signal_host_sigbus_recovery(void)
{
    return &sigbus_recovery;
}

static void on_sigbus(int sig)
{
    if (!sigbus_recovery.armed)
        _exit(128 + sig);
    _longjmp(sigbus_recovery.env, 1);
}

unsigned int proc_get_shim_size(void)
{
    return 0;
}

static guest_t g;

/* How many of the @n regions in @out are exactly [start, end). */
static int count_range(const used_region_t *out,
                       int n,
                       uint64_t start,
                       uint64_t end)
{
    int count = 0;
    for (int i = 0; i < n; i++)
        count += out[i].offset == start && out[i].size == end - start;
    return count;
}

/* Whether the enumeration lists [start, end) exactly, or, when that is empty,
 * lists only the @others regions it has without the span.
 */
static bool lists(int others, uint64_t start, uint64_t end)
{
    used_region_t out[MAX_USED_REGIONS];
    int n = guest_get_used_regions(&g, 0, out, MAX_USED_REGIONS);
    if (start == end)
        return n == others;
    return n == others + 1 && count_range(out, n, start, end) == 1;
}

static void check_span(guest_span_t *span, uint64_t *floor, uint64_t base)
{
    const uint64_t start = base + BLOCK_2MIB, end = base + 3 * BLOCK_2MIB;
    const uint64_t inside = base + 2 * BLOCK_2MIB;
    used_region_t out[MAX_USED_REGIONS];

    /* Above base, so the range that ends at the floor is always listed. */
    *floor = base + 4096;
    int others = guest_get_used_regions(&g, 0, out, MAX_USED_REGIONS);
    *span = (guest_span_t) {start, end};

    TEST("floor below the span keeps all of it");
    EXPECT_TRUE(lists(others, start, end), "span not listed whole");

    TEST("floor inside the span clips it");
    *floor = inside;
    EXPECT_TRUE(lists(others, inside, end), "span not clipped to the floor");

    TEST("floor at the span's end drops it");
    *floor = end;
    EXPECT_TRUE(lists(others, end, end), "empty span listed");

    *span = (guest_span_t) {0};
}

#define RX_NEXT (MMAP_RX_BASE + 4 * BLOCK_2MIB)

/* Whether @span, set to [start, end), adds exactly the @nwant ranges in @want
 * to the mmap RX range, listed once, when that range reaches RX_NEXT.
 */
static bool rx_leaves(guest_span_t *span,
                      uint64_t start,
                      uint64_t end,
                      const guest_span_t *want,
                      int nwant)
{
    used_region_t out[MAX_USED_REGIONS];
    g.mmap_rx_next = RX_NEXT;
    int others = guest_get_used_regions(&g, 0, out, MAX_USED_REGIONS);
    *span = (guest_span_t) {start, end};
    int n = guest_get_used_regions(&g, 0, out, MAX_USED_REGIONS);
    *span = (guest_span_t) {0};
    g.mmap_rx_next = MMAP_RX_BASE;

    for (int w = 0; w < nwant; w++) {
        if (count_range(out, n, want[w].start, want[w].end) != 1)
            return false;
    }
    return n == others + nwant &&
           count_range(out, n, MMAP_RX_BASE, RX_NEXT) == 1;
}

static void check_rx(guest_span_t *span)
{
    const uint64_t below = MMAP_RX_BASE - BLOCK_2MIB;
    const uint64_t inside = MMAP_RX_BASE + BLOCK_2MIB;
    const uint64_t past = RX_NEXT + BLOCK_2MIB;
    const guest_span_t tails[] = {{below, MMAP_RX_BASE}, {RX_NEXT, past}};

    /* A fixed page above mmap_rx_next, which an executable mapping then passes.
     */
    TEST("page the RX range has passed is not listed twice");
    EXPECT_TRUE(rx_leaves(span, inside, inside + 4096, NULL, 0),
                "page listed beside the RX range");

    TEST("span from below the RX range keeps its lower part");
    EXPECT_TRUE(rx_leaves(span, below, inside, &tails[0], 1),
                "wrong part left below the RX range");

    TEST("span past the RX range keeps its upper part");
    EXPECT_TRUE(rx_leaves(span, inside, past, &tails[1], 1),
                "wrong part left above the RX range");

    TEST("span around the RX range keeps both parts");
    EXPECT_TRUE(rx_leaves(span, below, past, tails, 2),
                "wrong parts left around the RX range");
}

/* Whether the regions are pairwise disjoint and cover the image, the heap, the
 * stack, the mmap RX range and what lies above MMAP_BASE, when the RX range
 * ends at @rx_next.
 */
static bool sent_once(uint64_t rx_next)
{
    used_region_t out[MAX_USED_REGIONS];
    g.mmap_rx_next = rx_next;
    int n = guest_get_used_regions(&g, 0, out, MAX_USED_REGIONS);
    const guest_span_t want[] = {{g.elf_load_min, g.brk_current},
                                 {g.stack_base, g.stack_top},
                                 {MMAP_RX_BASE, rx_next},
                                 {MMAP_BASE, g.mmap_next},
                                 g.mmap_above_limit};
    g.mmap_rx_next = MMAP_RX_BASE;

    uint64_t covered[ARRAY_SIZE(want)] = {0};
    for (int i = 0; i < n; i++) {
        uint64_t start = out[i].offset, end = start + out[i].size;
        for (int j = 0; j < i; j++) {
            if (start < out[j].offset + out[j].size && out[j].offset < end)
                return false;
        }
        for (size_t w = 0; w < ARRAY_SIZE(want); w++) {
            uint64_t lo = start > want[w].start ? start : want[w].start;
            uint64_t hi = end < want[w].end ? end : want[w].end;
            covered[w] += lo < hi ? hi - lo : 0;
        }
    }
    for (size_t w = 0; w < ARRAY_SIZE(want); w++) {
        if (covered[w] != want[w].end - want[w].start)
            return false;
    }
    return true;
}

/* The high layout, whose image, heap and stack all lie above MMAP_RX_BASE, so a
 * fixed exec-only mapping can move mmap_rx_next past them.
 */
static void check_high_layout(void)
{
    g.elf_load_min = 0x34800000;
    g.brk_current = g.elf_load_min + 4 * BLOCK_2MIB;
    g.stack_base = MMAP_BASE - STACK_SIZE;
    g.stack_top = MMAP_BASE;
    g.mmap_next = MMAP_BASE + 2 * BLOCK_2MIB;
    g.mmap_above_limit =
        (guest_span_t) {MMAP_BASE + 3 * BLOCK_2MIB, MMAP_BASE + 5 * BLOCK_2MIB};
    /* The shim data block is always listed; keep it clear of the others. */
    g.shim_data_base = 2 * MMAP_BASE;

    TEST("RX range below the image");
    EXPECT_TRUE(sent_once(RX_NEXT), "range lost or listed twice");

    TEST("RX range ending inside the image");
    EXPECT_TRUE(sent_once(g.elf_load_min + BLOCK_2MIB),
                "range lost or listed twice");

    TEST("RX range past the image");
    EXPECT_TRUE(sent_once(0x40000000 + 4096), "range lost or listed twice");

    TEST("RX range ending inside the stack");
    EXPECT_TRUE(sent_once(g.stack_base + 4096), "range lost or listed twice");

    TEST("RX range past MMAP_BASE");
    EXPECT_TRUE(sent_once(MMAP_BASE + BLOCK_2MIB),
                "range lost or listed twice");

    TEST("RX range ending in the span above mmap_limit");
    EXPECT_TRUE(sent_once(MMAP_BASE + 4 * BLOCK_2MIB),
                "range lost or listed twice");
}

static void set_region(int i, uint64_t start, uint64_t end)
{
    g.regions[i] = (guest_region_t) {.start = start,
                                     .end = end,
                                     .gpa_base = start,
                                     .prot = LINUX_PROT_READ,
                                     .backing_fd = -1};
    g.nregions = i + 1;
}

/* Mappings above interp_base. The dynamic linker's two segments are one range,
 * and a mapping 2 MiB or more above another starts a new one.
 */
static void check_above_infra(void)
{
    const uint64_t base = 4 * MMAP_BASE, fixed = base + MMAP_BASE;
    g.interp_base = base;
    g.guest_size = base + 2 * MMAP_BASE;
    g.nregions = 0;

    used_region_t out[MAX_USED_REGIONS];
    int others = guest_get_used_regions(&g, 0, out, MAX_USED_REGIONS);
    set_region(0, base, base + 0xa0000);
    set_region(1, base + 0xaf000, base + 0xb4000);
    TEST("the dynamic linker is one range over its segments");
    EXPECT_TRUE(lists(others, base, base + 0xb4000),
                "dynamic linker not listed");

    TEST("a fixed page far above it is a range of its own");
    set_region(2, fixed, fixed + 4096);
    EXPECT_TRUE(lists(others + 1, fixed, fixed + 4096), "page not listed");

    TEST("an untouched reservation is not listed");
    set_region(3, fixed + BLOCK_2MIB, fixed + 2 * BLOCK_2MIB);
    g.regions[3].prot = LINUX_PROT_NONE;
    EXPECT_TRUE(lists(others + 1, fixed, fixed + 4096), "listed");

    TEST("a page written before it became PROT_NONE is listed");
    g.regions[3].touched = true;
    EXPECT_TRUE(lists(others + 1, fixed, fixed + 2 * BLOCK_2MIB),
                "written page not listed");

    /* MADV_DONTNEED or msync may have read the file into it. */
    TEST("an untouched file mapping is listed");
    g.regions[3].touched = false;
    g.regions[3].backing_fd = 0;
    EXPECT_TRUE(lists(others + 1, fixed, fixed + 2 * BLOCK_2MIB),
                "file mapping not listed");

    TEST("a gap of exactly 2 MiB starts a new range");
    set_region(3, fixed + 4096 + BLOCK_2MIB, fixed + 2 * BLOCK_2MIB);
    EXPECT_TRUE(
        lists(others + 2, fixed + 4096 + BLOCK_2MIB, fixed + 2 * BLOCK_2MIB),
        "gap sent");

    TEST("four ranges at most, the last one with what is left");
    for (int i = 0; i < 6; i++) {
        uint64_t at = base + (uint64_t) i * 4 * BLOCK_2MIB;
        set_region(i, at, at + 4096);
    }
    EXPECT_TRUE(lists(others + 3, base + 12 * BLOCK_2MIB,
                      base + 20 * BLOCK_2MIB + 4096),
                "wrong last range");

    TEST("the ranges end at the largest gaps, not at the lowest");
    set_region(5, fixed, fixed + 4096);
    EXPECT_TRUE(lists(others + 3, fixed, fixed + 4096), "small gap kept");

    /* As after a munmap split that dropped a tail from a full table. */
    TEST("a stale region table sends all from the linker's base up");
    g.nregions = 1;
    g.regions_tracker_stale = true;
    EXPECT_TRUE(lists(others, base, g.guest_size), "not one whole range");
    g.regions_tracker_stale = false;
    g.nregions = 0;
}

/* Whether all @len bytes at @p are @byte. */
static bool all_bytes(const uint8_t *p, uint8_t byte, size_t len)
{
    return p[0] == byte && memcmp(p, p + 1, len - 1) == 0;
}

/* A stale region table may have lost a shared mapping, here one that reaches
 * past the end of its file, where a read of the slab fails. It lies in the
 * second of the four chunks sent from interp_base up, after a chunk of marks
 * and before a page of them. The last two chunks are zeros.
 */
static void check_stale_copy(void)
{
    const size_t page = (size_t) sysconf(_SC_PAGESIZE), chunk = 1 << 20;
    const uint64_t guest_size = g.guest_size;
    static guest_t child;
    char name[] = "/tmp/elfuse-used-regions-XXXXXX";

    TEST("a mapping lost by the region table does not fail the copy");
    int fd = mkstemp(name);
    unlink(name);
    g.guest_size = child.guest_size = g.interp_base + 4 * chunk;
    g.host_base = mmap(NULL, g.guest_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    child.host_base = mmap(NULL, g.guest_size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    uint8_t *from = (uint8_t *) g.host_base + g.interp_base;
    const uint8_t *to = (uint8_t *) child.host_base + g.interp_base;
    int fds[2];
    if (g.host_base == MAP_FAILED || child.host_base == MAP_FAILED ||
        ftruncate(fd, (off_t) page) != 0 || pwrite(fd, "file", 4, 0) != 4 ||
        mmap(from + chunk, 2 * page, PROT_READ, MAP_SHARED | MAP_FIXED, fd,
             0) == MAP_FAILED ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        FAIL("setup");
        return;
    }
    memset(from, 0x5a, chunk);
    memset(from + chunk + 2 * page, 0x5a, page);

    pid_t sender = fork();
    if (sender == 0) {
        close(fds[1]);
        signal(SIGBUS, on_sigbus);
        g.regions_tracker_stale = true;
        _exit(fork_ipc_send_memory_regions_locked(fds[0], &g, false) != 0);
    }
    close(fds[0]);
    int rc = fork_ipc_recv_memory_regions(fds[1], &child);
    close(fds[1]);
    int status = -1;
    waitpid(sender, &status, 0);
    EXPECT_TRUE(rc == 0 && status == 0, "copy failed");

    TEST("chunks of zeros take no memory in the child");
    char resident[BLOCK_2MIB / 4096] = {0};
    int stored = 0;
    rc = mincore((void *) (to + 2 * chunk), 2 * chunk, resident);
    for (size_t i = 0; i < 2 * chunk / page; i++)
        stored += resident[i] & MINCORE_INCORE;
    EXPECT_TRUE(rc == 0 && stored == 0, "stored");

    TEST("the child gets the bytes around the mapping");
    EXPECT_TRUE(all_bytes(to, 0x5a, chunk) &&
                    memcmp(to + chunk, "file", 4) == 0 &&
                    all_bytes(to + chunk + 2 * page, 0x5a, page),
                "bytes lost");

    TEST("the child gets zeros past the end of the file");
    EXPECT_TRUE(all_bytes(to + chunk + page, 0, page), "not zeros");

    munmap(g.host_base, g.guest_size);
    munmap(child.host_base, child.guest_size);
    g.host_base = NULL;
    g.guest_size = guest_size;
    close(fd);
}

static void check_vdso(void)
{
    used_region_t out[MAX_USED_REGIONS];
    int n = guest_get_used_regions(&g, 0, out, MAX_USED_REGIONS);
    TEST("the vDSO page is listed");
    EXPECT_TRUE(count_range(out, n, VDSO_BASE, VDSO_BASE + VDSO_SIZE) == 1,
                "vDSO page not listed");
}

/* Every region at once, with the image, the stack and the span below the image
 * split in two. The span above the image starts at the break, past the RX
 * range.
 */
static void check_capacity(void)
{
    TEST("all regions leave a slot of MAX_USED_REGIONS free");
    used_region_t out[2 * MAX_USED_REGIONS];
    const guest_span_t around = {MMAP_RX_BASE - BLOCK_2MIB,
                                 RX_NEXT + BLOCK_2MIB};
    g.pt_pool_next = g.pt_pool_base + 4096;
    g.interp_base = 4 * MMAP_BASE;
    g.guest_size = g.interp_base + MMAP_BASE;
    for (int i = 0; i < 4; i++) {
        uint64_t at = g.interp_base + (uint64_t) i * 2 * BLOCK_2MIB;
        set_region(i, at, at + 4096);
    }
    g.elf_load_min = g.stack_base = around.start;
    g.brk_current = g.stack_top = around.end;
    g.mmap_next = MMAP_BASE + BLOCK_2MIB;
    g.mmap_rx_next = RX_NEXT;
    g.mmap_below_image = around;
    g.mmap_above_image = (guest_span_t) {around.start, around.end + 4096};
    g.mmap_above_limit =
        (guest_span_t) {MMAP_BASE + 2 * BLOCK_2MIB, MMAP_BASE + 3 * BLOCK_2MIB};
    int n = guest_get_used_regions(&g, 4096, out, 2 * MAX_USED_REGIONS);
    EXPECT_TRUE(n == 18 && n + 1 == MAX_USED_REGIONS,
                "not the 18 native regions");
}

static int copies_at(const used_region_t *out, int n, uint64_t addr)
{
    int copies = 0;
    for (int i = 0; i < n; i++)
        copies += addr >= out[i].offset && addr - out[i].offset < out[i].size;
    return copies;
}

/* A mapping starting below the RW floor can extend past mmap_next. mprotect can
 * leave the tail in a separate region.
 */
static void check_rosetta_crossing(void)
{
    const uint64_t rw = g.mmap_rw_base;
    const uint64_t tail = rw + (1ULL << 30);
    used_region_t out[MAX_USED_REGIONS + 2];
    int capacity = ARRAY_SIZE(out);

    TEST("Rosetta copies both pages across the RW floor");
    g.nregions = 1;
    g.regions[0] = (guest_region_t) {.start = rw - 4096,
                                     .end = rw + 4096,
                                     .gpa_base = rw - 4096,
                                     .backing_fd = -1,
                                     .touched = true};
    int n = guest_get_used_regions(&g, 0, out, capacity);
    EXPECT_TRUE(copies_at(out, n, rw - 4096) == 1 && copies_at(out, n, rw) == 1,
                "lost or duplicated a crossing page");

    TEST("Rosetta copies a merged span past the RW cursor");
    g.mmap_next = rw + BLOCK_2MIB;
    g.regions[0].end = g.mmap_next + 4096;
    n = guest_get_used_regions(&g, 0, out, capacity);
    EXPECT_TRUE(copies_at(out, n, rw - 4096) == 1 &&
                    copies_at(out, n, rw) == 1 &&
                    copies_at(out, n, g.mmap_next) == 1,
                "lost or duplicated part of a merged span");

    TEST("Rosetta copies a split tail past the RW cursor");
    g.regions[0].end = tail + 4096;
    g.regions[0].touched = false;
    guest_region_set_prot(&g, tail, tail + 4096, MEM_PERM_RW);
    n = guest_get_used_regions(&g, 0, out, capacity);
    EXPECT_TRUE(g.nregions == 2 && !copies_at(out, n, rw) &&
                    !copies_at(out, n, tail - 4096) &&
                    copies_at(out, n, tail) == 1,
                "missing tail or copied reservation");

    TEST("Rosetta sends a fixed page above mmap_limit once");
    uint64_t high = g.mmap_limit + BLOCK_2MIB;
    g.mmap_above_limit = (guest_span_t) {high, high + 4096};
    g.regions[1].start = g.regions[1].gpa_base = high;
    g.regions[1].end = high + 4096;
    n = guest_get_used_regions(&g, 0, out, capacity);
    EXPECT_TRUE(copies_at(out, n, high) == 1, "lost or duplicated high page");
}

/* A fixed image can reside entirely between or above the default arenas. Both
 * the span beside the image and the mmap cursors then cover holes.
 */
static void check_rosetta_default(void)
{
    const uint64_t lo = 512ULL << 20, hi = 4ULL << 30;
    const uint64_t high = 1ULL << 40, backing = MMAP_BASE + BLOCK_2MIB;
    elf_info_t target = {
        .e_type = ET_EXEC, .load_min = high, .load_max = high + 4096};
    TEST("Rosetta preserves the default layout for a high fixed image");
    EXPECT_TRUE(guest_rosetta_image_placement(&target, g.mmap_limit, &g) &&
                    g.brk_base == BRK_BASE_DEFAULT &&
                    g.stack_top == STACK_TOP_DEFAULT &&
                    g.mmap_rx_base == MMAP_RX_BASE &&
                    g.mmap_rw_base == MMAP_BASE,
                "high image rejected or arenas relocated");

    TEST("Rosetta skips gaps below both cursors and copies high VA backing");
    g.mmap_above_image = (guest_span_t) {lo, hi};
    g.mmap_rx_next = hi;
    g.mmap_next = MMAP_BASE + (2ULL << 30);
    g.nregions = 4;
    g.regions[0] = (guest_region_t) {.start = lo,
                                     .end = lo + 4096,
                                     .gpa_base = lo,
                                     .backing_fd = -1,
                                     .touched = true};
    g.regions[1] = (guest_region_t) {
        .start = lo + 4096, .end = hi, .gpa_base = lo + 4096, .backing_fd = -1};
    g.regions[2] = (guest_region_t) {.start = g.mmap_next - 4096,
                                     .end = g.mmap_next,
                                     .gpa_base = g.mmap_next - 4096,
                                     .backing_fd = 3};
    g.regions[3] = (guest_region_t) {.start = high,
                                     .end = high + 4096,
                                     .gpa_base = backing,
                                     .backing_fd = -1,
                                     .touched = true};
    used_region_t out[MAX_USED_REGIONS];
    int capacity = guest_used_regions_capacity(&g);
    int n = guest_get_used_regions(&g, 0, out, capacity);
    EXPECT_TRUE(
        n == 4 && copies_at(out, n, lo) == 1 && !copies_at(out, n, lo + 4096) &&
            !copies_at(out, n, MMAP_BASE) && copies_at(out, n, backing) == 1 &&
            copies_at(out, n, g.mmap_next - 4096) == 1,
        "lost live memory or copied a hole");
    TEST("Rosetta rejects a short region list");
    EXPECT_TRUE(guest_get_used_regions(&g, 0, out, capacity - 1) == -1,
                "accepted a short list");
}

static void check_rosetta_layout(void)
{
    memset(&g, 0, sizeof(g));
    g.is_rosetta = true;
    const uint64_t limit = 56ULL << 30;
    const uint64_t ends[] = {9ULL << 30, 30ULL << 30, 49ULL << 30};
    elf_info_t target = {.e_type = ET_EXEC, .load_min = ELF_DEFAULT_BASE};
    for (size_t i = 0; i < sizeof(ends) / sizeof(ends[0]); i++) {
        TEST("Rosetta arena spacing on a 36-bit slab");
        target.load_max = ends[i];
        EXPECT_TRUE(guest_rosetta_image_placement(&target, limit, &g) &&
                        g.brk_base >= target.load_max &&
                        g.mmap_rx_base + BLOCK_2MIB <= g.mmap_rw_base &&
                        g.mmap_rw_base + BLOCK_2MIB <= limit,
                    "no room for the two seed blocks");
    }

    TEST("Rosetta preserves touched pages and skips untouched reservations");
    const uint64_t first = ELF_DEFAULT_BASE;
    g.guest_size = 64ULL << 30;
    g.mmap_limit = limit;
    g.interp_base = 60ULL << 30;
    g.nregions = 2;
    g.regions[0] = (guest_region_t) {.start = first,
                                     .end = first + 4096,
                                     .gpa_base = first,
                                     .backing_fd = -1,
                                     .touched = true};
    g.regions[1] = (guest_region_t) {.start = first + 4096,
                                     .end = g.brk_base,
                                     .gpa_base = first + 4096,
                                     .backing_fd = -1};
    used_region_t out[MAX_USED_REGIONS + 2];
    int capacity = guest_used_regions_capacity(&g);
    int n = guest_get_used_regions(&g, 0, out, capacity);
    EXPECT_TRUE(n > 0 && n < capacity &&
                    count_range(out, n, first, first + 4096) == 1 &&
                    !count_range(out, n, first + 4096, g.brk_base),
                "unexpected sparse copy");
    check_rosetta_crossing();
    check_rosetta_default();

    TEST("Rosetta rejects an incomplete region tracker");
    g.regions_tracker_stale = true;
    capacity = guest_used_regions_capacity(&g);
    EXPECT_TRUE(guest_get_used_regions(&g, 0, out, capacity) == -1,
                "accepted a stale region tracker");

    TEST("Rosetta rejects a relocation that would round past UINT64_MAX");
    target.load_max = UINT64_MAX;
    EXPECT_TRUE(!guest_rosetta_image_placement(&target, limit, NULL),
                "accepted a wrapped image");

    TEST("Rosetta rejects space for just one arena");
    target.load_max = limit - (MMAP_RX_BASE - BRK_BASE_DEFAULT) - BLOCK_2MIB;
    EXPECT_TRUE(!guest_rosetta_image_placement(&target, limit, NULL),
                "accepted an image with only one seed block left");
}

int main(void)
{
    g.brk_base = BRK_BASE_DEFAULT;
    g.mmap_rx_base = MMAP_RX_BASE;
    g.mmap_rw_base = MMAP_BASE;
    g.elf_load_min = ELF_DEFAULT_BASE;
    g.brk_current = ELF_DEFAULT_BASE;
    g.mmap_next = MMAP_BASE;

    printf("above the image, floor brk_current\n");
    check_span(&g.mmap_above_image, &g.brk_current, ELF_DEFAULT_BASE);
    g.brk_current = ELF_DEFAULT_BASE;

    printf("above mmap_limit, floor mmap_next\n");
    check_span(&g.mmap_above_limit, &g.mmap_next, MMAP_BASE);

    g.mmap_next = MMAP_BASE;

    printf("below the image, around the mmap RX range\n");
    check_rx(&g.mmap_below_image);

    printf("above the image, around the mmap RX range\n");
    check_rx(&g.mmap_above_image);

    printf("high layout, around the mmap RX range\n");
    check_high_layout();

    printf("from the dynamic linker's base up\n");
    check_above_infra();
    check_stale_copy();

    printf("the vDSO page and the capacity\n");
    check_vdso();
    check_capacity();
    check_rosetta_layout();

    SUMMARY("test-used-regions-host");
    return fails ? 1 : 0;
}
