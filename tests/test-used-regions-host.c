/*
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * guest_get_used_regions on the two spans it clips to a floor: the one above
 * the image to brk_current, the one above mmap_limit to mmap_next. Also on the
 * two spans beside the image, and on a high image and its stack, when the mmap
 * RX range covers part of them. And on what is mapped from the dynamic linker's
 * base up, a file mapping that MADV_DONTNEED filled, the vDSO page, and the
 * number of regions at most. Runs on the host against the real guest.c and
 * mem.c, without a VM.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "core/guest.h"
#include "core/host-sigbus.h"
#include "core/vdso.h"
#include "debug/log.h"
#include "runtime/thread.h"
#include "syscall/internal.h"
#include "syscall/linux-wire.h"
#include "syscall/mem.h"
#include "utils.h"

#include "test-harness.h"

int passes = 0, fails = 0;

/* guest.c and mem.c externs the code under test does not reach. */
void log_impl(int level, const char *file, int line, const char *fmt, ...)
{
    (void) level;
    (void) file;
    (void) line;
    (void) fmt;
}

int64_t linux_errno(void)
{
    return -LINUX_EIO;
}

host_sigbus_recovery_t *signal_host_sigbus_recovery(void)
{
    return NULL;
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

static void set_region(int i, uint64_t start, uint64_t end, uint64_t gpa)
{
    g.regions[i] = (guest_region_t) {
        .start = start, .end = end, .gpa_base = gpa, .prot = LINUX_PROT_READ};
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
    set_region(0, base, base + 0xa0000, base);
    set_region(1, base + 0xaf000, base + 0xb4000, base + 0xaf000);
    TEST("the dynamic linker is one range over its segments");
    EXPECT_TRUE(lists(others, base, base + 0xb4000),
                "dynamic linker not listed");

    TEST("a fixed page far above it is a range of its own");
    set_region(2, fixed, fixed + 4096, fixed);
    EXPECT_TRUE(lists(others + 1, fixed, fixed + 4096), "page not listed");

    /* The bytes of a Rosetta high-VA region lie at its gpa_base. */
    TEST("an untouched reservation and a high-VA region are not listed");
    set_region(3, fixed + BLOCK_2MIB, fixed + 2 * BLOCK_2MIB,
               fixed + BLOCK_2MIB);
    g.regions[3].prot = LINUX_PROT_NONE;
    set_region(4, fixed + 4 * BLOCK_2MIB, fixed + 5 * BLOCK_2MIB, MMAP_BASE);
    EXPECT_TRUE(lists(others + 1, fixed, fixed + 4096), "listed");

    TEST("a page written before it became PROT_NONE is listed");
    g.regions[3].touched = true;
    EXPECT_TRUE(lists(others + 1, fixed, fixed + 2 * BLOCK_2MIB),
                "written page not listed");

    TEST("a gap of exactly 2 MiB starts a new range");
    set_region(3, fixed + 4096 + BLOCK_2MIB, fixed + 2 * BLOCK_2MIB,
               fixed + 4096 + BLOCK_2MIB);
    EXPECT_TRUE(
        lists(others + 2, fixed + 4096 + BLOCK_2MIB, fixed + 2 * BLOCK_2MIB),
        "gap sent");

    TEST("the fourth range takes every mapping that is left");
    for (int i = 0; i < 6; i++) {
        uint64_t at = base + (uint64_t) i * 4 * BLOCK_2MIB;
        set_region(i, at, at + 4096, at);
    }
    EXPECT_TRUE(lists(others + 3, base + 12 * BLOCK_2MIB,
                      base + 20 * BLOCK_2MIB + 4096),
                "wrong last range");

    /* As after a munmap split that dropped a tail from a full table. */
    TEST("a stale region table sends all from the linker's base up");
    g.nregions = 1;
    g.regions_tracker_stale = true;
    EXPECT_TRUE(lists(others, base, g.guest_size), "not one whole range");
    g.regions_tracker_stale = false;
    g.nregions = 0;
}

/* MADV_DONTNEED reads the file again, so a private mapping that is still
 * PROT_NONE holds bytes that a fork has to send.
 */
static void check_dropped_file(void)
{
    enum { PAGE = 4096, LEN = 4 * PAGE };
    const uint64_t at = g.interp_base + BLOCK_2MIB;
    used_region_t out[MAX_USED_REGIONS];
    static const char bytes[LEN] = {[PAGE] = 0x5a};
    char name[] = "/tmp/elfuse-used-regions-XXXXXX";

    TEST("a PROT_NONE file mapping is listed once MADV_DONTNEED filled it");
    int fd = mkstemp(name);
    unlink(name);
    g.host_base = mmap(NULL, g.guest_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (g.host_base == MAP_FAILED || write(fd, bytes, LEN) != LEN) {
        FAIL("setup");
        return;
    }
    int others = guest_get_used_regions(&g, 0, out, MAX_USED_REGIONS);
    set_region(0, at, at + LEN, at);
    g.regions[0].prot = LINUX_PROT_NONE;
    g.regions[0].flags = LINUX_MAP_PRIVATE;
    g.regions[0].backing_fd = fd;
    bool before = lists(others, at, at);
    int64_t rc =
        sys_madvise(&g, g.ipa_base + at + PAGE, PAGE, LINUX_MADV_DONTNEED);
    EXPECT_TRUE(before && rc == 0 &&
                    ((const char *) g.host_base)[at + PAGE] == 0x5a &&
                    lists(others, at, at + LEN),
                "listed before, or not after");

    TEST("one page dropped leaves the mapping one region");
    EXPECT_TRUE(g.nregions == 1, "split");

    munmap(g.host_base, g.guest_size);
    g.host_base = NULL;
    close(fd);
    g.nregions = 0;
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
        set_region(i, at, at + 4096, at);
    }
    g.elf_load_min = g.stack_base = around.start;
    g.brk_current = g.stack_top = around.end;
    g.mmap_next = MMAP_BASE + BLOCK_2MIB;
    g.mmap_rx_next = RX_NEXT;
    g.mmap_below_image = around;
    g.mmap_above_image = (guest_span_t) {around.start, around.end + 4096};
    g.mmap_above_limit =
        (guest_span_t) {MMAP_BASE + 2 * BLOCK_2MIB, MMAP_BASE + 3 * BLOCK_2MIB};
    g.is_rosetta = true;
    g.rosetta_guest_base = g.rosetta_size = g.kbuf_gpa = BLOCK_2MIB;
    int n = guest_get_used_regions(&g, 4096, out, 2 * MAX_USED_REGIONS);
    EXPECT_TRUE(n == 20 && n < MAX_USED_REGIONS, "not the 20 regions");
}

int main(void)
{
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
    check_dropped_file();

    printf("the vDSO page and the capacity\n");
    check_vdso();
    check_capacity();

    SUMMARY("test-used-regions-host");
    return fails ? 1 : 0;
}
