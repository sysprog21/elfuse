/*
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * guest_get_used_regions on the two spans it clips to a floor: the one above
 * the image to brk_current, the one above mmap_limit to mmap_next. Also on the
 * two spans beside the image, and on a high image and its stack, when the mmap
 * RX range covers part of them. Runs on the host against the real guest.c,
 * without a VM.
 */

#include <stdbool.h>
#include <stdio.h>

#include "core/guest.h"
#include "core/host-sigbus.h"
#include "debug/log.h"
#include "utils.h"

#include "test-harness.h"

int passes = 0, fails = 0;

/* guest.c externs the code under test does not reach. */
void log_impl(int level, const char *file, int line, const char *fmt, ...)
{
    (void) level;
    (void) file;
    (void) line;
    (void) fmt;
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
    EXPECT_TRUE(n == 15 && n < MAX_USED_REGIONS, "not the 15 regions");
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

    check_capacity();

    SUMMARY("test-used-regions-host");
    return fails ? 1 : 0;
}
