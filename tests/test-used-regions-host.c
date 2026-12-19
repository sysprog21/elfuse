/*
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * guest_get_used_regions on the two spans it clips to a floor: the one above
 * the image to brk_current, the one above mmap_limit to mmap_next. Runs on the
 * host against the real guest.c, without a VM.
 */

#include <stdbool.h>
#include <stdio.h>

#include "core/guest.h"
#include "core/host-sigbus.h"
#include "debug/log.h"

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

#define MAX_REGIONS 16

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
    used_region_t out[MAX_REGIONS];
    int n = guest_get_used_regions(&g, 0, out, MAX_REGIONS);
    if (start == end)
        return n == others;
    return n == others + 1 && count_range(out, n, start, end) == 1;
}

static void check_span(guest_span_t *span, uint64_t *floor, uint64_t base)
{
    const uint64_t start = base + BLOCK_2MIB, end = base + 3 * BLOCK_2MIB;
    const uint64_t inside = base + 2 * BLOCK_2MIB;
    used_region_t out[MAX_REGIONS];

    /* Above base, so the range that ends at the floor is always listed. */
    *floor = base + 4096;
    int others = guest_get_used_regions(&g, 0, out, MAX_REGIONS);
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

    SUMMARY("test-used-regions-host");
    return fails ? 1 : 0;
}
