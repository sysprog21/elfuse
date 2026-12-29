/*
 * Native-host unit test for the order of vDSO clock anchors
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Two threads can sample the clocks for a new anchor at the same time, and the
 * one with the older sample can publish last. A guest hits that window too
 * rarely to test it there, so this test calls vdso_seed_anchor in that order.
 */

#include "host-test-util.h"

#include "core/guest.h"
#include "core/vdso.h"

/* vdso_anchor_age_exceeded turns true at this age, which tells the two anchors
 * apart without reading the vvar fields.
 */
#define MAX_AGE_TICKS (1ULL << 22)

static uint8_t memory[VDSO_BASE + VDSO_SIZE] __attribute__((aligned(4096)));
static guest_t guest = {.host_base = memory, .guest_size = sizeof(memory)};

static void seed(uint64_t cntvct)
{
    vdso_seed_anchor(&guest, cntvct, 1, 0, 1, 0);
}

/* Whether the stored anchor was read at this counter value. */
static bool anchor_is_at(uint64_t cntvct)
{
    return vdso_anchor_is_seeded(&guest) &&
           !vdso_anchor_age_exceeded(&guest, cntvct + MAX_AGE_TICKS - 1) &&
           vdso_anchor_age_exceeded(&guest, cntvct + MAX_AGE_TICKS);
}

int main(void)
{
    const uint64_t first = 10 * MAX_AGE_TICKS;

    seed(first);
    host_check(anchor_is_at(first), "first anchor", "not stored");

    seed(first - 1);
    host_check(anchor_is_at(first), "older sample", "replaced a newer anchor");
    host_check(!vdso_anchor_age_exceeded(&guest, first - 1) &&
                   !vdso_realtime_drift_exceeded(&guest, first - 1, 9, 0),
               "older sample", "asks for a new anchor");

    seed(first + 1);
    host_check(anchor_is_at(first + 1), "newer sample",
               "refused after an older one");

    /* No trampoline can use an anchor that is a whole age cap ahead. */
    const uint64_t behind = first + 1 - MAX_AGE_TICKS;
    host_check(vdso_anchor_age_exceeded(&guest, behind), "anchor out of reach",
               "asks for no new anchor");
    seed(behind);
    host_check(anchor_is_at(behind), "anchor out of reach", "not replaced");

    return host_summary("test-vdso-anchor-host");
}
