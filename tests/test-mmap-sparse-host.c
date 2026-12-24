/*
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A parent keeps its slab fd after handing the live file to a fork child.
 * Intercept the punch so a regression can never alter a child's backing.
 */

#include <limits.h>

#include "host-test-util.h"

static int punches;

static int count_punch(int fd, int cmd, ...)
{
    if (cmd == F_PUNCHHOLE)
        punches++;
    return 0;
}

#define fcntl count_punch
#include "syscall/mem.c"
#undef fcntl

#define EDGE 4096
static guest_t guest;
static uint8_t slab[BLOCK_2MIB + 2 * EDGE];

static void check_blocked(const char *label, int flags)
{
    memset(slab, 0x57, sizeof(slab));
    punches = 0;
    mmap_zero_slab(&guest, EDGE, BLOCK_2MIB, flags);
    host_check(punches == 0, label, "unexpected punch");
    for (size_t i = 0; i < sizeof(slab); i++) {
        uint8_t want = i >= EDGE && i < EDGE + BLOCK_2MIB ? 0 : 0x57;
        if (slab[i] != want) {
            host_fail(label, "dirty byte or overwritten neighbor");
            return;
        }
    }
    host_ok();
}

int main(void)
{
    const int flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS;
    guest.host_base = slab;
    guest.guest_size = sizeof(slab);
    setenv("ELFUSE_SPARSE_ZERO", "1", 1);

    mmap_lock_acquire();
    guest.shm_fd = -1;
    check_blocked("private slab", flags);

    guest.shm_fd = INT_MAX; /* A nonnegative stand-in for the shared fd. */
    punches = 0;
    mmap_zero_slab(&guest, EDGE, BLOCK_2MIB, flags);
    host_check(punches == 1, "eligible slab", "expected a punch");

    guest.slab_no_punch = true;
    check_blocked("fixed", flags | LINUX_MAP_FIXED);
    check_blocked("fresh", flags);
    guest_reset(&guest);
    host_check(guest.slab_no_punch && guest.shm_fd == INT_MAX, "exec",
               "lost the restriction on the live slab");
    check_blocked("after exec", flags | LINUX_MAP_FIXED | LINUX_MAP_NORESERVE);
    mmap_lock_release();
    return host_summary("test-mmap-sparse-host");
}
