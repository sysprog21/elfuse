/*
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Check the mmap policy and the slab punch without a filesystem dependency.
 * Leave the punched interior dirty so an extra memset there fails the test.
 */

#include <limits.h>
#include <stdarg.h>

#include "host-test-util.h"

static int punches, punch_error;
static struct fpunchhole last_hole;

static int count_punch(int fd, int cmd, ...)
{
    if (cmd != F_PUNCHHOLE || fd != INT_MAX) {
        host_fail("punch", "wrong command or file descriptor");
        errno = EBADF;
        return -1;
    }
    punches++;
    va_list args;
    va_start(args, cmd);
    last_hole = *va_arg(args, struct fpunchhole *);
    va_end(args);
    if (punch_error) {
        errno = punch_error;
        return -1;
    }
    return 0;
}

#define fcntl count_punch
#include "core/guest.c"
#undef fcntl
#include "syscall/mem.c"

#define EDGE 4096
static guest_t guest;
static uint8_t slab[BLOCK_2MIB + 2 * EDGE];

static void check_clear(const char *label,
                        int flags,
                        size_t length,
                        bool attempt)
{
    size_t page = (size_t) sysconf(_SC_PAGESIZE);
    size_t lo = ALIGN_UP(EDGE, page);
    size_t hi = ALIGN_DOWN(EDGE + length, page);
    memset(slab, 0x57, sizeof(slab));
    punches = 0;
    mmap_zero_slab(&guest, EDGE, length, flags);
    host_check(punches == (int) attempt, label, "wrong punch count");
    if (attempt)
        host_check(last_hole.fp_offset == (off_t) lo &&
                       last_hole.fp_length == (off_t) (hi - lo),
                   label, "wrong hole bounds");

    for (size_t i = 0; i < sizeof(slab); i++) {
        bool outside = i < EDGE || i >= EDGE + length;
        bool punched = attempt && !punch_error && i >= lo && i < hi;
        if (slab[i] != (outside || punched ? 0x57 : 0)) {
            host_fail(label, "wrong byte in range or neighbor");
            return;
        }
    }
    host_ok();
}

int main(int argc, char **argv)
{
    const int flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS;
    guest.host_base = slab;
    guest.guest_size = sizeof(slab);
    unsetenv("ELFUSE_SLAB_PUNCH_FAULT");
    log_set_level(LOG_ERROR);

    /* mmap_zero_slab caches the opt-in on the first call in each process. */
    if (argc == 2 && !strcmp(argv[1], "--default")) {
        unsetenv("ELFUSE_SPARSE_ZERO");
        mmap_lock_acquire();
        guest.shm_fd = INT_MAX;
        check_clear("default", flags, BLOCK_2MIB / 2, false);
        mmap_lock_release();
        return host_summary("test-mmap-sparse-host --default");
    }
    if (argc != 1)
        return 2;
    setenv("ELFUSE_SPARSE_ZERO", "1", 1);
    mmap_lock_acquire();
    guest.shm_fd = -1;
    check_clear("private slab", flags, BLOCK_2MIB, false);

    guest.shm_fd = INT_MAX;
    check_clear("shared", LINUX_MAP_SHARED | LINUX_MAP_ANONYMOUS, BLOCK_2MIB,
                false);
    check_clear("file", LINUX_MAP_PRIVATE, BLOCK_2MIB, false);
    check_clear("below threshold", flags, BLOCK_2MIB / 2 - EDGE, false);
    check_clear("at threshold", flags, BLOCK_2MIB / 2, true);
    check_clear("eligible slab", flags, BLOCK_2MIB, true);

    punch_error = EINVAL;
    check_clear("transient failure", flags, BLOCK_2MIB, true);
    punch_error = 0;
    check_clear("retry", flags | LINUX_MAP_FIXED | LINUX_MAP_NORESERVE,
                BLOCK_2MIB, true);

    punch_error = ENOTTY;
    check_clear("unsupported", flags, BLOCK_2MIB, true);
    host_check(guest.slab_no_punch, "unsupported", "slab still eligible");
    punch_error = 0;
    check_clear("disabled", flags | LINUX_MAP_FIXED, BLOCK_2MIB, false);
    mmap_lock_release();
    return host_summary("test-mmap-sparse-host");
}
