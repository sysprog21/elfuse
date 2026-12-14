/*
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Run by an x86_64 shell through execve, with the GPA of that shell's Rosetta
 * kbuf in argv[1]: 64 KiB at the start, the middle and the end of the old kbuf,
 * each reserved PROT_NONE and opened with mprotect, must read zeros.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

#include "test-harness.h"

#define SPAN 0x10000
#define KBUF_SIZE 0x10000000ULL /* src/core/guest.h */

int passes = 0, fails = 0;

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    uintptr_t kbuf = (uintptr_t) strtoull(argv[1], NULL, 0);

    /* The spans ELFUSE_ROSETTA_KBUF_MARK fills. */
    static const struct {
        const char *name;
        uint64_t off;
    } spans[] = {
        {"the old kbuf's first 64 KiB read zeros", 0},
        {"the old kbuf's middle 64 KiB read zeros", KBUF_SIZE / 2},
        {"the old kbuf's last 64 KiB read zeros", KBUF_SIZE - SPAN},
    };
    for (size_t s = 0; s < sizeof(spans) / sizeof(spans[0]); s++) {
        TEST(spans[s].name);
        void *want = (void *) (kbuf + spans[s].off);
        unsigned char *p =
            mmap(want, SPAN, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != want || mprotect(p, SPAN, PROT_READ) != 0) {
            FAIL("cannot map the old kbuf range");
            continue;
        }
        size_t dirty = 0;
        for (size_t i = 0; i < SPAN; i++)
            dirty += p[i] != 0;
        EXPECT_TRUE(dirty == 0, "nonzero bytes in the old kbuf");
        if (dirty)
            printf("  %zu of %d bytes nonzero\n", dirty, SPAN);
    }

    SUMMARY("test-rosetta-kbuf-exec");
    return fails > 0 ? 1 : 0;
}
