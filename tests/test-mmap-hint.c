/*
 * Low-address mmap hint regression test
 *
 * Copyright 2026 elfuse contributors
 * Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Verifies that non-fixed anonymous mmap() honors a free low address hint such
 * as 0x400000. box64 uses this pattern to reserve the ET_EXEC image window for
 * static x86-64 binaries.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

#include "test-harness.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

int passes = 0, fails = 0;

static void *reserve_free_low_hint(size_t len)
{
    static const uintptr_t candidates[] = {
        0x00400000ULL, 0x00800000ULL, 0x01000000ULL,
        0x02000000ULL, 0x04000000ULL, 0x06000000ULL,
    };

    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        void *hint = (void *) candidates[i];
        void *p =
            mmap(hint, len, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == MAP_FAILED) {
            if (errno == EEXIST || errno == EINVAL)
                continue;
            return MAP_FAILED;
        }
        return p;
    }

    errno = ENOMEM;
    return MAP_FAILED;
}

static void test_low_hint_exact(void)
{
    TEST("mmap low hint preserves ET_EXEC-style address");

    size_t len = 0x21000;
    void *hint = reserve_free_low_hint(len);
    if (hint == MAP_FAILED) {
        FAIL("no free low hint candidate");
        return;
    }
    munmap(hint, len);

    void *p = mmap(hint, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        FAIL("mmap failed");
        return;
    }

    EXPECT_TRUE((uintptr_t) p == (uintptr_t) hint,
                "low mmap hint should be honored when range is free");
    munmap(p, len);
}

static void test_shared_file_hint_falls_back_from_2m_alignment(void)
{
    TEST("MAP_SHARED file hint falls back from 2MiB alignment");

    const size_t page = (size_t) sysconf(_SC_PAGESIZE);
    const uintptr_t block_2m = 2ULL * 1024ULL * 1024ULL;

    void *anchor =
        mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (anchor == MAP_FAILED) {
        FAIL("anchor mmap failed");
        return;
    }

    uintptr_t anchor_addr = (uintptr_t) anchor;
    uintptr_t anchor_block = anchor_addr & ~(block_2m - 1);
    if (anchor_addr != anchor_block) {
        munmap(anchor, page);
        FAIL("anchor not 2MiB-aligned");
        return;
    }
    if (anchor_block < 0x00400000ULL + 0x10000ULL) {
        munmap(anchor, page);
        FAIL("anchor too low for regression hint");
        return;
    }
    uintptr_t hint_addr = anchor_block - 0x10000ULL;

    char path[] = "/tmp/elfuse-mmap-hint-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        munmap(anchor, page);
        FAIL("mkstemp failed");
        return;
    }
    unlink(path);

    if (ftruncate(fd, (off_t) page) < 0) {
        close(fd);
        munmap(anchor, page);
        FAIL("ftruncate failed");
        return;
    }

    void *hint = (void *) hint_addr;
    void *p = mmap(hint, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) {
        close(fd);
        munmap(anchor, page);
        FAIL("shared file mmap failed");
        return;
    }

    EXPECT_TRUE((uintptr_t) p == hint_addr,
                "shared file mmap should honor host-page-aligned hint");

    munmap(p, page);
    close(fd);
    munmap(anchor, page);
}

static void test_fixed_anon_reuse(void)
{
    TEST(
        "large private remap clears the requested bytes and preserves "
        "neighbors");
    const size_t page = (size_t) sysconf(_SC_PAGESIZE);
    const size_t size = 2 * 1024 * 1024 + 3 * page;
    uint8_t *base = mmap(NULL, size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        FAIL("initial mmap failed");
        return;
    }
    memset(base, 0x57, size);
    uint8_t *start = base + page;
    size_t length = size - 2 * page;
    if (mmap(start, length, PROT_READ | PROT_WRITE,
             MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != start) {
        FAIL("private remap failed");
    } else {
        size_t i;
        for (i = 0; i < size; i++) {
            uint8_t expected = (i < page || i >= size - page) ? 0x57 : 0;
            if (base[i] != expected)
                break;
        }
        EXPECT_TRUE(i == size, "remap bytes or neighboring pages differ");
    }
    munmap(base, size);
}

/* The aligned interior should stay unallocated when just the ends are used.
 * Leave half the allocation as headroom for the vCPU and page tables.
 */
static void test_sparse_residency(void)
{
    TEST("sparse mmap limits resident growth");
    const size_t length = 128UL << 20;
    struct rusage before, after;
    if (getrusage(RUSAGE_SELF, &before) < 0 || before.ru_maxrss <= 0) {
        FAIL("initial peak RSS unavailable");
        return;
    }

    volatile uint8_t *p = mmap(NULL, length, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        FAIL("private mmap failed");
        return;
    }
    p[0] = 1;
    p[length - 1] = 2;
    if (getrusage(RUSAGE_SELF, &after) < 0 ||
        after.ru_maxrss < before.ru_maxrss) {
        FAIL("final peak RSS unavailable");
    } else {
        long growth = after.ru_maxrss - before.ru_maxrss;
        EXPECT_TRUE(growth < (long) (length / 2 / 1024),
                    "lightly touched mapping materialized its backing");
        printf("    peak RSS grew by %ld KiB for a %zu MiB mapping\n", growth,
               length >> 20);
    }
    munmap((void *) p, length);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--sparse-rss") == 0) {
        test_sparse_residency();
        return fails ? 1 : 0;
    }
    test_low_hint_exact();
    test_fixed_anon_reuse();
    test_shared_file_hint_falls_back_from_2m_alignment();
    SUMMARY("test-mmap-hint");
    return fails ? 1 : 0;
}
