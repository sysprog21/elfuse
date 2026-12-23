/*
 * x86_64-rosetta-fixed-high.c - fixed mappings under the high-VA backing window
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Under Rosetta, mmap(NULL) lands in the high-VA window, and elfuse backs each
 * such mapping with guest memory taken above mmap_next, up to the Rosetta kbuf.
 * A MAP_FIXED mapping can sit inside that range. This test places two fixed
 * pages there with free space between them: one across mmap_limit, where the
 * next backing would start, and one about 240 MiB under the kbuf. It then asks
 * for a 512 MiB high-VA mapping, which fits only in the space between the two.
 *
 * A fixed mapping that raises mmap_next to its end, or a backing search that
 * steps past one range covering both pages, leaves less than 512 MiB below the
 * kbuf and the mmap fails with ENOMEM. A search that does not step past the
 * first page backs the new mapping over it, and that page loses its bytes.
 *
 * A fork child and its own child then check the same bytes. With the argument
 * "copy", for a run under the region-copy fork, both pages sit above mmap_limit
 * and 4 MiB apart, and the fresh mapping is 4 MiB: the copy sends all from
 * MMAP_BASE to mmap_next and all between the two pages, which is over 50 GiB
 * with the first layout. The grandchild fails when the child does not restore
 * the span that covers the two pages.
 *
 * The layout comes from /proc/self/maps: [shim-data] ends at interp_base, which
 * is 4 GiB above mmap_limit, and the kbuf sits 256 MiB under the Rosetta image,
 * which sits right under the 16 MiB infrastructure reserve below interp_base.
 *
 * This is an x86_64 Linux static ELF, run through elfuse + Rosetta. It is not
 * built in-tree (the Makefile builds aarch64 hosts); rebuild out of tree and
 * re-vendor per tests/fixtures/rosetta/README.md.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define PAGE ((uint64_t) 4096)
#define MIB ((uint64_t) 1 << 20)
#define GIB ((uint64_t) 1 << 30)
#define FRESH_SIZE (512 * MIB)
#define COPY_SIZE (4 * MIB)

static int fails;

/* The end of the [shim-data] mapping, or 0 when it is not listed. */
static uint64_t shim_data_end(void)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return 0;
    char line[512];
    uint64_t end = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo, hi;
        if (strstr(line, "[shim-data]") &&
            sscanf(line, "%llx-%llx", &lo, &hi) == 2)
            end = hi;
    }
    fclose(f);
    return end;
}

static unsigned char *map_fixed(uint64_t addr, uint64_t len, unsigned char fill)
{
    void *p = mmap((void *) (uintptr_t) addr, len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED || (uint64_t) (uintptr_t) p != addr) {
        printf("FAIL fixed mapping at 0x%llx: %s\n", (unsigned long long) addr,
               p == MAP_FAILED ? strerror(errno) : "placed elsewhere");
        fails++;
        return NULL;
    }
    memset(p, fill, len);
    return p;
}

static int all_equal(const unsigned char *p,
                     uint64_t n,
                     unsigned char want,
                     const char *tag)
{
    for (uint64_t i = 0; i < n; i++) {
        if (p[i] != want) {
            printf("FAIL %s: byte %llu = 0x%02x, want 0x%02x\n", tag,
                   (unsigned long long) i, p[i], want);
            fails++;
            return 0;
        }
    }
    return 1;
}

static int check_bytes(const unsigned char *low,
                       const unsigned char *high,
                       const unsigned char *fresh,
                       uint64_t fresh_size)
{
    return all_equal(low, 2 * PAGE, 0xA5, "lower fixed pages") &&
           all_equal(high, PAGE, 0x5A, "page under the kbuf") &&
           all_equal(fresh, PAGE, 0x3C, "fresh mapping head") &&
           all_equal(fresh + fresh_size - PAGE, PAGE, 0x3C,
                     "fresh mapping tail");
}

/* Whether @pid, from fork, exits with 0. */
static int child_ok(pid_t pid)
{
    int status;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

int main(int argc, char **argv)
{
    int copy = argc > 1 && !strcmp(argv[1], "copy");
    uint64_t fresh_size = copy ? COPY_SIZE : FRESH_SIZE;
    uint64_t interp_base = shim_data_end();
    if (!interp_base) {
        printf("FAIL no [shim-data] in /proc/self/maps\n");
        return 1;
    }
    uint64_t mmap_limit = interp_base - 4 * GIB;

    /* Under the kbuf, closer to it than FRESH_SIZE. */
    uint64_t high_at = interp_base - FRESH_SIZE;

    /* Across mmap_limit: its lower page raises mmap_next to mmap_limit, so the
     * next backing starts there, on its upper page.
     */
    uint64_t low_at = copy ? high_at - COPY_SIZE : mmap_limit - PAGE;
    unsigned char *low = map_fixed(low_at, 2 * PAGE, 0xA5);
    unsigned char *high = map_fixed(high_at, PAGE, 0x5A);
    if (!low || !high)
        return 1;

    unsigned char *fresh = mmap(NULL, fresh_size, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fresh == MAP_FAILED) {
        printf("FAIL %llu MiB high-VA mmap beside two fixed pages: %s\n",
               (unsigned long long) (fresh_size / MIB), strerror(errno));
        return 1;
    }
    if ((uint64_t) (uintptr_t) fresh < interp_base) {
        printf("FAIL %llu MiB mmap at %p is not in the high-VA window\n",
               (unsigned long long) (fresh_size / MIB), (void *) fresh);
        fails++;
    }
    memset(fresh, 0x3C, PAGE);
    memset(fresh + fresh_size - PAGE, 0x3C, PAGE);

    if (check_bytes(low, high, fresh, fresh_size))
        printf("PASS fixed pages keep their bytes beside a fresh mapping\n");

    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int ok = check_bytes(low, high, fresh, fresh_size);
        fflush(stdout);
        pid_t grandchild = fork();
        if (grandchild == 0) {
            ok = check_bytes(low, high, fresh, fresh_size);
            fflush(stdout);
            _exit(ok ? 0 : 1);
        }
        if (!child_ok(grandchild)) {
            printf("FAIL grandchild lost a mapping\n");
            ok = 0;
        }
        fflush(stdout);
        _exit(ok ? 0 : 1);
    }
    if (child_ok(child)) {
        printf("PASS a fork child and its child keep all three mappings\n");
    } else {
        printf("FAIL a fork child or its child lost a mapping\n");
        fails++;
    }

    if (fails)
        return 1;
    printf("fixed-high: all subtests passed\n");
    return 0;
}
