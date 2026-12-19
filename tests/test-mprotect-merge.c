/*
 * A file mapping whose pages were protected one by one is one mapping again
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Linux keeps the pieces of a file mapping as one VMA whenever their flags
 * agree, so /proc/self/maps does not grow when a loader sets the protection of
 * an image page by page (box64 does, for the x86_64 program it loads) or when a
 * page is made executable and restored. A private file page that was writable
 * is the exception: Linux charges it from then on and keeps it a piece of its
 * own, unless the mapping was made with MAP_NORESERVE (under the default
 * overcommit, the one this test was measured under).
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define PAGE 4096
#define PAGES 10000
#define SMALL 16

static int maps_lines(void)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int n = 0;
    while (f && fgets(line, sizeof(line), f))
        n++;
    if (f)
        fclose(f);
    return n;
}

/* Lines of /proc/self/maps that overlap [@lo, @hi). */
static int maps_lines_in(const char *lo, const char *hi)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int n = 0;
    while (f && fgets(line, sizeof(line), f)) {
        unsigned long start, end;
        if (sscanf(line, "%lx-%lx", &start, &end) == 2 &&
            start < (unsigned long) hi && end > (unsigned long) lo)
            n++;
    }
    if (f)
        fclose(f);
    return n;
}

/* Map @pages pages of a new file from file offset @offset, through a read-only
 * descriptor when @read_only is set. When @fd_out is not NULL, the descriptor
 * stays open and is stored there.
 */
static char *map_file_at(int pages,
                         int prot,
                         int flags,
                         off_t offset,
                         bool read_only,
                         int *fd_out)
{
    char path[] = "/tmp/elfuse-mprotect-merge-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0)
        return NULL;
    bool ok = ftruncate(fd, offset + (off_t) pages * PAGE) == 0;
    if (ok && read_only) {
        close(fd);
        fd = open(path, O_RDONLY);
        ok = fd >= 0;
    }
    unlink(path);
    char *p = ok ? mmap(NULL, (size_t) pages * PAGE, prot, flags, fd, offset)
                 : MAP_FAILED;
    if (fd >= 0 && fd_out && p != MAP_FAILED)
        *fd_out = fd;
    else if (fd >= 0)
        close(fd);
    return p == MAP_FAILED ? NULL : p;
}

static char *map_file(int pages, int prot, int flags)
{
    return map_file_at(pages, prot, flags, 0, false, NULL);
}

/* Make a page writable and read-only again, which charges a private one. */
static int charge(char *page)
{
    return mprotect(page, PAGE, PROT_READ | PROT_WRITE) == 0 &&
           mprotect(page, PAGE, PROT_READ) == 0;
}

/* Move a page to another address and back with mremap. */
static int move_away_and_back(char *page)
{
    char *spot =
        mmap(NULL, PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return spot != MAP_FAILED &&
           mremap(page, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, spot) ==
               spot &&
           mremap(spot, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, page) ==
               page;
}

/* Each split dups the backing descriptor and each merge closes one, so a merge
 * that dropped a piece without closing its descriptor would leak two per
 * toggle. The manifest runs this test with elfuse's minimum host descriptor
 * limit, which such a leak exhausts within the first thousand toggles.
 */
static void test_toggles_keep_descriptors(void)
{
    TEST("many toggles leave descriptors for a new mmap and open");
    char *p = map_file(SMALL, PROT_READ, MAP_PRIVATE);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    int failed = 0;
    for (int i = 0; i < 50000; i++)
        if (mprotect(p + 4 * PAGE, PAGE, PROT_READ | PROT_EXEC) != 0 ||
            mprotect(p + 4 * PAGE, PAGE, PROT_READ) != 0)
            failed++;
    EXPECT_TRUE(failed == 0, "an mprotect call failed");
    char *q = map_file(SMALL, PROT_READ, MAP_PRIVATE);
    EXPECT_TRUE(q != NULL, "no file mapping could be made afterwards");
    int fd = open("/proc/self/maps", O_RDONLY);
    EXPECT_TRUE(fd >= 0, "no file could be opened afterwards");
    if (fd >= 0)
        close(fd);
    if (q)
        munmap(q, SMALL * PAGE);
    munmap(p, SMALL * PAGE);
}

/* A fork child gets the merged region and the charged page over the fork IPC,
 * so the charged page still stays apart when the child changes the whole range.
 */
static void test_merged_range_in_fork_child(void)
{
    TEST("a fork child can change a merged range");
    char *p = map_file(SMALL, PROT_READ, MAP_PRIVATE);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    EXPECT_TRUE(mprotect(p + 4 * PAGE, PAGE, PROT_READ | PROT_EXEC) == 0 &&
                    mprotect(p + 4 * PAGE, PAGE, PROT_READ) == 0,
                "mprotect");
    EXPECT_TRUE(charge(p + 12 * PAGE), "mprotect");
    int base = maps_lines();
    pid_t pid = fork();
    if (pid == 0) {
        int ok = maps_lines() == base &&
                 mprotect(p, SMALL * PAGE, PROT_READ | PROT_EXEC) == 0 &&
                 maps_lines() == base && munmap(p + 2 * PAGE, 8 * PAGE) == 0 &&
                 maps_lines() == base + 1 && munmap(p, SMALL * PAGE) == 0;
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "the child saw a wrong mapping");
    munmap(p, SMALL * PAGE);
}

static void test_toggle_merges_back(char *p)
{
    TEST("a page made executable and restored merges back");
    int base = maps_lines();
    EXPECT_TRUE(mprotect(p + 8 * PAGE, PAGE, PROT_READ | PROT_EXEC) == 0,
                "mprotect");
    EXPECT_TRUE(maps_lines() == base + 2, "the page did not split off");
    EXPECT_TRUE(mprotect(p + 8 * PAGE, PAGE, PROT_READ) == 0, "mprotect");
    EXPECT_TRUE(maps_lines() == base, "the pieces did not merge again");
}

/* The run is longer than the 4096 entries of the region table, so without the
 * merge the table fills and the next mmap fails.
 */
static void test_page_by_page(char *p)
{
    TEST("pages set one call each stay one mapping");
    int base = maps_lines();
    int failed = 0;
    for (int i = 16; i < 4400; i++)
        if (mprotect(p + (size_t) i * PAGE, PAGE, PROT_READ | PROT_EXEC) != 0)
            failed++;
    EXPECT_TRUE(failed == 0, "an mprotect call failed");
    /* The pages before the run, the run, the pages after it. */
    EXPECT_TRUE(maps_lines() == base + 2, "the run of pages is not one piece");
    void *q = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(q != MAP_FAILED, "no mapping could be made afterwards");
    if (q != MAP_FAILED)
        munmap(q, PAGE);
}

static void test_written_page_stays_apart(char *p)
{
    TEST("a private file page that was writable stays a piece of its own");
    int base = maps_lines();
    EXPECT_TRUE(charge(p + (size_t) (PAGES - 8) * PAGE), "mprotect");
    EXPECT_TRUE(maps_lines() == base + 2, "the page merged back");
}

/* The charge follows the page when mremap moves it away and back, as VM_ACCOUNT
 * stays on a moved VMA.
 */
static void test_moved_page_stays_apart(char *p)
{
    TEST("a charged page moved away and back stays apart");
    char *page = p + (size_t) (PAGES - 24) * PAGE;
    int base = maps_lines();
    EXPECT_TRUE(charge(page), "mprotect");
    EXPECT_TRUE(move_away_and_back(page), "mremap");
    EXPECT_TRUE(maps_lines() == base + 2, "the page merged back");
}

static void test_moved_page_merges(void)
{
    TEST("an uncharged page moved away and back merges");
    char *p = map_file(SMALL, PROT_READ, MAP_PRIVATE);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    int base = maps_lines();
    EXPECT_TRUE(move_away_and_back(p + 4 * PAGE), "mremap");
    EXPECT_TRUE(maps_lines() == base, "the page did not merge back");
    munmap(p, SMALL * PAGE);
}

/* A mapping made writable is charged whole from mmap on, so a page of it that
 * moves away and back carries the same charge as its neighbors.
 */
static void test_moved_page_of_charged_mapping_merges(void)
{
    TEST("a page of a mapping charged at mmap moved away and back merges");
    char *p = map_file(SMALL, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    EXPECT_TRUE(mprotect(p, SMALL * PAGE, PROT_READ) == 0, "mprotect");
    int base = maps_lines();
    EXPECT_TRUE(move_away_and_back(p + 4 * PAGE), "mremap");
    EXPECT_TRUE(maps_lines() == base, "the page did not merge back");
    munmap(p, SMALL * PAGE);
}

/* Linux charges a writable private file mapping at mmap, so making a page of it
 * writable again adds no charge and the page merges back.
 */
static void test_page_of_charged_mapping_merges(void)
{
    TEST("a page of a mapping charged at mmap made writable merges back");
    char *p = map_file(SMALL, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    EXPECT_TRUE(mprotect(p, SMALL * PAGE, PROT_READ) == 0, "mprotect");
    int base = maps_lines();
    EXPECT_TRUE(charge(p + 4 * PAGE), "mprotect");
    EXPECT_TRUE(maps_lines() == base, "the page did not merge back");
    munmap(p, SMALL * PAGE);
}

/* A MAP_SHARED page is never charged. The file offset is not a multiple of the
 * 16 KiB host page, so elfuse gives the mapping no host overlay. The merged
 * mapping writes back through one descriptor and offset, so the bytes on both
 * sides of each former boundary have to reach the file where they belong.
 */
static void test_shared_page_merges(void)
{
    TEST("a MAP_SHARED page that was writable merges back");
    int fd = -1;
    char *p = map_file_at(SMALL, PROT_READ, MAP_SHARED, PAGE, false, &fd);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    int base = maps_lines();
    EXPECT_TRUE(charge(p + 4 * PAGE), "mprotect");
    EXPECT_TRUE(maps_lines() == base, "the page did not merge back");

    TEST("the merged MAP_SHARED mapping writes back at the right offsets");
    static const size_t at[] = {4 * PAGE - 1, 4 * PAGE, 5 * PAGE - 1, 5 * PAGE};
    bool ok = mprotect(p, SMALL * PAGE, PROT_READ | PROT_WRITE) == 0;
    for (size_t i = 0; ok && i < sizeof(at) / sizeof(at[0]); i++)
        p[at[i]] = (char) ('a' + i);
    ok = ok && msync(p, SMALL * PAGE, MS_SYNC) == 0;
    for (size_t i = 0; ok && i < sizeof(at) / sizeof(at[0]); i++) {
        char c = 0;
        ok = pread(fd, &c, 1, (off_t) (PAGE + at[i])) == 1 &&
             c == (char) ('a' + i);
    }
    EXPECT_TRUE(ok, "a byte did not reach its file offset");
    munmap(p, SMALL * PAGE);
    close(fd);
}

/* A page of a MAP_SHARED mapping of a read-only descriptor gets that fact back
 * when it lands, so it merges with its neighbors.
 */
static void test_read_only_shared_moved_page_merges(void)
{
    TEST("a page of a read-only MAP_SHARED mapping moved away and back merges");
    char *p = map_file_at(SMALL, PROT_READ, MAP_SHARED, PAGE, true, NULL);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    int base = maps_lines();
    EXPECT_TRUE(move_away_and_back(p + 4 * PAGE), "mremap");
    EXPECT_TRUE(maps_lines() == base, "the page did not merge back");
    munmap(p, SMALL * PAGE);
}

/* Whether the VmFlags line of the smaps entry that starts at @p lists nr. */
static bool smaps_shows_noreserve(const char *p)
{
    FILE *f = fopen("/proc/self/smaps", "r");
    char line[512], head[32];
    bool in_entry = false, found = false;
    snprintf(head, sizeof(head), "%lx-", (unsigned long) p);
    while (f && !found && fgets(line, sizeof(line), f)) {
        if (!strncmp(line, head, strlen(head)))
            in_entry = true;
        else if (in_entry && !strncmp(line, "VmFlags:", 8)) {
            found = strstr(line, " nr") != NULL;
            in_entry = false;
        }
    }
    if (f)
        fclose(f);
    return found;
}

static void test_noreserve_file_mapping(void)
{
    TEST("a MAP_NORESERVE file mapping shows nr in smaps");
    char *p = map_file(SMALL, PROT_READ, MAP_PRIVATE | MAP_NORESERVE);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    EXPECT_TRUE(smaps_shows_noreserve(p), "smaps does not show nr");
    munmap(p, SMALL * PAGE);
}

static void test_noreserve_page_merges(void)
{
    TEST("a MAP_NORESERVE page that was writable merges back");
    char *p = map_file(SMALL, PROT_READ, MAP_PRIVATE | MAP_NORESERVE);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    int base = maps_lines();
    EXPECT_TRUE(charge(p + 4 * PAGE), "mprotect");
    EXPECT_TRUE(maps_lines() == base, "the page did not merge back");
    munmap(p, SMALL * PAGE);
}

/* A charged page and its uncharged neighbors are separate mappings, and mremap
 * refuses a range that spans more than one.
 */
static void test_mremap_across_charge_fails(void)
{
    TEST("mremap across a charged page fails with EFAULT");
    char *p = map_file(SMALL, PROT_READ, MAP_PRIVATE);
    EXPECT_TRUE(p != NULL, "mmap");
    if (!p)
        return;
    EXPECT_TRUE(charge(p + 4 * PAGE), "mprotect");
    errno = 0;
    void *q = mremap(p + 3 * PAGE, 3 * PAGE, 6 * PAGE, MREMAP_MAYMOVE);
    EXPECT_TRUE(q == MAP_FAILED && errno == EFAULT, "mremap did not fail");
    if (q != MAP_FAILED)
        munmap(q, 6 * PAGE);
    munmap(p, SMALL * PAGE);
}

/* A shrink or a same-size mremap copies nothing, and a shrink that moves drops
 * its tail first, so Linux accepts each across a charged page that is not in
 * the part kept.
 */
static void test_mremap_shrink_across_charge(void)
{
    TEST("mremap that shrinks across a charged page succeeds");
    char *p = map_file(SMALL, PROT_READ, MAP_PRIVATE);
    char *spot =
        mmap(NULL, SMALL * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(p != NULL && spot != MAP_FAILED, "mmap");
    if (!p || spot == MAP_FAILED) {
        if (p)
            munmap(p, SMALL * PAGE);
        if (spot != MAP_FAILED)
            munmap(spot, SMALL * PAGE);
        return;
    }
    EXPECT_TRUE(charge(p + 4 * PAGE), "mprotect");
    EXPECT_TRUE(mremap(p, SMALL * PAGE, SMALL * PAGE, 0) == p,
                "same-size mremap failed");
    EXPECT_TRUE(mremap(p, SMALL * PAGE, 2 * PAGE, 0) == p,
                "shrinking mremap failed");
    munmap(p, SMALL * PAGE);

    p = map_file(SMALL, PROT_READ, MAP_PRIVATE);
    EXPECT_TRUE(p != NULL && charge(p + 4 * PAGE), "mmap and mprotect");
    EXPECT_TRUE(p && mremap(p, SMALL * PAGE, 2 * PAGE,
                            MREMAP_MAYMOVE | MREMAP_FIXED, spot) == spot,
                "MREMAP_FIXED shrink failed");
    if (p)
        munmap(p, SMALL * PAGE);
    munmap(spot, SMALL * PAGE);
}

/* fork gives an anonymous MAP_SHARED mapping a host file of its own. Pieces
 * split after that hold a descriptor each, and mremap still takes them as one.
 */
static void test_mremap_of_shared_anonymous_after_fork(void)
{
    TEST("mremap of a MAP_SHARED anonymous mapping split after fork");
    char *p = mmap(NULL, SMALL * PAGE, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char *spot =
        mmap(NULL, SMALL * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(p != MAP_FAILED && spot != MAP_FAILED, "mmap");
    if (p == MAP_FAILED || spot == MAP_FAILED) {
        if (p != MAP_FAILED)
            munmap(p, SMALL * PAGE);
        if (spot != MAP_FAILED)
            munmap(spot, SMALL * PAGE);
        return;
    }
    p[0] = 1;
    pid_t pid = fork();
    if (pid == 0)
        _exit(0);
    EXPECT_TRUE(pid > 0 && waitpid(pid, NULL, 0) == pid, "fork");
    EXPECT_TRUE(mprotect(p + 4 * PAGE, PAGE, PROT_READ) == 0 &&
                    mprotect(p + 4 * PAGE, PAGE, PROT_READ | PROT_WRITE) == 0,
                "mprotect");
    void *q = mremap(p, SMALL * PAGE, SMALL * PAGE,
                     MREMAP_MAYMOVE | MREMAP_FIXED, spot);
    EXPECT_TRUE(q == spot && spot[0] == 1, "mremap failed");
    if (q == MAP_FAILED)
        munmap(p, SMALL * PAGE);
    munmap(spot, SMALL * PAGE);
}

/* Pieces of the file fork gave an anonymous MAP_SHARED mapping stay apart where
 * their offsets do not run on, as on Linux, even when mremap puts them side by
 * side.
 */
static void test_shared_anonymous_pieces_keep_offsets(void)
{
    TEST("moved MAP_SHARED anonymous pieces keep their offsets");
    char *p = mmap(NULL, SMALL * PAGE, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char *spot =
        mmap(NULL, 2 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(p != MAP_FAILED && spot != MAP_FAILED, "mmap");
    if (p == MAP_FAILED || spot == MAP_FAILED) {
        if (p != MAP_FAILED)
            munmap(p, SMALL * PAGE);
        if (spot != MAP_FAILED)
            munmap(spot, 2 * PAGE);
        return;
    }
    p[0] = 'a';
    p[5 * PAGE] = 'f';
    pid_t pid = fork();
    if (pid == 0)
        _exit(0);
    EXPECT_TRUE(pid > 0 && waitpid(pid, NULL, 0) == pid, "fork");
    EXPECT_TRUE(
        mremap(p, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, spot) == spot &&
            mremap(p + 5 * PAGE, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED,
                   spot + PAGE) == spot + PAGE,
        "mremap failed");
    EXPECT_TRUE(spot[0] == 'a' && spot[PAGE] == 'f', "the moved bytes changed");
    EXPECT_TRUE(maps_lines_in(spot, spot + 2 * PAGE) == 2,
                "pieces at file offsets 0 and 5 merged");
    munmap(p, SMALL * PAGE);
    munmap(spot, 2 * PAGE);
}

/* mremap that grows an opened PROT_NONE range in place keeps it one piece with
 * the opened part before it, as Linux keeps one VMA.
 */
static void test_grown_reservation_merges(void)
{
    TEST("an opened PROT_NONE range grown in place stays one piece");
    char *r =
        mmap(NULL, 32 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(r != MAP_FAILED, "mmap");
    if (r == MAP_FAILED)
        return;
    munmap(r + 12 * PAGE, 20 * PAGE);
    EXPECT_TRUE(mprotect(r, 12 * PAGE, PROT_READ | PROT_WRITE) == 0 &&
                    mprotect(r, 12 * PAGE, PROT_NONE) == 0,
                "mprotect");
    EXPECT_TRUE(mremap(r + 4 * PAGE, 8 * PAGE, 16 * PAGE, 0) == r + 4 * PAGE,
                "mremap failed");
    EXPECT_TRUE(maps_lines_in(r, r + 12 * PAGE) == 1,
                "the grown part did not merge back");
    munmap(r, 20 * PAGE);
}

int main(void)
{
    printf("test-mprotect-merge: file mappings after mprotect\n");
    char *p = map_file(PAGES, PROT_READ, MAP_PRIVATE);
    if (!p) {
        printf("FAIL: could not map a temporary file\n");
        return 1;
    }
    test_toggle_merges_back(p);
    test_page_by_page(p);
    test_written_page_stays_apart(p);
    test_moved_page_stays_apart(p);
    test_moved_page_merges();
    test_moved_page_of_charged_mapping_merges();
    test_page_of_charged_mapping_merges();
    test_shared_page_merges();
    test_read_only_shared_moved_page_merges();
    test_noreserve_file_mapping();
    test_noreserve_page_merges();
    test_mremap_across_charge_fails();
    test_mremap_shrink_across_charge();
    test_mremap_of_shared_anonymous_after_fork();
    test_shared_anonymous_pieces_keep_offsets();
    test_grown_reservation_merges();
    test_toggles_keep_descriptors();
    test_merged_range_in_fork_child();
    SUMMARY("test-mprotect-merge");
    return fails ? 1 : 0;
}
