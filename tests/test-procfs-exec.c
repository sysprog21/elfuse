/*
 * /proc/self/{auxv,environ} exec refresh regression test
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Verifies that:
 *   1. /proc/self/auxv contains AT_EXECFN, AT_RANDOM, AT_HWCAP and AT_HWCAP2
 *   2. /proc/self/auxv matches getauxval() after execve()
 *   3. /proc/self/environ reflects the replacement image after execve()
 *   4. AArch64 AFP agrees across AT_HWCAP2, MMFR1 and /proc/cpuinfo
 *   5. AArch64 exec clears FPCR and FPSR
 *
 * On AArch64, --require-afp and --hide-afp also check the expected state.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/auxv.h>

#include "test-harness.h"
#include "test-util.h"

int passes = 0, fails = 0;

#define AT_NULL 0
#define AT_HWCAP 16
#define AT_RANDOM 25
#define AT_EXECFN 31

static bool read_proc_auxv(uint64_t *buf, size_t words, ssize_t *nbytes_out)
{
    ssize_t n = raw_read_file_nul("/proc/self/auxv", (char *) buf,
                                  words * sizeof(*buf));
    if (n < 0 || (n & 7) != 0)
        return false;
    *nbytes_out = n;
    return true;
}

static bool find_auxv_word(const uint64_t *buf,
                           size_t nwords,
                           uint64_t key,
                           uint64_t *value_out)
{
    for (size_t i = 0; i + 1 < nwords; i += 2) {
        if (buf[i] == key) {
            if (value_out)
                *value_out = buf[i + 1];
            return true;
        }
        if (buf[i] == AT_NULL)
            break;
    }
    return false;
}

#ifdef __aarch64__
static bool cpuinfo_matches_afp(bool expected)
{
    FILE *fp = fopen("/proc/cpuinfo", "r");
    if (!fp)
        return false;

    bool seen = false;
    char line[4096];
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Features", 8))
            continue;
        seen = true;
        bool found = false;
        for (char *word = strtok(line, " \t:\n"); word;
             word = strtok(NULL, " \t:\n")) {
            if (!strcmp(word, "afp"))
                found = true;
        }
        if (found != expected) {
            fclose(fp);
            return false;
        }
    }
    bool ok = seen && !ferror(fp);
    fclose(fp);
    return ok;
}
#endif

static void run_checks(bool require_afp, bool hide_afp)
{
    uint64_t auxv[128];
    ssize_t nbytes;
    char buf[4096];
    const char expect_env[] = "ELFUSE_PROCFS_AFTER=1";
    uint64_t proc_execfn = 0, proc_random = 0, proc_hwcap = 0, proc_hwcap2 = 0;

    TEST("procfs exec: /proc/self/auxv readable");
    if (!read_proc_auxv(auxv, 128, &nbytes)) {
        FAIL("could not read auxv");
        return;
    }
    PASS();

    TEST("procfs exec: auxv contains AT_EXECFN");
    EXPECT_TRUE(
        find_auxv_word(auxv, (size_t) nbytes / 8, AT_EXECFN, &proc_execfn),
        "AT_EXECFN missing");

    TEST("procfs exec: auxv contains AT_RANDOM");
    EXPECT_TRUE(
        find_auxv_word(auxv, (size_t) nbytes / 8, AT_RANDOM, &proc_random),
        "AT_RANDOM missing");

    TEST("procfs exec: auxv contains AT_HWCAP");
    EXPECT_TRUE(
        find_auxv_word(auxv, (size_t) nbytes / 8, AT_HWCAP, &proc_hwcap),
        "AT_HWCAP missing");

    TEST("procfs exec: auxv contains AT_HWCAP2");
    EXPECT_TRUE(
        find_auxv_word(auxv, (size_t) nbytes / 8, AT_HWCAP2, &proc_hwcap2),
        "AT_HWCAP2 missing");

    TEST("procfs exec: auxv matches getauxval after exec");
    EXPECT_TRUE(proc_execfn == getauxval(AT_EXECFN) &&
                    proc_random == getauxval(AT_RANDOM) &&
                    proc_hwcap == getauxval(AT_HWCAP) &&
                    proc_hwcap2 == getauxval(AT_HWCAP2),
                "procfs auxv differs from live auxv");

#ifdef __aarch64__
    uint64_t fpcr, fpsr;
    __asm__ volatile("mrs %0, fpcr\n\tmrs %1, fpsr" : "=r"(fpcr), "=r"(fpsr));
    TEST("procfs exec: FPCR and FPSR reset");
    EXPECT_TRUE(fpcr == 0 && fpsr == 0, "FPCR or FPSR survived exec");

    bool afp = (getauxval(AT_HWCAP2) & (1UL << 20)) != 0;
    TEST("procfs exec: /proc/cpuinfo AFP matches AT_HWCAP2");
    EXPECT_TRUE(cpuinfo_matches_afp(afp), "CPU features disagree with auxv");

    if (afp) {
        TEST("procfs exec: FPCR.AH is writable");
        uint64_t readback;
        __asm__ volatile("msr fpcr, %1\n\tmrs %0, fpcr\n\tmsr fpcr, %2"
                         : "=&r"(readback)
                         : "r"(fpcr | 2UL), "r"(fpcr));
        EXPECT_TRUE(readback == (fpcr | 2UL), "FPCR.AH write failed");
    }
    TEST("procfs exec: AFP agrees with AT_HWCAP2");
    if (!(getauxval(AT_HWCAP) & (1UL << 11))) { /* HWCAP_CPUID */
        FAIL("HWCAP_CPUID missing");
    } else if (require_afp && !afp) {
        FAIL("expected AFP in the guest");
    } else if (hide_afp && afp) {
        FAIL("expected AFP to be hidden");
    } else {
        uint64_t mmfr1;
        __asm__ volatile("mrs %0, id_aa64mmfr1_el1" : "=r"(mmfr1));
        bool mmfr1_afp = ((mmfr1 >> 44) & 0xf) >= 1;
        EXPECT_TRUE(mmfr1_afp == afp, "AFP feature views differ");
    }
#else
    if (require_afp || hide_afp) {
        TEST("procfs exec: AFP is present");
        FAIL("AFP requires an AArch64 guest");
    }
#endif

    TEST("procfs exec: /proc/self/environ refreshed");
    {
        ssize_t n = raw_read_file_nul("/proc/self/environ", buf, sizeof(buf));
        bool found = false;
        if (n < 0) {
            FAIL("could not read environ");
        } else {
            for (ssize_t i = 0; i + (ssize_t) sizeof(expect_env) <= n; i++) {
                if (!memcmp(buf + i, expect_env, sizeof(expect_env) - 1)) {
                    found = true;
                    break;
                }
            }
            EXPECT_TRUE(found, "replacement environ missing");
        }
    }
}

int main(int argc, char **argv)
{
    bool require_afp = argc > 1 && !strcmp(argv[argc - 1], "--require-afp");
    bool hide_afp = argc > 1 && !strcmp(argv[argc - 1], "--hide-afp");
    char *option = require_afp || hide_afp ? argv[--argc] : NULL;
    if (argc == 2 && !strcmp(argv[1], "--check")) {
        run_checks(require_afp, hide_afp);
        SUMMARY("test-procfs-exec");
        return fails > 0 ? 1 : 0;
    }

    if (argc != 1) {
        fprintf(stderr, "usage: %s [--check] [--require-afp|--hide-afp]\n",
                argv[0]);
        return 2;
    }

    char self[512];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n < 0) {
        perror("readlink /proc/self/exe");
        return 1;
    }
    self[n] = '\0';

    char *child_argv[] = {self, "--check", option, NULL};
    char *child_envp[] = {"ELFUSE_PROCFS_AFTER=1", NULL};

#ifdef __aarch64__
    /* Exercise the advertised control bit and leave a non-default rounding mode
     * and sticky exceptions for exec to clear even without AFP.
     */
    uint64_t mode = 1UL << 22;
    if (getauxval(AT_HWCAP2) & (1UL << 20))
        mode |= 1UL << 1;                             /* FPCR.AH */
    uint64_t flags = (1UL << 27) | (1UL << 7) | 0x1f; /* QC, IDC, IXC..IOC */
    __asm__ volatile("msr fpcr, %0\n\tmsr fpsr, %1" : : "r"(mode), "r"(flags));
#endif
    execve(self, child_argv, child_envp);
    perror("execve");
    return 1;
}
