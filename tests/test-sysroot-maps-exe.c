/*
 * /proc/self/maps and /proc/self/exe name the image by its guest path
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The image line of /proc/self/maps and /proc/self/exe name the file the
 * program's path resolves to, as a guest path, as Linux does inside a chroot: a
 * program started through a symlink reports the link's target, never a host
 * path under --sysroot. AT_EXECFN and the process name in /proc/self/stat
 * follow the path the program was started by, /proc/self/exe included. An image
 * in /dev/shm keeps its /dev/shm path, and one outside the sysroot reached
 * through /proc/self/fd/N keeps that name; opening /proc/self/exe still opens
 * the image after fd N is reused.
 *
 * Usage: test-sysroot-maps-exe WANT [VIA [VIA2]]
 *   WANT is the guest path the image resolves to. With VIA, the checks run,
 *   then the program execs itself through VIA, with an argv[0] of its own and
 *   VIA2 as the next VIA, and runs them again there. A VIA under /dev/shm is
 *   first made a copy of the program; a VIA under /proc/self/fd names a file
 *   outside the sysroot. Neither has a guest path of its own, so the image
 *   keeps the name VIA. A VIA that is a #! script naming this program with
 *   WANT as its argument runs the checks under the script: the image is this
 *   program, AT_EXECFN and the process name are the script's.
 *
 *   An exec passes the path it used in MAPS_EXE_STARTED, since argv[0] is not
 *   that path, and an exec through /proc/self/exe passes the image's dev:ino in
 *   MAPS_EXE_ID, since WANT may by then name another file.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

/* Copy the path field of the maps line that covers addr into out. */
static int maps_path_of(uintptr_t addr, char *out, size_t outsz)
{
    char line[4096];
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return -1;
    int found = -1;
    while (fgets(line, sizeof(line), f)) {
        unsigned long lo, hi;
        if (sscanf(line, "%lx-%lx", &lo, &hi) != 2 || addr < lo || addr >= hi)
            continue;
        char *path = strchr(line, '/');
        if (path) {
            path[strcspn(path, "\n")] = '\0';
            snprintf(out, outsz, "%s", path);
            found = 0;
        }
        break;
    }
    fclose(f);
    return found;
}

/* Return the first path in maps that the guest cannot stat, or NULL. A host
 * path is one: it does not exist inside the sysroot.
 */
static const char *maps_foreign_path(char *buf, size_t bufsz)
{
    char line[4096];
    struct stat st;
    const char *bad = NULL;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return "(cannot open /proc/self/maps)";
    while (!bad && fgets(line, sizeof(line), f)) {
        char *path = strchr(line, '/');
        if (!path)
            continue;
        path[strcspn(path, "\n")] = '\0';
        if (stat(path, &st) < 0) {
            snprintf(buf, bufsz, "%s", path);
            bad = buf;
        }
    }
    fclose(f);
    return bad;
}

static int copy_self(const char *dst)
{
    char buf[65536];
    ssize_t n = 0;
    int in = open("/proc/self/exe", O_RDONLY);
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0755);
    while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof(buf))) > 0)
        if (write(out, buf, n) != n) {
            n = -1;
            break;
        }
    if (in >= 0)
        close(in);
    if (out >= 0)
        close(out);
    return (in < 0 || out < 0 || n < 0) ? -1 : 0;
}

/* Copy the process name, the second field of /proc/self/stat, into out. */
static int comm_of_self(char *out, size_t outsz)
{
    char buf[1024];
    int fd = open("/proc/self/stat", O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : -1;
    if (fd >= 0)
        close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    char *l = strchr(buf, '('), *r = strrchr(buf, ')');
    if (!l || !r || r < l)
        return -1;
    *r = '\0';
    snprintf(out, outsz, "%s", l + 1);
    return 0;
}

/* Copy the process name in the Name: line of /proc/self/status into out. */
static int status_name_of_self(char *out, size_t outsz)
{
    char line[256];
    int found = -1;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f)
        return -1;
    while (found < 0 && fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Name:\t", 6))
            continue;
        line[strcspn(line, "\n")] = '\0';
        snprintf(out, outsz, "%s", line + 6);
        found = 0;
    }
    fclose(f);
    return found;
}

static int is_script(const char *path)
{
    char magic[2];
    int fd = open(path, O_RDONLY);
    int ok = fd >= 0 && read(fd, magic, 2) == 2 && magic[0] == '#' &&
             magic[1] == '!';
    if (fd >= 0)
        close(fd);
    return ok;
}

static int same_file(const char *path, const struct stat *want_st)
{
    struct stat st;
    int fd = open(path, O_RDONLY);
    int ok = fd >= 0 && fstat(fd, &st) == 0 && st.st_ino == want_st->st_ino &&
             st.st_dev == want_st->st_dev;
    if (fd >= 0)
        close(fd);
    return ok;
}

static int in_dev_shm(const char *path)
{
    return !strncmp(path, "/dev/shm/", 9);
}

static int keeps_its_name(const char *path)
{
    return in_dev_shm(path) || !strncmp(path, "/proc/self/fd/", 14);
}

int main(int argc, char **argv)
{
    char exe[4096], mapped[4096], bad[4096], comm[64], name[64];
    struct stat want_st;

    if (argc < 2) {
        fprintf(stderr, "usage: %s WANT [VIA [VIA2]]\n", argv[0]);
        return 2;
    }
    const char *want = argv[1];
    /* Started through a #! script: argv is the program, WANT, the script. */
    int by_script = argc >= 3 && is_script(argv[2]);
    const char *started = getenv("MAPS_EXE_STARTED");
    if (by_script)
        started = argv[2];
    else if (!started)
        started = argv[0];

    printf("test-sysroot-maps-exe: started as %s\n", started);

    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    exe[n > 0 ? n : 0] = '\0';

    TEST("/proc/self/exe is the resolved guest path");
    if (n <= 0 || strcmp(exe, want))
        printf("(exe: %s, want: %s) ", exe, want);
    EXPECT_TRUE(n > 0 && !strcmp(exe, want), "unexpected /proc/self/exe");

    TEST("maps names the image by that path");
    if (maps_path_of((uintptr_t) &main, mapped, sizeof(mapped)) < 0) {
        FAIL("no named maps line covers main");
    } else {
        if (strcmp(mapped, want))
            printf("(maps: %s, want: %s) ", mapped, want);
        EXPECT_TRUE(!strcmp(mapped, want), "maps names another path");
    }

    TEST("every path in maps exists in the guest");
    const char *foreign = maps_foreign_path(bad, sizeof(bad));
    if (foreign)
        printf("(%s) ", foreign);
    EXPECT_TRUE(!foreign, "maps names a path the guest cannot see");

    TEST("opening /proc/self/exe opens that file");
    const char *id = getenv("MAPS_EXE_ID");
    unsigned long long dev, ino;
    int have_want;
    if (id && sscanf(id, "%llu:%llu", &dev, &ino) == 2) {
        memset(&want_st, 0, sizeof(want_st));
        want_st.st_dev = (dev_t) dev;
        want_st.st_ino = (ino_t) ino;
        have_want = 1;
    } else {
        have_want = stat(want, &want_st) == 0;
    }
    EXPECT_TRUE(have_want && same_file("/proc/self/exe", &want_st),
                "/proc/self/exe opens another file");

    if (have_want && !strncmp(want, "/proc/self/fd/", 14)) {
        TEST("it still opens that file after the fd is reused");
        int nul = open("/dev/null", O_RDONLY);
        int reused = nul >= 0 && dup2(nul, atoi(want + 14)) >= 0;
        if (nul >= 0)
            close(nul);
        EXPECT_TRUE(reused && same_file("/proc/self/exe", &want_st),
                    "/proc/self/exe follows the reused fd");
    }

    TEST("AT_EXECFN is the path the program was started by");
    const char *execfn = (const char *) getauxval(AT_EXECFN);
    if (!execfn || strcmp(execfn, started))
        printf("(AT_EXECFN: %s) ", execfn ? execfn : "(none)");
    EXPECT_TRUE(execfn && !strcmp(execfn, started), "AT_EXECFN differs");

    TEST("the process name is the last component of that path");
    const char *slash = strrchr(started, '/');
    const char *base = slash ? slash + 1 : started;
    int got = comm_of_self(comm, sizeof(comm)) == 0;
    if (!got || strncmp(comm, base, 15))
        printf("(comm: %s, want: %.15s) ", got ? comm : "(none)", base);
    EXPECT_TRUE(got && !strncmp(comm, base, 15), "comm differs");

    TEST("the Name: line of status is the same name");
    got = got && status_name_of_self(name, sizeof(name)) == 0;
    if (got && strcmp(name, comm))
        printf("(Name: %s, comm: %s) ", name, comm);
    EXPECT_TRUE(got && !strcmp(name, comm), "Name: differs");

    TEST("a forked child keeps the name and the file");
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        char child_comm[64], child_exe[4096], child_mapped[4096];
        ssize_t m =
            readlink("/proc/self/exe", child_exe, sizeof(child_exe) - 1);
        child_exe[m > 0 ? m : 0] = '\0';
        _exit(comm_of_self(child_comm, sizeof(child_comm)) == 0 &&
                      !strncmp(child_comm, base, 15) && m > 0 &&
                      !strcmp(child_exe, want) &&
                      maps_path_of((uintptr_t) &main, child_mapped,
                                   sizeof(child_mapped)) == 0 &&
                      !strcmp(child_mapped, want) && have_want &&
                      same_file("/proc/self/exe", &want_st)
                  ? 0
                  : 1);
    }
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "the child sees another name or file");

    if (in_dev_shm(want))
        unlink(want);

    SUMMARY("test-sysroot-maps-exe");

    /* A script run stops after one exec: its argv carries the script after
     * WANT, which would read as another VIA.
     */
    if (fails || argc < 3 || (by_script && argc != 3))
        return fails ? 1 : 0;

    const char *via = argv[2];
    if (in_dev_shm(via) && copy_self(via) < 0) {
        perror(via);
        return 1;
    }
    char idbuf[64];
    if (!strcmp(via, "/proc/self/exe") && have_want) {
        snprintf(idbuf, sizeof(idbuf), "%llu:%llu",
                 (unsigned long long) want_st.st_dev,
                 (unsigned long long) want_st.st_ino);
        setenv("MAPS_EXE_ID", idbuf, 1);
    } else {
        unsetenv("MAPS_EXE_ID");
    }
    setenv("MAPS_EXE_STARTED", via, 1);
    fflush(stdout);
    char *next[] = {"renamed-argv0",
                    (char *) (keeps_its_name(via) ? via : want),
                    argc > 3 ? argv[3] : NULL, NULL};
    execv(via, next);
    perror("execv");
    return 1;
}
