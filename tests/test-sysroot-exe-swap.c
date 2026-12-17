/*
 * /proc/self/exe stays the running image after its path is replaced
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Linux keeps the file it executed open, so /proc/self/exe is that file
 * whatever its path leads to later. The program renames its own file away, puts
 * a symlink to TARGET at the old path, and checks that opening /proc/self/exe
 * still gives the file it was started from, in a fork child too. It then runs
 * itself through /proc/self/exe, removes the file's last name there, and does
 * the same once more. With the last name gone, a descriptor of the image is a
 * copy; it is kept across an exec of /bin/other, a second program, which checks
 * that it still names the first.
 *
 * Usage: test-sysroot-exe-swap TARGET
 *   TARGET is what the symlink points to: a runnable file of another size,
 *   outside the sysroot. The exec'd runs get the step and the size of the
 *   original file as two more arguments; /bin/other gets "inherited" and the
 *   descriptor.
 *
 *        test-sysroot-exe-swap TARGET copy-fault 0
 *   under ELFUSE_IMAGE_COPY_FAULT=copy: removes its own file and checks that
 *   an open of /proc/self/exe fails with ENOSPC, in a fork child too.
 *
 *        test-sysroot-exe-swap PROGRAM novol 0
 *   under ELFUSE_IMAGE_COPY_FAULT=novol, as on a volume without inode paths:
 *   /proc/self/exe opens PROGRAM itself, by name, in a fork child too; once
 *   PROGRAM names another file, it opens a copy of the program.
 *
 *        test-sysroot-exe-swap PROGRAM fd-fault 0
 *   under ELFUSE_IMAGE_FD_FAULT: no descriptor of the image is held, so
 *   /proc/self/exe opens and runs PROGRAM, the guest path it was started by,
 *   by name; checked in a fork child, a grandchild and an exec too. Once
 *   PROGRAM is a FIFO, the open fails at once rather than waiting for a writer.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

static long long exe_size(void)
{
    struct stat st;
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0)
        return -1;
    int rc = fstat(fd, &st);
    close(fd);
    return rc < 0 ? -1 : (long long) st.st_size;
}

/* Two opens at once, each read from its start: they share no file offset. */
static int opens_read_elf(void)
{
    char a[4] = "", b[4] = "";
    int x = open("/proc/self/exe", O_RDONLY);
    int y = open("/proc/self/exe", O_RDONLY);
    int ok = x >= 0 && y >= 0 && read(x, a, 4) == 4 && read(y, b, 4) == 4 &&
             !memcmp(a, "\177ELF", 4) && !memcmp(b, "\177ELF", 4);
    if (x >= 0)
        close(x);
    if (y >= 0)
        close(y);
    return ok;
}

static int write_is_refused(void)
{
    int fd = open("/proc/self/exe", O_RDONLY);
    errno = 0;
    int ok = fd >= 0 && write(fd, "x", 1) < 0 && errno == EBADF;
    if (fd >= 0)
        close(fd);
    return ok;
}

/* The descriptor reads back as the program, by the name it had or has now;
 * Linux adds " (deleted)" once the last one is gone.
 */
static int fd_names_program(int fd)
{
    char link[64], got[4200], name[4200];
    const char *moved = getenv("EXE_MOVED");
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, got, sizeof(got) - 1);
    if (n <= 0 || !moved)
        return 0;
    got[n] = '\0';
    char *gone = strstr(got, " (deleted)");
    if (gone)
        *gone = '\0';
    snprintf(name, sizeof(name), "%s", moved);
    int ok = !strcmp(got, name);
    name[strlen(name) - strlen(".moved")] = '\0';
    ok = ok || !strcmp(got, name);
    if (!ok)
        printf("(%s) ", got);
    return ok;
}

/* A file of the program's own, named like the copy elfuse makes of an image
 * that has no inode path, reads back as itself once unlinked.
 */
static int lookalike_names_itself(void)
{
    static const char name[] = "/bin/elfuse-exe-lookalike";
    char link[64], got[4200];
    int fd = open(name, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || unlink(name) < 0)
        return 0;
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, got, sizeof(got) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    got[n] = '\0';
    int ok = strstr(got, name) != NULL;
    if (!ok)
        printf("(%s) ", got);
    return ok;
}

/* Keep a copy of the image open across an exec of another program, which checks
 * that it names this one.
 */
static int copy_survives_exec(const char *target)
{
    char fdarg[16];
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0)
        return 0;
    snprintf(fdarg, sizeof(fdarg), "%d", fd);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        execl("/bin/other", "other", target, "inherited", fdarg, (char *) NULL);
        _exit(127);
    }
    close(fd);
    int status = 0;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

/* The open fails the way the copy did. */
static int open_fails_nospc(void)
{
    errno = 0;
    int fd = open("/proc/self/exe", O_RDONLY);
    int ok = fd < 0 && errno == ENOSPC;
    if (fd >= 0)
        close(fd);
    return ok;
}

/* /proc/self/exe opens the file at @program, and a fork child and its own child
 * do too.
 */
static int opens_by_name(const char *program, int generations)
{
    struct stat want, got;
    int fd = open("/proc/self/exe", O_RDONLY);
    int ok = fd >= 0 && stat(program, &want) == 0 && fstat(fd, &got) == 0 &&
             got.st_ino == want.st_ino && got.st_size == want.st_size;
    if (fd >= 0)
        close(fd);
    if (!ok || generations == 0)
        return ok;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0)
        _exit(opens_by_name(program, generations - 1) ? 0 : 1);
    int status = 0;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

/* With PROGRAM's name pointing at a FIFO, the open by name fails with ENOENT at
 * once. A writer opens the FIFO a second later, so an open that waits on it
 * returns the FIFO and fails the check instead of hanging the lane.
 */
static int fifo_at_name_fails(const char *program)
{
    char moved[4200];
    snprintf(moved, sizeof(moved), "%s.moved", program);
    if (rename(program, moved) < 0 || mkfifo(program, 0600) < 0)
        return 0;
    fflush(stdout);
    pid_t writer = fork();
    if (writer == 0) {
        sleep(1);
        for (int i = 0; i < 50; i++) {
            if (open(program, O_WRONLY | O_NONBLOCK) >= 0)
                _exit(0);
            usleep(100000);
        }
        _exit(1);
    }
    errno = 0;
    int fd = open("/proc/self/exe", O_RDONLY);
    int ok = fd < 0 && errno == ENOENT;
    if (fd >= 0)
        close(fd);
    if (writer > 0) {
        kill(writer, SIGKILL);
        waitpid(writer, NULL, 0);
    }
    return ok;
}

static void check_image(long long want)
{
    TEST("/proc/self/exe opens the running image");
    long long got = exe_size();
    if (got != want)
        printf("(size %lld, want %lld) ", got, want);
    EXPECT_TRUE(got == want, "another file, or none");

    TEST("under a umask that leaves the owner nothing, too");
    mode_t mask = umask(0777);
    got = exe_size();
    umask(mask);
    EXPECT_TRUE(got == want, "the open failed");

    TEST("each open reads it from the start");
    EXPECT_TRUE(opens_read_elf(), "no ELF header");

    TEST("a read-only open cannot write");
    EXPECT_TRUE(write_is_refused(), "write did not fail with EBADF");

    TEST("the descriptor reads back as the program");
    int fd = open("/proc/self/exe", O_RDONLY);
    EXPECT_TRUE(fd >= 0 && fd_names_program(fd), "it names another file");

    TEST("a file named like the copy reads back as itself");
    EXPECT_TRUE(lookalike_names_itself(), "it names another file");

    TEST("a fork child opens it, and names the inherited descriptor");
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0)
        _exit(exe_size() == want && opens_read_elf() && fd_names_program(fd)
                  ? 0
                  : 1);
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "the child opens or names another file");
    if (fd >= 0)
        close(fd);
}

int main(int argc, char **argv)
{
    char self[4096], moved[4200], size[32];

    if (argc == 4 && !strcmp(argv[2], "inherited")) {
        printf("test-sysroot-exe-swap: inherited\n");
        TEST("a copy kept across an exec names the program that opened it");
        EXPECT_TRUE(fd_names_program(atoi(argv[3])), "it names another file");
        SUMMARY("test-sysroot-exe-swap");
        return fails ? 1 : 0;
    }
    if (argc == 4 && !strcmp(argv[2], "copy-fault")) {
        printf("test-sysroot-exe-swap: copy-fault\n");
        ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
        self[n > 0 ? n : 0] = '\0';
        TEST("remove the program's last name");
        EXPECT_TRUE(n > 0 && unlink(self) == 0, "unlink failed");
        TEST("a failed copy fails the open with ENOSPC");
        EXPECT_TRUE(open_fails_nospc(), "the open did not fail with ENOSPC");
        TEST("in a fork child too");
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0)
            _exit(open_fails_nospc() ? 0 : 1);
        int status = 0;
        EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                        WIFEXITED(status) && WEXITSTATUS(status) == 0,
                    "the child's open did not fail with ENOSPC");
        SUMMARY("test-sysroot-exe-swap");
        return fails ? 1 : 0;
    }
    if (argc == 4 && !strcmp(argv[2], "novol")) {
        printf("test-sysroot-exe-swap: novol\n");
        TEST("without inode paths, /proc/self/exe opens the program itself");
        EXPECT_TRUE(opens_by_name(argv[1], 1), "another file, or a copy");
        TEST("a name pointed at another file gives a copy of the program");
        long long want_size = exe_size();
        snprintf(moved, sizeof(moved), "%s.moved", argv[1]);
        int fd = -1;
        int ok =
            want_size > 0 && rename(argv[1], moved) == 0 &&
            (fd = open(argv[1], O_CREAT | O_WRONLY | O_TRUNC, 0755)) >= 0 &&
            write(fd, "x", 1) == 1;
        if (fd >= 0)
            close(fd);
        long long got = exe_size();
        if (got != want_size)
            printf("(size %lld, want %lld) ", got, want_size);
        EXPECT_TRUE(ok && got == want_size, "the file at the name");
        SUMMARY("test-sysroot-exe-swap");
        return fails ? 1 : 0;
    }
    if (argc == 4 && !strcmp(argv[2], "fd-fault")) {
        printf("test-sysroot-exe-swap: fd-fault %s\n", argv[3]);
        if (!strcmp(argv[3], "exec")) {
            TEST("after an exec of /proc/self/exe, it opens the program");
            EXPECT_TRUE(opens_by_name(argv[1], 0), "another file, or none");
            SUMMARY("test-sysroot-exe-swap");
            return fails ? 1 : 0;
        }
        TEST("with no descriptor, /proc/self/exe opens the program by name");
        EXPECT_TRUE(opens_by_name(argv[1], 0), "another file, or none");
        TEST("a fork child and a grandchild do too");
        EXPECT_TRUE(opens_by_name(argv[1], 2), "another file, or none");
        TEST("an exec of /proc/self/exe runs it");
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            execl("/proc/self/exe", argv[0], argv[1], "fd-fault", "exec",
                  (char *) NULL);
            _exit(127);
        }
        int status = 0;
        EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                        WIFEXITED(status) && WEXITSTATUS(status) == 0,
                    "the exec failed");
        TEST("a FIFO at the name fails the open instead of blocking it");
        EXPECT_TRUE(fifo_at_name_fails(argv[1]), "the open gave a descriptor");
        SUMMARY("test-sysroot-exe-swap");
        return fails ? 1 : 0;
    }
    if (argc != 2 && argc != 4) {
        fprintf(stderr, "usage: %s TARGET\n", argv[0]);
        return 2;
    }
    const char *step = argc == 4 ? argv[2] : "replaced";
    long long want = argc == 4 ? atoll(argv[3]) : exe_size();
    const char *next = NULL;

    printf("test-sysroot-exe-swap: %s\n", step);
    if (!strcmp(step, "replaced")) {
        ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
        self[n > 0 ? n : 0] = '\0';
        snprintf(moved, sizeof(moved), "%s.moved", self);
        TEST("replace the program's path with a symlink");
        EXPECT_TRUE(want > 0 && rename(self, moved) == 0 &&
                        symlink(argv[1], self) == 0 &&
                        setenv("EXE_MOVED", moved, 1) == 0,
                    "setup failed");
        next = "deleted";
    } else if (!strcmp(step, "deleted")) {
        TEST("remove the program's last name");
        EXPECT_TRUE(unlink(getenv("EXE_MOVED")) == 0, "unlink failed");
        next = "deleted-exec";
    }
    check_image(want);
    if (!strcmp(step, "deleted")) {
        int ok = copy_survives_exec(argv[1]);
        TEST("a copy kept across an exec of another program");
        EXPECT_TRUE(ok, "the other program failed");
    }

    SUMMARY("test-sysroot-exe-swap");
    if (fails || !next)
        return fails ? 1 : 0;

    snprintf(size, sizeof(size), "%lld", want);
    fflush(stdout);
    execl("/proc/self/exe", argv[0], argv[1], next, size, (char *) NULL);
    perror("exec /proc/self/exe");
    return 1;
}
