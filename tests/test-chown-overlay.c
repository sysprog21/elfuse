/*
 * Virtual chown overlay round-trip tests
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * An emulated-root guest expects chown(2)/fchown(2)/fchownat(2) to succeed even
 * when rootless macOS cannot satisfy the change, and the follow-up
 * stat(2)/statx(2)/fstat(2) must observe the intended owner/group rather than
 * the host's real owner.
 *
 * Exercises the round-trip across the chown family, the -1 sentinel,
 * AT_SYMLINK_NOFOLLOW on a symlink, the regression guard for non-EPERM
 * failures, and survival across fork/execve. Before any chown, a file belongs
 * to the process that created it, and a setuid does not change that.
 *
 * macOS gives a new file the group of its directory. /tmp is wheel, a group the
 * host user is not in, and argv[1], when given, is a directory of the host
 * user's own group. argv[2] and argv[3], when given, are the host user's uid
 * and gid, which elfuse shows host files under the launch ids for. argv[4],
 * when given, runs the check of elfuse's own table, which a real kernel does
 * not pass.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

int passes = 0, fails = 0;

/* Ids a process takes in place of root's, to create files among others. They
 * differ from each other, so that a uid recorded as the gid fails the checks.
 */
#define CREATOR_UID 4242
#define CREATOR_GID 4343

/* The group of a set-group-ID directory. */
#define DIR_GID 4444

static char tmp_root[] = "/tmp/elfuse-chown-XXXXXX";
static char tmp_file[256];
static char tmp_link[256];
static char tmp_target[256];
static char tmp_dir[256];

static int setup_fixtures(void)
{
    if (!mkdtemp(tmp_root)) {
        perror("setup: mkdtemp");
        return -1;
    }
    snprintf(tmp_file, sizeof(tmp_file), "%s/file.txt", tmp_root);
    snprintf(tmp_target, sizeof(tmp_target), "%s/target.txt", tmp_root);
    snprintf(tmp_link, sizeof(tmp_link), "%s/link", tmp_root);
    snprintf(tmp_dir, sizeof(tmp_dir), "%s/dir", tmp_root);

    int fd = open(tmp_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        perror("setup: open tmp_file");
        return -1;
    }
    if (write(fd, "x\n", 2) != 2) {
        perror("setup: write tmp_file");
        close(fd);
        return -1;
    }
    close(fd);

    fd = open(tmp_target, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        perror("setup: open tmp_target");
        return -1;
    }
    close(fd);

    if (symlink(tmp_target, tmp_link) < 0) {
        perror("setup: symlink");
        return -1;
    }
    if (mkdir(tmp_dir, 0755) < 0) {
        perror("setup: mkdir tmp_dir");
        return -1;
    }
    return 0;
}

static void teardown_fixtures(void)
{
    unlink(tmp_file);
    unlink(tmp_link);
    unlink(tmp_target);
    rmdir(tmp_dir);
    rmdir(tmp_root);
}

/* Nonzero when lstat reports the caller's uid and gid as the owner of path. */
static int owned_by_caller(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && st.st_uid == geteuid() &&
           st.st_gid == getegid();
}

/* git refuses a repository whose st_uid is not geteuid(), so the owner of what
 * the guest creates has to be the guest, in a child as well.
 */
static void test_creator_owns_new_files(void)
{
    TEST("a new file, directory and symlink belong to the caller");
    EXPECT_TRUE(owned_by_caller(tmp_file) && owned_by_caller(tmp_dir) &&
                    owned_by_caller(tmp_link),
                "not the caller's ids");

    TEST("a child sees the same owner");
    pid_t pid = fork();
    if (pid == 0)
        _exit(owned_by_caller(tmp_file) ? 0 : 1);
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "not the caller's ids in the child");
}

static void test_chown_then_stat(void)
{
    TEST("chown(uid,gid) then stat reflects both");
    if (chown(tmp_file, 1000, 1001) != 0) {
        FAIL("chown");
        return;
    }
    struct stat st;
    if (stat(tmp_file, &st) != 0) {
        FAIL("stat");
        return;
    }
    EXPECT_TRUE(st.st_uid == 1000 && st.st_gid == 1001, "uid/gid mismatch");
}

/* The entry is compared with the owner the file shows without it, so a second
 * identical chown keeps it rather than removing it.
 */
static void test_repeated_chown_keeps_owner(void)
{
    TEST("a repeated chown keeps the owner");
    if (chown(tmp_file, 1000, 1001) != 0) {
        FAIL("chown");
        return;
    }
    struct stat st;
    EXPECT_TRUE(
        stat(tmp_file, &st) == 0 && st.st_uid == 1000 && st.st_gid == 1001,
        "uid/gid mismatch");
}

/* The owner of a file does not depend on who calls stat: a file root created
 * stays root's after the viewer drops to another uid.
 */
static void test_owner_survives_setuid(void)
{
    TEST("a file root created stays root's after setuid");
    if (geteuid() != 0) {
        printf("SKIP (needs root)\n");
        return;
    }
    char path[] = "/tmp/elfuse-chown-pin-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0 || close(fd) != 0) {
        FAIL("mkstemp");
        if (fd >= 0)
            unlink(path);
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        struct stat st;
        if (setgid(4242) != 0 || setuid(4242) != 0 || stat(path, &st) != 0 ||
            st.st_uid != 0)
            _exit(1);

        /* A child forked after the setuid: its current uid is not the launch
         * uid, so it has to get the launch uid from its parent.
         */
        pid_t grandchild = fork();
        if (grandchild == 0)
            _exit(stat(path, &st) == 0 && st.st_uid == 0 ? 0 : 1);
        int status = 0;
        _exit(grandchild > 0 && waitpid(grandchild, &status, 0) == grandchild &&
                      WIFEXITED(status) && WEXITSTATUS(status) == 0
                  ? 0
                  : 2);
    }
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "the owner followed setuid");
    unlink(path);
}

/* Whether stat of a /proc name, and fstat of a descriptor opened by it, both
 * show uid:gid.
 */
static int proc_owned_by(const char *path, uid_t uid, gid_t gid)
{
    struct stat named, opened;
    int fd = open(path, O_RDONLY);
    int ok = fd >= 0 && stat(path, &named) == 0 && fstat(fd, &opened) == 0 &&
             named.st_uid == uid && named.st_gid == gid &&
             opened.st_uid == uid && opened.st_gid == gid;
    if (fd >= 0)
        close(fd);
    return ok;
}

/* /proc shows the ids of the process it describes, so a process that takes the
 * host user's ids sees them there, not the launch ids elfuse shows host files
 * under. setuid leaves the process not dumpable, and Linux then shows the files
 * under /proc/self as root's, so the child turns dumpable back on first.
 */
static void test_proc_owner_after_setuid(const char *uid_arg,
                                         const char *gid_arg)
{
    TEST("/proc/self belongs to the ids the process took");
    if (geteuid() != 0 || !uid_arg || !gid_arg) {
        printf("SKIP (needs root and the host user's ids)\n");
        return;
    }
    uid_t uid = (uid_t) strtoul(uid_arg, NULL, 10);
    gid_t gid = (gid_t) strtoul(gid_arg, NULL, 10);
    pid_t pid = fork();
    if (pid == 0) {
        _exit(setgid(gid) == 0 && setuid(uid) == 0 &&
                      prctl(PR_SET_DUMPABLE, 1) == 0 &&
                      proc_owned_by("/proc/self", uid, gid) &&
                      proc_owned_by("/proc/self/fd", uid, gid) &&
                      proc_owned_by("/proc/self/status", uid, gid) &&
                      proc_owned_by("/proc/self/maps", uid, gid)
                  ? 0
                  : 1);
    }
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "/proc/self shows other ids");
}

/* Whether fstat of fd and stat of name show the same owner and link count.
 * Linux brings the first up to date when the name is looked up, so stat runs
 * first.
 */
static int fstat_agrees(int fd, const char *name)
{
    struct stat named, opened;
    return stat(name, &named) == 0 && fstat(fd, &opened) == 0 &&
           opened.st_uid == named.st_uid && opened.st_gid == named.st_gid &&
           opened.st_nlink == named.st_nlink;
}

/* A process that changed only its effective ids sees them on its own /proc
 * directories, through the name and through a descriptor, opened before the
 * change too. Its files there and /proc/self/fd are root's on Linux, since it
 * is not dumpable any more.
 */
static void test_proc_owner_after_seteuid(void)
{
    TEST("the directories of /proc/self belong to the effective ids");
    if (geteuid() != 0) {
        printf("SKIP (needs root)\n");
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        int task = open("/proc/self/task", O_RDONLY);
        int fdinfo = open("/proc/self/fdinfo", O_PATH);
        _exit(setegid(CREATOR_GID) == 0 && seteuid(CREATOR_UID) == 0 &&
                      fstat_agrees(task, "/proc/self/task") &&
                      fstat_agrees(fdinfo, "/proc/self/fdinfo") &&
                      proc_owned_by("/proc/self", CREATOR_UID, CREATOR_GID) &&
                      proc_owned_by("/proc/self/task", CREATOR_UID,
                                    CREATOR_GID) &&
                      proc_owned_by("/proc/self/fdinfo", CREATOR_UID,
                                    CREATOR_GID) &&
                      proc_owned_by("/proc/self/status", 0, 0) &&
                      proc_owned_by("/proc/self/fd", 0, 0) &&
                      proc_owned_by("/proc", 0, 0)
                  ? 0
                  : 1);
    }
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "other ids");
}

#define TASK_THREADS 2

static void *wait_for_byte(void *fd)
{
    char byte;
    return read(*(int *) fd, &byte, 1) == 1 ? NULL : fd;
}

/* Whether fstat gives each of fds the link count of /proc/self/task with this
 * many threads.
 */
static int task_links(const int fds[3], int threads)
{
    for (int i = 0; i < 3; i++) {
        struct stat st;
        if (fstat(fds[i], &st) != 0 || st.st_nlink != 2 + (nlink_t) threads)
            return 0;
    }
    return 1;
}

/* The link count of /proc/self/task counts the threads, also through a
 * descriptor opened before they started, in a fork child as well.
 */
static void test_task_dir_counts_threads(void)
{
    TEST("an open /proc/self/task counts the threads");
    int task = open("/proc/self/task", O_RDONLY);
    int fds[3] = {task, dup(task), open("/proc/self/task", O_PATH)};
    int pipefd[2];
    if (fds[0] < 0 || fds[1] < 0 || fds[2] < 0 || pipe(pipefd) != 0) {
        FAIL("setup");
        return;
    }
    const char *wrong = task_links(fds, 1) ? NULL : "at the open";

    pthread_t threads[TASK_THREADS];
    int started = 0;
    while (started < TASK_THREADS &&
           pthread_create(&threads[started], NULL, wait_for_byte, &pipefd[0]) ==
               0)
        started++;
    if (!wrong && (started < TASK_THREADS || !task_links(fds, 1 + started)))
        wrong = "with the threads running";

    pid_t pid = fork();
    if (pid == 0)
        _exit(task_links(fds, 1 + started) ? 0 : 1);
    int status = 0;
    if ((pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
         WEXITSTATUS(status) != 0) &&
        !wrong)
        wrong = "in a child";

    if (write(pipefd[1], "xx", (size_t) started) != started)
        wrong = "write";
    for (int i = 0; i < started; i++)
        pthread_join(threads[i], NULL);

    /* A joined thread can still be counted for a moment. */
    int tries = 0;
    while (!task_links(fds, 1) && tries++ < 1000)
        usleep(1000);
    if (tries > 1000 && !wrong)
        wrong = "after the threads ended";
    EXPECT_TRUE(!wrong, wrong);
    for (int i = 0; i < 3; i++)
        close(fds[i]);
    close(pipefd[0]);
    close(pipefd[1]);
}

/* Whether stat of dir/N answers as fstat of N does. */
static int fd_link_agrees(const char *dir, int fd)
{
    char name[32];
    struct stat link, opened;
    snprintf(name, sizeof(name), "%s/%d", dir, fd);
    return stat(name, &link) == 0 && fstat(fd, &opened) == 0 &&
           link.st_dev == opened.st_dev && link.st_ino == opened.st_ino &&
           link.st_mode == opened.st_mode && link.st_nlink == opened.st_nlink &&
           link.st_uid == opened.st_uid && link.st_gid == opened.st_gid;
}

/* A descriptor of a /proc file keeps the owner the file had at the open, also
 * after a fork and a dup, while one of the process's directory follows its ids.
 * Linux changes the first too once the name is looked up again, which nothing
 * does here.
 */
static void test_open_proc_file_keeps_owner(void)
{
    TEST("an open /proc file keeps its owner after setuid");
    if (geteuid() != 0) {
        printf("SKIP (needs root)\n");
        return;
    }
    struct stat opened;
    int fd = open("/proc/self/status", O_RDONLY);
    pid_t pid = fd >= 0 && fstat(fd, &opened) == 0 ? fork() : -1;
    if (pid == 0) {
        struct stat file, copy, dir;
        int dir_fd = open("/proc/self", O_RDONLY | O_DIRECTORY);
        _exit(dir_fd >= 0 && setgid(CREATOR_GID) == 0 &&
                      setuid(CREATOR_UID) == 0 &&
                      prctl(PR_SET_DUMPABLE, 1) == 0 && fstat(fd, &file) == 0 &&
                      file.st_uid == 0 && file.st_gid == 0 &&
                      fstat(dup(fd), &copy) == 0 && copy.st_uid == 0 &&
                      file.st_ino == opened.st_ino &&
                      copy.st_ino == opened.st_ino &&
                      fstat(dir_fd, &dir) == 0 && dir.st_uid == CREATOR_UID &&
                      dir.st_gid == CREATOR_GID &&
                      fd_link_agrees("/proc/self/fd", fd) &&
                      fd_link_agrees("/proc/self/fd", dir_fd) &&
                      (access("/dev/fd", F_OK) != 0 ||
                       (fd_link_agrees("/dev/fd", fd) &&
                        fd_link_agrees("/dev/fd", dir_fd)))
                  ? 0
                  : 1);
    }
    int status = 0;
    int waited = pid > 0 && waitpid(pid, &status, 0) == pid;
    if (fd >= 0)
        close(fd);
    EXPECT_TRUE(waited && WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "wrong owner");
}

/* A descriptor of a process's /proc directory names that process also in a fork
 * child: it keeps the parent's ids when the child takes others, and one opened
 * before the parent changed its ids shows the changed ones.
 */
static void test_inherited_proc_dir_keeps_owner(void)
{
    TEST("an inherited /proc/self shows the parent's owner");
    if (geteuid() != 0) {
        printf("SKIP (needs root)\n");
        return;
    }
    char task[48];
    snprintf(task, sizeof(task), "/proc/self/task/%d", (int) getpid());
    const char *const names[] = {"/proc/self", task};
    int status = -1;
    pid_t pid = fork();
    if (pid == 0) {
        /* The child's own task directory has another name. */
        snprintf(task, sizeof(task), "/proc/self/task/%d", (int) getpid());
        int fds[4];
        for (int i = 0; i < 4; i++)
            fds[i] = open(names[i % 2], i < 2 ? O_RDONLY : O_PATH);
        if (setegid(CREATOR_GID) != 0 || seteuid(CREATOR_UID) != 0 ||
            prctl(PR_SET_DUMPABLE, 1) != 0)
            _exit(1);
        pid_t inner = fork();
        uid_t uid = inner == 0 ? 0 : CREATOR_UID;
        if (inner == 0 && (seteuid(0) != 0 || setegid(0) != 0 ||
                           prctl(PR_SET_DUMPABLE, 1) != 0))
            _exit(1);
        int ok = proc_owned_by("/proc/self", uid, inner == 0 ? 0 : CREATOR_GID);
        for (int i = 0; i < 4; i++) {
            struct stat st;
            ok = ok && fds[i] >= 0 && fstat(fds[i], &st) == 0 &&
                 st.st_uid == CREATOR_UID && st.st_gid == CREATOR_GID;
        }
        if (inner == 0)
            _exit(ok ? 0 : 1);
        _exit(ok && inner > 0 && waitpid(inner, &status, 0) == inner &&
                      WIFEXITED(status) && WEXITSTATUS(status) == 0
                  ? 0
                  : 1);
    }
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "wrong owner");
}

/* The host file behind a descriptor of a name elfuse makes up is elfuse's own,
 * so nothing but its content belongs to the name.
 */
static void test_open_synthetic_name_identity(void)
{
    char own[32];
    snprintf(own, sizeof(own), "/proc/%d", (int) getpid());
    const char *const names[] = {
        "/proc/self/status", "/proc/self/maps", "/proc/self", own,
        "/proc/self/fd",     "/etc/mtab",       "/dev/shm",   "/dev/pts"};
    TEST("fstat of an open synthetic name answers as stat");
    const char *wrong = NULL;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct stat named, opened;
        int fd = open(names[i], O_RDONLY);
        bool same =
            fd >= 0 && stat(names[i], &named) == 0 && fstat(fd, &opened) == 0 &&
            opened.st_dev == named.st_dev && opened.st_ino == named.st_ino &&
            opened.st_mode == named.st_mode &&
            opened.st_nlink == named.st_nlink &&
            opened.st_uid == named.st_uid && opened.st_gid == named.st_gid;
        if (!same && !wrong)
            wrong = names[i];
        if (fd >= 0)
            close(fd);
    }
    EXPECT_TRUE(!wrong, wrong);
}

/* Whether fstat of fd shows uid:gid as its owner. */
static int fd_owned_by(int fd, uid_t uid, gid_t gid)
{
    struct stat st;
    return fstat(fd, &st) == 0 && st.st_uid == uid && st.st_gid == gid;
}

/* A file without a path belongs to the process that made it. */
static void test_pipe_owner(void)
{
    TEST("a pipe and a socket belong to their creator");
    int pipefd[2], socks[2];
    if (pipe(pipefd) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, socks) != 0) {
        FAIL("pipe or socketpair");
        return;
    }
    int inet[2] = {socket(AF_INET, SOCK_STREAM, 0),
                   socket(AF_INET6, SOCK_DGRAM, 0)};
    bool same = true;
    for (int i = 0; i < 2; i++)
        same = same && fd_owned_by(pipefd[i], geteuid(), getegid()) &&
               fd_owned_by(socks[i], geteuid(), getegid()) &&
               fd_owned_by(inet[i], geteuid(), getegid());
    for (int i = 0; i < 2; i++) {
        close(pipefd[i]);
        close(socks[i]);
        if (inet[i] >= 0)
            close(inet[i]);
    }
    EXPECT_TRUE(same, "another owner");
}

/* Only root changes the owner of a /proc file. Both ids are the caller's. */
static bool fchown_proc_file_refused(void)
{
    int fd = open("/proc/self/status", O_RDONLY);
    struct stat before, after;
    char link[32];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    bool ok = fd >= 0 && fstat(fd, &before) == 0 &&
              fchown(fd, geteuid() + 1, (gid_t) -1) != 0 && errno == EPERM &&
              chown(link, (uid_t) -1, getegid() + 1) != 0 && errno == EPERM &&
              fchown(fd, (uid_t) -1, (gid_t) -1) == 0 &&
              fstat(fd, &after) == 0 && after.st_uid == before.st_uid &&
              after.st_gid == before.st_gid;
    if (fd >= 0)
        close(fd);
    return ok;
}

static void test_fchown_proc_file_unprivileged(void)
{
    TEST("fchown of an open /proc file needs root");
    if (geteuid() != 0) {
        EXPECT_TRUE(fchown_proc_file_refused(), "owner changed");
        return;
    }
    int status = -1;
    pid_t pid = fork();
    if (pid == 0)
        _exit(setgid(CREATOR_GID) == 0 && setuid(CREATOR_UID) == 0 &&
                      fchown_proc_file_refused()
                  ? 0
                  : 1);
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "owner changed");
}

/* fstat shows what fchown gave a descriptor of a /proc file. Its mode cannot
 * change.
 */
static void test_fchown_open_proc_file(void)
{
    TEST("fchown of an open /proc file shows in fstat");
    if (geteuid() != 0) {
        printf("SKIP (needs root)\n");
        return;
    }
    static const char *const names[] = {"/proc/self/status", "/etc/mtab"};
    const char *wrong = NULL;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct stat before, after;
        char link[32];
        int fd = open(names[i], O_RDONLY);
        int copy = dup(fd);
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        if (fd < 0 || copy < 0 || fstat(fd, &before) != 0 ||
            fchown(fd, CREATOR_UID, (gid_t) -1) != 0 ||
            !fd_owned_by(fd, CREATOR_UID, 0) ||
            chown(link, (uid_t) -1, CREATOR_GID) != 0 ||
            !fd_owned_by(copy, CREATOR_UID, CREATOR_GID) ||
            fchown(fd, 0, 0) != 0 || !fd_owned_by(fd, 0, 0))
            wrong = names[i];
        else if (fchmod(fd, 0400) == 0 || errno != EPERM ||
                 chmod(link, 0400) == 0 || errno != EPERM ||
                 fstat(fd, &after) != 0 || after.st_mode != before.st_mode)
            wrong = "fchmod";
        if (fd >= 0)
            close(fd);
        if (copy >= 0)
            close(copy);
    }

    /* elfuse shows the real ids on the file, so it has to record that root was
     * asked for here, though root is the launch owner.
     */
    pid_t pid = fork();
    if (pid == 0) {
        int fd = setregid(CREATOR_GID, (gid_t) -1) == 0 &&
                         setreuid(CREATOR_UID, (uid_t) -1) == 0
                     ? open(names[0], O_RDONLY)
                     : -1;
        _exit(fchown(fd, 0, 0) == 0 && fd_owned_by(fd, 0, 0) ? 0 : 1);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0)
        wrong = "another real id";
    EXPECT_TRUE(!wrong, wrong);
}

/* stat of the descriptor's name answers what fstat does also where neither asks
 * the host file: for a name opened with O_PATH and for one in /sys. The name of
 * a closed descriptor does not exist.
 */
static void test_fd_links_answer_as_fstat(void)
{
    TEST("stat of a descriptor's name answers as fstat");
    static const struct {
        const char *name;
        int flags;
    } opens[] = {
        {"/proc/self/status", O_PATH},
        {"/proc/self/status", O_RDONLY},
        {"/sys/devices/system/cpu", O_RDONLY},
    };
    bool have_dev_fd = access("/dev/fd", F_OK) == 0;
    bool same = true;
    int fd = -1;
    for (size_t i = 0; i < sizeof(opens) / sizeof(opens[0]); i++) {
        fd = open(opens[i].name, opens[i].flags);
        same = same && fd >= 0 && fd_link_agrees("/proc/self/fd", fd) &&
               (!have_dev_fd || fd_link_agrees("/dev/fd", fd));
        close(fd);
    }
    char name[32];
    struct stat st;
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    same = same && stat(name, &st) != 0 && errno == ENOENT;
    snprintf(name, sizeof(name), "/dev/fd/%d", fd);
    same = same && stat(name, &st) != 0 && errno == ENOENT;
    EXPECT_TRUE(same, "another answer");
}

/* execve judges a file by the owner the guest sees, so a program the guest
 * wrote at mode 0700 is its own and runs.
 */
static void test_own_0700_program_runs(const char *self)
{
    TEST("a 0700 program the guest wrote runs");
    char copy[300];
    snprintf(copy, sizeof(copy), "%s/self-0700", tmp_root);
    int in = open(self, O_RDONLY);
    int out = open(copy, O_WRONLY | O_CREAT | O_EXCL, 0700);
    char buf[65536];
    ssize_t n = 0;
    int ok = in >= 0 && out >= 0 && fchmod(out, 0700) == 0;
    while (ok && (n = read(in, buf, sizeof(buf))) > 0)
        ok = write(out, buf, (size_t) n) == n;
    ok = ok && n == 0;
    if (in >= 0)
        close(in);
    /* Close before exec: a still-open writable fd makes execve fail ETXTBSY. */
    if (out >= 0 && close(out) != 0)
        ok = 0;
    if (!ok) {
        FAIL("copy the program");
        unlink(copy);
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        execl(copy, copy, "--exit-zero", (char *) NULL);
        _exit(127);
    }
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "the program did not run");
    unlink(copy);
}

/* On Linux a new file takes the caller's egid (no setgid directory). */
static void test_new_file_takes_group(const char *group_dir)
{
    TEST("a new file takes the caller's group");
    if (!group_dir) {
        printf("SKIP (no directory of the host user's group)\n");
        return;
    }
    char path[256];
    snprintf(path, sizeof(path), "%s/elfuse-chown-grp-XXXXXX", group_dir);
    int fd = mkstemp(path);
    if (fd < 0) {
        FAIL("mkstemp");
        return;
    }
    close(fd);
    struct stat st;
    EXPECT_TRUE(lstat(path, &st) == 0 && st.st_gid == getegid(),
                "st_gid is not getegid()");
    unlink(path);
}

/* A name in /dev/shm, which all elfuse runs of the host user share while their
 * guest pids repeat: the random part of tmp_root.
 */
static void shm_name(char *path, size_t size)
{
    snprintf(path, size, "/dev/shm%s", strrchr(tmp_root, '/'));
}

/* A memfd and a file in /dev/shm have no directory of the guest's behind them,
 * so nothing but the caller decides their group.
 */
static void test_shm_takes_group(void)
{
    TEST("a memfd and a /dev/shm file take the caller's ids");
    char path[64];
    shm_name(path, sizeof(path));
    int shm = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    int memfd = (int) syscall(SYS_memfd_create, "chown", 0);
    struct stat shm_st, memfd_st;
    if (shm < 0 || memfd < 0 || fstat(shm, &shm_st) != 0 ||
        fstat(memfd, &memfd_st) != 0) {
        FAIL("create");
    } else {
        EXPECT_TRUE(shm_st.st_uid == geteuid() && shm_st.st_gid == getegid() &&
                        memfd_st.st_uid == geteuid() &&
                        memfd_st.st_gid == getegid(),
                    "other ids");
    }
    if (memfd >= 0)
        close(memfd);
    if (shm >= 0) {
        close(shm);
        unlink(path);
    }
}

/* access judges a file by the owner stat shows. For these two names elfuse
 * decides, not the host.
 */
static void test_access_own_file(void)
{
    TEST("access of the caller's 0600 file in /dev/shm and by /proc/self/fd/N");
    char path[64], link[64];
    shm_name(path, sizeof(path));
    int shm = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    int fd = open(tmp_file, O_RDONLY);
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    if (shm < 0 || fd < 0 || chmod(tmp_file, 0600) != 0)
        FAIL("fixture");
    else
        EXPECT_TRUE(access(path, R_OK | W_OK) == 0 &&
                        access(link, R_OK | W_OK) == 0 &&
                        access(path, X_OK) == -1 && errno == EACCES,
                    "access disagrees with the mode");
    if (fd >= 0) {
        chmod(tmp_file, 0644);
        close(fd);
    }
    if (shm >= 0) {
        close(shm);
        unlink(path);
    }
}

/* O_CREAT refuses a directory whatever the access mode, and whether or not the
 * overlay has a record, which decides how elfuse opens the file.
 */
static void test_o_creat_refuses_dir(const char *name)
{
    TEST(name);
    EXPECT_ERRNO(open(tmp_dir, O_RDONLY | O_CREAT, 0644), EISDIR,
                 "opened a directory");
}

/* Also by the name of a descriptor, which elfuse answers without the host. */
static void test_o_creat_refuses_dir_link(void)
{
    TEST("O_CREAT refuses a directory's descriptor");
    static const char *const dirs[] = {"/proc/self/fd", "/dev/fd"};
    int dirfd = open(tmp_dir, O_RDONLY | O_DIRECTORY);
    const char *wrong = dirfd < 0 ? "open" : NULL;
    for (size_t i = 0; i < 2 && !wrong; i++) {
        char link[32];
        snprintf(link, sizeof(link), "%s/%d", dirs[i], dirfd);
        int path_fd = open(link, O_PATH | O_CREAT);
        if (path_fd < 0) {
            /* The Linux reference VM has no /dev/fd. */
            wrong = i == 0 ? "O_PATH" : NULL;
            continue;
        }
        close(path_fd);
        if (open(link, O_RDONLY | O_CREAT, 0644) >= 0 || errno != EISDIR)
            wrong = link[1] == 'p' ? "/proc/self/fd/N" : "/dev/fd/N";
        else if (open(link, O_RDONLY | O_CREAT | O_EXCL, 0644) >= 0 ||
                 errno != EEXIST)
            wrong = "O_EXCL";
    }
    if (dirfd >= 0)
        close(dirfd);
    EXPECT_TRUE(!wrong, wrong);
}

/* Bits a child sets in its exit status, one per object it checks. */
enum {
    CREATED_FILE = 1,
    CREATED_DIR = 2,
    CREATED_SYMLINK = 4,
    CREATED_FIFO = 8,
    CREATED_SOCKET = 16,
    EXISTING_KEPT = 32,
    CREATED_LONG_SOCKET = 64,
    CREATED_THROUGH_LINK = 128,
    CREATED_MKNOD_FILE = 256,
    CREATED_SHM = 512,
    CREATED_MEMFD = 1024,
    CREATED_RELATIVE_SOCKET = 2048,
    CREATED_LONG_RELATIVE_SOCKET = 4096,
};

/* Length of a socket path that fits Linux's 108-byte sun_path but not the 104
 * bytes of macOS's, where elfuse binds it through a shorter link.
 */
#define LONG_SOCK_LEN 105

/* Nonzero when lstat reports uid and gid as the owner of dir/name. */
static int owned_by(const char *dir, const char *name, uid_t uid, gid_t gid)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    struct stat st;
    return lstat(path, &st) == 0 && st.st_uid == uid && st.st_gid == gid;
}

/* Runs as CREATOR_UID and CREATOR_GID with real ids 0: creates one object with
 * each call that makes a file, one through root's dangling link, one in
 * /dev/shm and a memfd, and opens root's file with O_CREAT. long_sock is a
 * socket path in dir of LONG_SOCK_LEN bytes, or empty to skip that check. gid
 * is the group a new file in dir gets.
 *
 * Returns the bits of the checks that pass.
 */
static int create_as_creator(const char *dir, const char *long_sock, gid_t gid)
{
    if (setegid(CREATOR_GID) != 0 || seteuid(CREATOR_UID) != 0)
        return 0;
    char path[256];
    int bits = 0;

    snprintf(path, sizeof(path), "%s/file", dir);
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0 && close(fd) == 0 && owned_by(dir, "file", CREATOR_UID, gid))
        bits |= CREATED_FILE;

    snprintf(path, sizeof(path), "%s/dir", dir);
    if (mkdir(path, 0755) == 0 && owned_by(dir, "dir", CREATOR_UID, gid))
        bits |= CREATED_DIR;

    snprintf(path, sizeof(path), "%s/link", dir);
    if (symlink("file", path) == 0 && owned_by(dir, "link", CREATOR_UID, gid))
        bits |= CREATED_SYMLINK;

    snprintf(path, sizeof(path), "%s/fifo", dir);
    if (mkfifo(path, 0644) == 0 && owned_by(dir, "fifo", CREATOR_UID, gid))
        bits |= CREATED_FIFO;

    snprintf(path, sizeof(path), "%s/mknod-file", dir);
    if (mknod(path, S_IFREG | 0644, 0) == 0 &&
        owned_by(dir, "mknod-file", CREATOR_UID, gid))
        bits |= CREATED_MKNOD_FILE;

    shm_name(path, sizeof(path));
    fd = open(path, O_RDWR | O_CREAT, 0644);
    struct stat shm_st;
    if (fd >= 0 && close(fd) == 0 && lstat(path, &shm_st) == 0 &&
        shm_st.st_uid == CREATOR_UID && shm_st.st_gid == CREATOR_GID)
        bits |= CREATED_SHM;
    unlink(path);

    struct stat memfd_st;
    fd = (int) syscall(SYS_memfd_create, "chown", 0);
    if (fd >= 0 && fstat(fd, &memfd_st) == 0 &&
        memfd_st.st_uid == CREATOR_UID && memfd_st.st_gid == CREATOR_GID)
        bits |= CREATED_MEMFD;
    if (fd >= 0)
        close(fd);

    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s/sock", dir);
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock >= 0 && bind(sock, (struct sockaddr *) &sa, sizeof(sa)) == 0 &&
        owned_by(dir, "sock", CREATOR_UID, gid))
        bits |= CREATED_SOCKET;
    if (sock >= 0)
        close(sock);

    if (long_sock[0]) {
        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", long_sock);
        sock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (sock >= 0 && bind(sock, (struct sockaddr *) &sa, sizeof(sa)) == 0 &&
            owned_by(dir, strrchr(long_sock, '/') + 1, CREATOR_UID, gid))
            bits |= CREATED_LONG_SOCKET;
        if (sock >= 0)
            close(sock);
    }

    struct sockaddr_un rel = {.sun_family = AF_UNIX, .sun_path = "rel-sock"};
    sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock >= 0 && chdir(dir) == 0 &&
        bind(sock, (struct sockaddr *) &rel, sizeof(rel)) == 0 &&
        owned_by(dir, "rel-sock", CREATOR_UID, gid))
        bits |= CREATED_RELATIVE_SOCKET;
    if (sock >= 0)
        close(sock);

    char name[LONG_SOCK_LEN + 1];
    memset(name, 'R', LONG_SOCK_LEN);
    name[LONG_SOCK_LEN] = '\0';
    snprintf(rel.sun_path, sizeof(rel.sun_path), "%s", name);
    sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock >= 0 && bind(sock, (struct sockaddr *) &rel, sizeof(rel)) == 0 &&
        owned_by(dir, name, CREATOR_UID, gid))
        bits |= CREATED_LONG_RELATIVE_SOCKET;
    if (sock >= 0)
        close(sock);
    unlink(name);

    snprintf(path, sizeof(path), "%s/dangling", dir);
    fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0 && close(fd) == 0 && owned_by(dir, "target", CREATOR_UID, gid))
        bits |= CREATED_THROUGH_LINK;

    snprintf(path, sizeof(path), "%s/root-file", dir);
    fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0 && close(fd) == 0 && owned_by(dir, "root-file", 0, 0))
        bits |= EXISTING_KEPT;
    return bits;
}

/* Remove what test_creator_after_seteuid and its child may have left in dir. */
static void remove_creator_dir(const char *dir, const char *long_sock)
{
    const char *names[] = {"file",     "link",     "fifo",
                           "sock",     "rel-sock", "root-file",
                           "dangling", "target",   "mknod-file"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char path[300];
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        unlink(path);
    }
    if (long_sock[0])
        unlink(long_sock);
    char sub[300];
    snprintf(sub, sizeof(sub), "%s/dir", dir);
    rmdir(sub);
    rmdir(dir);
}

/* Give dir the group gid and the set-group-ID bit. */
static int set_group_id(const char *dir, gid_t gid)
{
    struct stat st;
    if (chown(dir, (uid_t) -1, gid) != 0 || chmod(dir, 02777) != 0 ||
        stat(dir, &st) != 0)
        return -1;
    return st.st_gid == gid && (st.st_mode & S_ISGID) ? 0 : -1;
}

/* Linux gives a new file the creator's fsuid and fsgid, the euid and egid here,
 * so a file made after seteuid belongs to the new euid, while an O_CREAT open
 * of a file that exists leaves its owner alone. In a set-group-ID directory the
 * file gets the directory's group: dir_gid, or -1 for a directory without the
 * bit.
 */
static void test_creator_after_seteuid(const char *name,
                                       const char *group_dir,
                                       gid_t dir_gid)
{
    TEST(name);
    if (geteuid() != 0 || !group_dir) {
        printf("SKIP (needs root and a directory of the host user's group)\n");
        return;
    }
    char dir[256];
    snprintf(dir, sizeof(dir), "%s/elfuse-chown-euid-XXXXXX", group_dir);
    char root_file[300], dangling[300];
    int fd = -1;
    if (mkdtemp(dir)) {
        snprintf(root_file, sizeof(root_file), "%s/root-file", dir);
        snprintf(dangling, sizeof(dangling), "%s/dangling", dir);
        fd = open(root_file, O_WRONLY | O_CREAT | O_EXCL, 0666);
    }
    if (fd < 0 || close(fd) != 0 || chmod(dir, 0777) != 0 ||
        (dir_gid != (gid_t) -1 && set_group_id(dir, dir_gid) != 0) ||
        chmod(root_file, 0666) != 0 || symlink("target", dangling) != 0) {
        FAIL("fixture");
        remove_creator_dir(dir, "");
        return;
    }

    /* Empty when dir leaves no room for a name within LONG_SOCK_LEN. */
    char long_sock[LONG_SOCK_LEN + 1] = "";
    size_t dir_len = strlen(dir);
    if (dir_len + 2 <= LONG_SOCK_LEN) {
        memset(long_sock, 'L', LONG_SOCK_LEN);
        memcpy(long_sock, dir, dir_len);
        long_sock[dir_len] = '/';
        long_sock[LONG_SOCK_LEN] = '\0';
    }

    /* The bits outgrow an exit status, so the child writes them to a pipe. */
    int bits = 0;
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        FAIL("pipe");
        remove_creator_dir(dir, long_sock);
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        FAIL("fork");
        close(pipefd[0]);
        close(pipefd[1]);
        remove_creator_dir(dir, long_sock);
        return;
    }
    if (pid == 0) {
        close(pipefd[0]);
        int child_bits = create_as_creator(
            dir, long_sock, dir_gid == (gid_t) -1 ? CREATOR_GID : dir_gid);
        _exit(write(pipefd[1], &child_bits, sizeof(child_bits)) ==
                      (ssize_t) sizeof(child_bits)
                  ? 0
                  : 1);
    }
    close(pipefd[1]);
    int status = 0;
    if (read(pipefd[0], &bits, sizeof(bits)) != (ssize_t) sizeof(bits))
        bits = 0;
    close(pipefd[0]);
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0)
        bits = 0;
    int created = CREATED_FILE | CREATED_DIR | CREATED_SYMLINK | CREATED_FIFO |
                  CREATED_SOCKET | CREATED_THROUGH_LINK | CREATED_MKNOD_FILE |
                  CREATED_SHM | CREATED_MEMFD | CREATED_RELATIVE_SOCKET |
                  CREATED_LONG_RELATIVE_SOCKET;
    if (long_sock[0])
        created |= CREATED_LONG_SOCKET;
    if ((bits & created) == created) {
        PASS();
    } else {
        printf("FAIL: checks passed 0x%x of 0x%x\n", bits & created, created);
        fails++;
    }

    TEST("an O_CREAT open of an existing file keeps its owner");
    EXPECT_TRUE(bits & EXISTING_KEPT, "root-file changed owner");

    remove_creator_dir(dir, long_sock);
}

/* Send fd to a socket, or receive one from it when fd is -1.
 *
 * Returns the received descriptor, 0 after a send, or -1.
 */
static int pass_fd(int sock, int fd)
{
    char byte = 0;
    struct iovec iov = {.iov_base = &byte, .iov_len = 1};
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr msg = {.msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = control.buf,
                         .msg_controllen = sizeof(control.buf)};
    if (fd < 0) {
        if (recvmsg(sock, &msg, 0) != 1 || !CMSG_FIRSTHDR(&msg))
            return -1;
        memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&msg)), sizeof(fd));
        return fd;
    }
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
    return sendmsg(sock, &msg, 0) == 1 ? 0 : -1;
}

/* Create a file, remove its name, close its only descriptor with dup2 over it
 * or with close_range, and return the uid fstat reports for it afterwards, or
 * -1. A descriptor in flight on a socket keeps the file for that fstat, and is
 * not in the fd table, so elfuse takes the close for the last one.
 */
static int uid_after_last_close(const char *path, int with_dup2)
{
    int uid = -1, socks[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, socks) != 0)
        return -1;
    struct stat st;
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd >= 0 && fstat(fd, &st) == 0 && st.st_uid == CREATOR_UID &&
        unlink(path) == 0 && pass_fd(socks[0], fd) == 0) {
        int closed = with_dup2 ? dup2(socks[0], fd) == fd
                               : syscall(SYS_close_range, fd, fd, 0) == 0;
        int received = pass_fd(socks[1], -1);
        if (closed && received >= 0 && fstat(received, &st) == 0)
            uid = (int) st.st_uid;
        if (received >= 0)
            close(received);
        if (with_dup2)
            close(fd);
    }
    close(socks[0]);
    close(socks[1]);
    return uid;
}

/* The program test_last_close_drops_record executes: exit with 0 when the file
 * in flight on sock shows root, with 1 when it still shows its creator.
 */
static int received_after_exec(int sock)
{
    struct stat st;
    int fd = pass_fd(sock, -1);
    if (fd < 0 || fstat(fd, &st) != 0)
        return 2;
    return st.st_uid == 0 ? 0 : st.st_uid == CREATOR_UID ? 1 : 2;
}

/* uid_after_last_close for a descriptor that execve closes. The caller is the
 * creator.
 *
 * Returns the status of received_after_exec, or -1.
 */
static int status_after_exec(const char *self, const char *path)
{
    pid_t pid = fork();
    if (pid == 0) {
        int socks[2];
        struct stat st;
        char sock_arg[16];
        int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0 || fstat(fd, &st) != 0 || st.st_uid != CREATOR_UID ||
            unlink(path) != 0 ||
            socketpair(AF_UNIX, SOCK_STREAM, 0, socks) != 0 ||
            pass_fd(socks[0], fd) != 0)
            _exit(3);
        snprintf(sock_arg, sizeof(sock_arg), "%d", socks[1]);
        execl(self, self, "--received-owner", sock_arg, (char *) NULL);
        _exit(4);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

/* elfuse drops the record of a file without a name at the last close, however
 * the descriptor is closed. The file then shows the launch owner, root here,
 * where Linux keeps the creator.
 */
static void test_last_close_drops_record(const char *self)
{
    TEST("dup2, close_range and execve drop an unlinked file's record");
    char path[300];
    snprintf(path, sizeof(path), "%s/unlinked", tmp_root);
    if (chmod(tmp_root, 0777) != 0 || setegid(CREATOR_GID) != 0 ||
        seteuid(CREATOR_UID) != 0) {
        FAIL("setup");
        return;
    }
    int after_dup2 = uid_after_last_close(path, 1);
    int after_range = uid_after_last_close(path, 0);
    int after_exec = status_after_exec(self, path);
    if (seteuid(0) != 0 || setegid(0) != 0) {
        FAIL("back to root");
        return;
    }
    if (after_dup2 == 0 && after_range == 0 && after_exec == 0) {
        PASS();
    } else {
        printf(
            "FAIL: uid %d after dup2, %d after close_range, status %d after "
            "execve\n",
            after_dup2, after_range, after_exec);
        fails++;
    }
}

/* State the two creators below share. */
typedef struct {
    _Atomic int round; /* round the opener may start */
    _Atomic int done;  /* last round the opener finished */
    _Atomic int uid;   /* st_uid the opener saw, or -1 */
} link_race_t;

#define LINK_RACE_ROUNDS 3000

/* Root creates the target of a dangling link with O_EXCL while a child with
 * euid 4242 opens the link with O_CREAT. Whichever made the file owns it: the
 * child must see root when root's O_EXCL succeeded, and itself when it failed
 * with EEXIST. Root's start moves from round to round, to land between any two
 * steps of the child's open.
 */
static void test_dangling_link_race(void)
{
    TEST("an open through a dangling link keeps the winner's owner");
    if (geteuid() != 0) {
        printf("SKIP (needs root)\n");
        return;
    }
    char dir[] = "/tmp/elfuse-chown-race-XXXXXX";
    char link[64], target[64];
    link_race_t *s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (s == MAP_FAILED || !mkdtemp(dir) || chmod(dir, 0777) != 0) {
        FAIL("fixture");
        rmdir(dir);
        if (s != MAP_FAILED)
            munmap(s, sizeof(*s));
        return;
    }
    snprintf(link, sizeof(link), "%s/link", dir);
    snprintf(target, sizeof(target), "%s/target", dir);
    mode_t old_mask = umask(0);
    pid_t pid = symlink("target", link) == 0 ? fork() : -1;
    if (pid == 0) {
        if (seteuid(4242) != 0)
            _exit(1);
        for (int i = 1; i <= LINK_RACE_ROUNDS; i++) {
            while (atomic_load(&s->round) < i)
                sched_yield();
            struct stat st;
            int fd = open(link, O_WRONLY | O_CREAT, 0666);
            atomic_store(&s->uid,
                         fd >= 0 && fstat(fd, &st) == 0 ? (int) st.st_uid : -1);
            if (fd >= 0)
                close(fd);
            atomic_store(&s->done, i);
        }
        _exit(0);
    }
    int wrong = 0, root_won = 0;
    for (int i = 1; pid > 0 && i <= LINK_RACE_ROUNDS; i++) {
        atomic_store(&s->round, i);
        for (volatile int spin = 0; spin < i % 100 * 500; spin++)
            ;
        int fd = open(target, O_WRONLY | O_CREAT | O_EXCL, 0666);
        int owner = fd >= 0 ? 0 : errno == EEXIST ? 4242 : -2;
        if (fd >= 0) {
            close(fd);
            root_won++;
        }
        while (atomic_load(&s->done) < i && waitpid(pid, NULL, WNOHANG) == 0)
            sched_yield();
        if (atomic_load(&s->done) < i || atomic_load(&s->uid) != owner)
            wrong++;
        unlink(target);
    }
    if (pid > 0)
        waitpid(pid, NULL, 0);
    umask(old_mask);
    unlink(link);
    rmdir(dir);
    munmap(s, sizeof(*s));
    if (pid < 0) {
        FAIL("symlink or fork");
    } else if (wrong == 0 && (root_won == 0 || root_won == LINK_RACE_ROUNDS)) {
        printf("SKIP (one side created every file)\n");
    } else if (wrong == 0) {
        PASS();
    } else {
        printf("FAIL: wrong owner in %d of %d rounds, root created %d\n", wrong,
               LINK_RACE_ROUNDS, root_won);
        fails++;
    }
}

#define NOFOLLOW_RACE_OPENS 50000

/* An O_CREAT open with O_NOFOLLOW never creates the target of a link, also when
 * a child puts the link there while the open runs.
 */
static void test_nofollow_race(void)
{
    TEST("O_CREAT with O_NOFOLLOW never creates a link's target");
    char name[300], target[300];
    snprintf(name, sizeof(name), "%s/nofollow", tmp_root);
    snprintf(target, sizeof(target), "%s/nofollow-target", tmp_root);

    /* elfuse opens in more than one step only while it holds a record. */
    if (chown(tmp_file, 1000, 1001) != 0) {
        FAIL("chown");
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        for (;;) {
            close(open(name, O_WRONLY | O_CREAT | O_EXCL, 0644));
            unlink(name);
            if (symlink(target, name) == 0)
                unlink(name);
        }
    }
    int created = 0, i;
    for (i = 0; pid > 0 && i < NOFOLLOW_RACE_OPENS && !created; i++) {
        int fd = open(name, O_WRONLY | O_CREAT | O_NOFOLLOW, 0644);
        if (fd >= 0)
            close(fd);
        created = access(target, F_OK) == 0;
    }
    if (pid > 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    unlink(name);
    unlink(target);
    if (pid < 0) {
        FAIL("fork");
    } else if (created) {
        printf("FAIL: created after %d opens\n", i);
        fails++;
    } else {
        PASS();
    }
}

/* The path of a dangling link and its target each fit a path of macOS, 1024
 * bytes, and the directory with the target does not.
 */
static void test_long_dangling_link(void)
{
    TEST("O_CREAT through a dangling link with a long target");
    char dirs[4][1024], link[1100], target[241];
    size_t len = strlen(tmp_root);
    int depth = 0;
    memcpy(dirs[0], tmp_root, len + 1);
    for (; depth < 4; depth++) {
        if (depth > 0)
            memcpy(dirs[depth], dirs[depth - 1], len + 1);
        dirs[depth][len] = '/';
        memset(dirs[depth] + len + 1, 'd', 200);
        len += 201;
        dirs[depth][len] = '\0';
        if (mkdir(dirs[depth], 0755) != 0)
            break;
    }
    memset(target, 't', sizeof(target) - 1);
    target[sizeof(target) - 1] = '\0';
    int fd = -1, err = 0;
    if (depth == 4 && chown(tmp_file, 1000, 1001) == 0) {
        snprintf(link, sizeof(link), "%s/link", dirs[3]);
        if (symlink(target, link) == 0) {
            fd = open(link, O_WRONLY | O_CREAT, 0644);
            err = errno;
        }

        /* The absolute name of the target is too long to remove it. */
        int dir_fd = open(dirs[3], O_RDONLY | O_DIRECTORY);
        unlinkat(dir_fd, target, 0);
        unlinkat(dir_fd, "link", 0);
        close(dir_fd);
    }
    while (depth > 0)
        rmdir(dirs[--depth]);
    if (fd >= 0) {
        close(fd);
        PASS();
    } else {
        printf("FAIL: %s\n", err ? strerror(err) : "fixture");
        fails++;
    }
}

static void test_chown_minus_one_keeps_gid(void)
{
    /* The earlier test already set (1000, 1001). chown(uid, -1) must change uid
     * only and keep the prior gid override visible to stat.
     */
    TEST("chown(uid,-1) keeps prior gid override");
    if (chown(tmp_file, 2000, (gid_t) -1) != 0) {
        FAIL("chown");
        return;
    }
    struct stat st;
    if (stat(tmp_file, &st) != 0) {
        FAIL("stat");
        return;
    }
    EXPECT_TRUE(st.st_uid == 2000 && st.st_gid == 1001, "uid/gid mismatch");
}

static void test_successful_group_chown_keeps_virtual_uid(void)
{
    TEST("chown(-1,gid) host success keeps prior uid override");
    if (chown(tmp_file, 3000, 3001) != 0) {
        FAIL("chown setup");
        return;
    }
    gid_t gid = getgid();
    if (chown(tmp_file, (uid_t) -1, gid) != 0) {
        FAIL("chown group");
        return;
    }
    struct stat st;
    if (stat(tmp_file, &st) != 0) {
        FAIL("stat");
        return;
    }
    EXPECT_TRUE(st.st_uid == 3000 && st.st_gid == gid, "uid/gid mismatch");
}

static void test_fchown_then_fstat(void)
{
    TEST("fchown(fd) then fstat(fd) reflects override");
    int fd = open(tmp_file, O_RDONLY);
    if (fd < 0) {
        FAIL("open");
        return;
    }
    if (fchown(fd, 0, 0) != 0) {
        FAIL("fchown");
        close(fd);
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        FAIL("fstat");
        close(fd);
        return;
    }
    close(fd);
    EXPECT_TRUE(st.st_uid == 0 && st.st_gid == 0, "uid/gid mismatch");
}

static void test_open_removed_dir_keeps_overlay_until_last_close(void)
{
    TEST("open removed dir keeps overlay until last close");
    int fd = open(tmp_dir, O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        FAIL("open dir");
        return;
    }
    int dupfd = dup(fd);
    if (dupfd < 0) {
        FAIL("dup dir");
        close(fd);
        return;
    }
    if (fchown(fd, 6060, 7070) != 0) {
        FAIL("fchown dir");
        close(dupfd);
        close(fd);
        return;
    }
    if (rmdir(tmp_dir) != 0) {
        FAIL("rmdir dir");
        close(dupfd);
        close(fd);
        return;
    }
    close(fd);

    struct stat st;
    if (fstat(dupfd, &st) != 0) {
        FAIL("fstat removed dir");
        close(dupfd);
        return;
    }
    close(dupfd);
    EXPECT_TRUE(st.st_uid == 6060 && st.st_gid == 7070, "uid/gid mismatch");
}

static void test_lchown_on_symlink(void)
{
    TEST("lchown(link) leaves target unchanged");

    /* Reset target ownership through the existing path so test ordering does
     * not leak overrides from earlier asserts.
     */
    if (chown(tmp_target, 100, 100) != 0) {
        FAIL("chown target");
        return;
    }
    if (fchownat(AT_FDCWD, tmp_link, 9, 9, AT_SYMLINK_NOFOLLOW) != 0) {
        FAIL("fchownat link");
        return;
    }
    struct stat link_st, tgt_st;
    if (lstat(tmp_link, &link_st) != 0 || stat(tmp_target, &tgt_st) != 0) {
        FAIL("stat");
        return;
    }
    EXPECT_TRUE(link_st.st_uid == 9 && link_st.st_gid == 9 &&
                    tgt_st.st_uid == 100 && tgt_st.st_gid == 100,
                "symlink override leaked to target");
}

static void test_enoent_propagates(void)
{
    TEST("chown on missing file returns ENOENT");
    EXPECT_ERRNO(chown("/tmp/elfuse-chown-no-such-file", 0, 0), ENOENT,
                 "chown");
}

static void test_fork_inherits_overlay(void)
{
    TEST("forked child observes parent's override");

    /* Re-establish a known override so the child's assertion is precise. */
    if (chown(tmp_file, 4242, 4243) != 0) {
        FAIL("chown");
        return;
    }

    pid_t pid = fork();
    if (pid < 0) {
        FAIL("fork");
        return;
    }
    if (pid == 0) {
        struct stat st;
        if (stat(tmp_file, &st) != 0)
            _exit(2);
        if (st.st_uid != 4242 || st.st_gid != 4243)
            _exit(3);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        FAIL("waitpid");
        return;
    }
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "child saw wrong uid/gid");
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "--received-owner"))
        return received_after_exec(atoi(argv[2]));
    /* The copy test_own_0700_program_runs executes. */
    if (argc > 1 && !strcmp(argv[1], "--exit-zero"))
        return 0;

    const char *group_dir = argc > 1 ? argv[1] : NULL;

    printf("test-chown-overlay: chown round-trip via virtual ownership\n");

    if (setup_fixtures() < 0) {
        printf("test-chown-overlay: fixture setup failed\n");

        /* Safe on paths never created, and the only thing that removes tmp_root
         * after a partial setup.
         */
        teardown_fixtures();
        return 1;
    }
    test_creator_owns_new_files();
    test_access_own_file();
    test_o_creat_refuses_dir("O_CREAT refuses a directory");
    test_o_creat_refuses_dir_link();
    test_chown_then_stat();
    test_o_creat_refuses_dir("also once a chown is recorded");
    test_repeated_chown_keeps_owner();
    test_owner_survives_setuid();
    test_own_0700_program_runs(argv[0]);
    test_proc_owner_after_setuid(argc > 3 ? argv[2] : NULL,
                                 argc > 3 ? argv[3] : NULL);
    test_proc_owner_after_seteuid();
    test_task_dir_counts_threads();
    test_open_proc_file_keeps_owner();
    test_inherited_proc_dir_keeps_owner();
    test_open_synthetic_name_identity();
    test_fchown_open_proc_file();
    test_fchown_proc_file_unprivileged();
    test_pipe_owner();
    test_fd_links_answer_as_fstat();
    test_new_file_takes_group(group_dir);
    test_shm_takes_group();
    test_creator_after_seteuid("files created after seteuid belong to the euid",
                               group_dir, (gid_t) -1);
    test_creator_after_seteuid("in a directory of another group too", "/tmp",
                               (gid_t) -1);
    test_creator_after_seteuid("a set-group-ID directory passes its group on",
                               group_dir, 0);
    test_creator_after_seteuid("also one the guest gave it", group_dir,
                               DIR_GID);
    if (argc > 4)
        test_last_close_drops_record(argv[0]);
    test_dangling_link_race();
    test_nofollow_race();
    test_long_dangling_link();
    test_chown_minus_one_keeps_gid();
    test_successful_group_chown_keeps_virtual_uid();
    test_fchown_then_fstat();
    test_open_removed_dir_keeps_overlay_until_last_close();
    test_lchown_on_symlink();
    test_enoent_propagates();
    test_fork_inherits_overlay();
    teardown_fixtures();

    SUMMARY("test-chown-overlay");
    return fails == 0 ? 0 : 1;
}
