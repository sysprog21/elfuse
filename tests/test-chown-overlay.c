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
 * argv[1], when given, is a directory of the host user's group, where the group
 * of a new file can be checked: macOS gives a new file the group of its
 * directory, and /tmp is wheel. argv[2] and argv[3], when given, are the host
 * user's uid and gid, which elfuse shows host files under the launch ids for.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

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

/* Nonzero when lstat reports the caller as owner of path. */
static int owned_by_caller(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && st.st_uid == geteuid();
}

/* git refuses a repository whose st_uid is not geteuid(), so the owner of what
 * the guest creates has to be the guest, in a child as well. The group is left
 * out: macOS gives a new file the group of its directory.
 */
static void test_creator_owns_new_files(void)
{
    TEST("a new file, directory and symlink belong to the caller");
    EXPECT_TRUE(owned_by_caller(tmp_file) && owned_by_caller(tmp_dir) &&
                    owned_by_caller(tmp_link),
                "st_uid is not geteuid()");

    TEST("a child sees the same owner");
    pid_t pid = fork();
    if (pid == 0)
        _exit(owned_by_caller(tmp_file) ? 0 : 1);
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "st_uid is not geteuid() in the child");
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
        struct stat dir, file;
        _exit(setgid(gid) == 0 && setuid(uid) == 0 &&
                      prctl(PR_SET_DUMPABLE, 1) == 0 &&
                      stat("/proc/self", &dir) == 0 && dir.st_uid == uid &&
                      dir.st_gid == gid &&
                      stat("/proc/self/status", &file) == 0 &&
                      file.st_uid == uid && file.st_gid == gid
                  ? 0
                  : 1);
    }
    int status = 0;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "/proc/self shows other ids");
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

/* Runs as euid and egid 4242 with real ids 0: creates one object with each call
 * that makes a file, one through root's dangling link, one in /dev/shm and a
 * memfd, and opens root's file with O_CREAT.
 *
 * Returns the bits of the checks that pass.
 */
static int create_as_4242(const char *dir)
{
    if (setegid(4242) != 0 || seteuid(4242) != 0)
        return 0;
    char path[256];
    int bits = 0;

    snprintf(path, sizeof(path), "%s/file", dir);
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0 && close(fd) == 0 && owned_by(dir, "file", 4242, 4242))
        bits |= CREATED_FILE;

    snprintf(path, sizeof(path), "%s/dir", dir);
    if (mkdir(path, 0755) == 0 && owned_by(dir, "dir", 4242, 4242))
        bits |= CREATED_DIR;

    snprintf(path, sizeof(path), "%s/link", dir);
    if (symlink("file", path) == 0 && owned_by(dir, "link", 4242, 4242))
        bits |= CREATED_SYMLINK;

    snprintf(path, sizeof(path), "%s/fifo", dir);
    if (mkfifo(path, 0644) == 0 && owned_by(dir, "fifo", 4242, 4242))
        bits |= CREATED_FIFO;

    snprintf(path, sizeof(path), "%s/mknod-file", dir);
    if (mknod(path, S_IFREG | 0644, 0) == 0 &&
        owned_by(dir, "mknod-file", 4242, 4242))
        bits |= CREATED_MKNOD_FILE;

    /* elfuse keeps /dev/shm in a directory under /tmp, whose group a new file
     * takes on macOS, so only the owner is checked here.
     */
    snprintf(path, sizeof(path), "/dev/shm/elfuse-chown-%d", (int) getpid());
    fd = open(path, O_RDWR | O_CREAT, 0644);
    struct stat shm_st;
    if (fd >= 0 && close(fd) == 0 && lstat(path, &shm_st) == 0 &&
        shm_st.st_uid == 4242)
        bits |= CREATED_SHM;
    unlink(path);

    /* Its backing file is made in /tmp too, so only the owner again. */
    struct stat memfd_st;
    fd = (int) syscall(SYS_memfd_create, "chown", 0);
    if (fd >= 0 && fstat(fd, &memfd_st) == 0 && memfd_st.st_uid == 4242)
        bits |= CREATED_MEMFD;
    if (fd >= 0)
        close(fd);

    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s/sock", dir);
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock >= 0 && bind(sock, (struct sockaddr *) &sa, sizeof(sa)) == 0 &&
        owned_by(dir, "sock", 4242, 4242))
        bits |= CREATED_SOCKET;
    if (sock >= 0)
        close(sock);

    size_t dir_len = strlen(dir);
    if (dir_len + 2 <= LONG_SOCK_LEN) {
        char name[LONG_SOCK_LEN];
        size_t name_len = LONG_SOCK_LEN - dir_len - 1;
        memset(name, 'L', name_len);
        name[name_len] = '\0';
        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s/%s", dir, name);
        sock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (sock >= 0 && bind(sock, (struct sockaddr *) &sa, sizeof(sa)) == 0 &&
            owned_by(dir, name, 4242, 4242))
            bits |= CREATED_LONG_SOCKET;
        if (sock >= 0)
            close(sock);
    }

    snprintf(path, sizeof(path), "%s/dangling", dir);
    fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0 && close(fd) == 0 && owned_by(dir, "target", 4242, 4242))
        bits |= CREATED_THROUGH_LINK;

    snprintf(path, sizeof(path), "%s/root-file", dir);
    fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0 && close(fd) == 0 && owned_by(dir, "root-file", 0, 0))
        bits |= EXISTING_KEPT;
    return bits;
}

/* Linux gives a new file the creator's fsuid and fsgid, the euid and egid here,
 * so a file made after seteuid belongs to the new euid, while an O_CREAT open
 * of a file that exists leaves its owner alone.
 */
static void test_creator_after_seteuid(const char *group_dir)
{
    TEST("files created after seteuid belong to the euid");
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
        chmod(root_file, 0666) != 0 || symlink("target", dangling) != 0) {
        FAIL("fixture");
        return;
    }
    /* The bits outgrow an exit status, so the child writes them to a pipe. */
    int bits = 0;
    int pipefd[2];
    pid_t pid = pipe(pipefd) == 0 ? fork() : -1;
    if (pid == 0) {
        close(pipefd[0]);
        int child_bits = create_as_4242(dir);
        _exit(write(pipefd[1], &child_bits, sizeof(child_bits)) ==
                      (ssize_t) sizeof(child_bits)
                  ? 0
                  : 1);
    }
    if (pid > 0) {
        close(pipefd[1]);
        int status = 0;
        if (read(pipefd[0], &bits, sizeof(bits)) != (ssize_t) sizeof(bits))
            bits = 0;
        close(pipefd[0]);
        waitpid(pid, &status, 0);
    }
    int created = CREATED_FILE | CREATED_DIR | CREATED_SYMLINK | CREATED_FIFO |
                  CREATED_SOCKET | CREATED_THROUGH_LINK | CREATED_MKNOD_FILE |
                  CREATED_SHM | CREATED_MEMFD;
    if (strlen(dir) + 2 <= LONG_SOCK_LEN)
        created |= CREATED_LONG_SOCKET;
    if ((bits & created) == created) {
        PASS();
    } else {
        printf("FAIL: checks passed 0x%x of 0x%x\n", bits & created, created);
        fails++;
    }

    TEST("an O_CREAT open of an existing file keeps its owner");
    EXPECT_TRUE(bits & EXISTING_KEPT, "root-file changed owner");

    const char *names[] = {"file",      "link",     "fifo",   "sock",
                           "root-file", "dangling", "target", "mknod-file"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char path[300];
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        unlink(path);
    }
    if (strlen(dir) + 2 <= LONG_SOCK_LEN) {
        char path[LONG_SOCK_LEN + 1];
        memset(path, 'L', LONG_SOCK_LEN);
        memcpy(path, dir, strlen(dir));
        path[strlen(dir)] = '/';
        path[LONG_SOCK_LEN] = '\0';
        unlink(path);
    }
    char sub[300];
    snprintf(sub, sizeof(sub), "%s/dir", dir);
    rmdir(sub);
    rmdir(dir);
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
    test_chown_then_stat();
    test_repeated_chown_keeps_owner();
    test_owner_survives_setuid();
    test_own_0700_program_runs(argv[0]);
    test_proc_owner_after_setuid(argc > 3 ? argv[2] : NULL,
                                 argc > 3 ? argv[3] : NULL);
    test_new_file_takes_group(group_dir);
    test_creator_after_seteuid(group_dir);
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
