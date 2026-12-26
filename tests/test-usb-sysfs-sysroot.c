/*
 * The synthetic USB /sys view sharing /sys with a populated sysroot
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Code under test: the /sys ours/not-ours split in src/runtime/usb-sysfs.c, the
 * /sys + /dev/bus arms of sys_fchdir (src/syscall/fs.c) and
 * resolve_proc_cwd_path (src/syscall/path.c), the /dev/bus climb rewrite in
 * usb_sysfs_resolve_dev_climb and path_translate_at, the backing '..' and links
 * in path_backing_dotdot and path_dev_bus_follow_link, the O_CREAT follow in
 * sys_openat_path, and the walk the sysroot resolvers in
 * src/syscall/proc-state.c take over from the layer.
 *
 * Run under --sysroot over a tree that carries a real /sys skeleton
 * (/sys/class/net/eth0/address, /sys/kernel/mm/transparent_hugepage/enabled,
 * /sys/devices/system/node/online) and with ELFUSE_USB_FIXTURE set so the USB
 * tree carries two deterministic devices with no hardware attached.
 *
 * Six regressions are pinned here.
 *
 * F1: the USB layer synthesizes only /sys/bus/usb. A name it does not model
 * (everything under /sys/class, /sys/kernel, /sys/devices) must fall through to
 * the sysroot rather than be answered ENOENT, which would shadow the backing
 * /sys and leave the layer self-contradicting -- access() reading the sysroot
 * file as present while open() reports it absent. The cubic behavior that must
 * survive: /sys/bus/usb still serves the synthetic tree, and its attributes are
 * still epoll-addable (a real sysfs attribute is pollable through kernfs).
 *
 * F2: a descriptor opened on a synthetic /sys or /dev/bus directory is stamped
 * with the guest spelling. fchdir() onto it must publish that spelling as the
 * virtual cwd, or getcwd leaks the /tmp scratch location, a relative create
 * lands in the read-only tree, and fstatfs reports the /tmp filesystem instead
 * of sysfs. The cubic behavior that must survive: a relative walk resolved
 * against that cwd still reaches the synthetic attributes.
 *
 * F3: a '..' out of /dev/bus that ends the name must not let rmdir or rename
 * act on the sysroot's /dev, which the lane leaves empty, and one that lands in
 * /sys must reach the sysroot's files there.
 *
 * F4: a '..' after a sysroot /dev/bus directory fails with EACCES unless the
 * guest's IDs and groups may search it or the guest is root. F3 needs /dev
 * empty, so the lane adds directories at modes 000, 010 and 100 and runs the
 * guest with the argument search as uid 4242, then with search root under
 * --fakeroot.
 *
 * F5: links the path layer follows count toward one MAXSYMLINKS with the
 * sysroot resolver's, and a relative one keeps a host fallback refused. The
 * lane runs the guest again with the argument backing, with hrel and habs under
 * /dev/bus and /lk linked to a host directory, cl under /dev/bus linked to a
 * name missing from /lk, clb to a missing host file, mx to /proc/self/fd/1, and
 * dev/bus/usb planted.
 *
 * F6: a /dev/bus link resolves in the guest namespace wherever it sits, for a
 * create as for a lookup, and one that leads to a descriptor's magic link is
 * ELOOP under RESOLVE_NO_MAGICLINKS.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#include "linux-openat2.h"
#include "test-harness.h"

int passes = 0, fails = 0;

#define SYSFS_MAGIC 0x62656572

/* Read a whole small file; returns bytes read or -1. */
static ssize_t read_file(const char *path, char *buf, size_t bufsz)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, bufsz - 1);
    close(fd);
    if (n >= 0)
        buf[n] = '\0';
    return n;
}

static bool dir_has_entry(const char *dir, const char *name)
{
    DIR *d = opendir(dir);
    if (!d)
        return false;
    bool found = false;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, name)) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

/* may_lookup in fs/namei.c asks for search permission on the directory before
 * each component, a '..' included, and generic_permission lets root search any
 * directory.
 */
static void expect_search(int rc,
                          const struct stat *st,
                          const struct stat *want,
                          bool allowed,
                          const char *msg)
{
    if (!allowed)
        EXPECT_ERRNO(rc, EACCES, msg);
    else
        EXPECT_TRUE(
            rc == 0 && st->st_dev == want->st_dev && st->st_ino == want->st_ino,
            msg);
}

static void check_dotdot_search(bool root)
{
    struct stat node, bus, st;

    TEST("the guest is root only in the root run");
    EXPECT_TRUE((geteuid() == 0) == root, "geteuid()");

    TEST("/dev/bus/usb/001/001 is a char device");
    EXPECT_TRUE(stat("/dev/bus/usb/001/001", &node) == 0 &&
                    S_ISCHR(node.st_mode) && stat("/dev/bus", &bus) == 0,
                "stat(\"/dev/bus/usb/001/001\")");

    TEST("/dev/bus/other/../usb/001/001 is EACCES, the node for root");
    expect_search(stat("/dev/bus/other/../usb/001/001", &st), &st, &node, root,
                  "stat(\"/dev/bus/other/../usb/001/001\")");

    TEST("/dev/bus/other/.. is EACCES, /dev/bus for root");
    expect_search(stat("/dev/bus/other/..", &st), &st, &bus, root,
                  "stat(\"/dev/bus/other/..\")");

    int dfd = open("/dev/bus", O_RDONLY | O_DIRECTORY);
    TEST("\"other/../usb/001/001\" against a /dev/bus dirfd likewise");
    if (dfd < 0) {
        FAIL("open /dev/bus");
    } else {
        expect_search(fstatat(dfd, "other/../usb/001/001", &st, 0), &st, &node,
                      root, "fstatat(/dev/bus, \"other/../usb/001/001\")");
        close(dfd);
    }

    TEST("\"other/../usb/001/001\" in a /dev/bus cwd likewise");
    if (chdir("/dev/bus") != 0)
        FAIL("chdir /dev/bus");
    else
        expect_search(stat("other/../usb/001/001", &st), &st, &node, root,
                      "stat(\"other/../usb/001/001\")");

    /* stat reports the host user's directory as the guest's own, and the owner
     * class has no x bit at mode 010, so the group bit is never consulted.
     */
    TEST(
        "/dev/bus/grp/../usb/001/001 is EACCES for its owner at mode 010, "
        "the node for root");
    expect_search(stat("/dev/bus/grp/../usb/001/001", &st), &st, &node, root,
                  "stat(\"/dev/bus/grp/../usb/001/001\")");
    if (!root)
        return;

    /* The group bit decides once the directory is another user's. */
    TEST("/dev/bus/grp/../usb/001/001 is the node for a member of its group");
    if (chown("/dev/bus/grp", 1, 4242) != 0 || setegid(4242) != 0 ||
        seteuid(4242) != 0) {
        FAIL("chown, setegid or seteuid");
    } else {
        expect_search(stat("/dev/bus/grp/../usb/001/001", &st), &st, &node,
                      true, "stat(\"/dev/bus/grp/../usb/001/001\")");
    }
    if (seteuid(0) != 0 || setegid(0) != 0)
        FAIL("seteuid(0) or setegid(0)");

    /* Linux judges a lookup by the fsuid, which follows the euid. */
    TEST("/dev/bus/own/../usb/001/001 is EACCES with euid 4242");
    if (seteuid(4242) != 0) {
        FAIL("seteuid(4242)");
    } else {
        expect_search(stat("/dev/bus/own/../usb/001/001", &st), &st, &node,
                      false, "stat(\"/dev/bus/own/../usb/001/001\")");
        if (seteuid(0) != 0)
            FAIL("seteuid(0)");
    }

    /* The search is judged by the owner stat reports after a chown. */
    TEST("/dev/bus/own/../usb/001/001 is the node once own is 4242's");
    if (chown("/dev/bus/own", 4242, 4242) != 0 || seteuid(4242) != 0) {
        FAIL("chown or seteuid");
    } else {
        expect_search(stat("/dev/bus/own/../usb/001/001", &st), &st, &node,
                      true, "stat(\"/dev/bus/own/../usb/001/001\")");
        if (seteuid(0) != 0)
            FAIL("seteuid(0)");
    }
}

static bool make_file(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    return fd >= 0 && close(fd) == 0;
}

/* Make @n links in a new @dir, each to the next and the last to @last. */
static bool make_chain(const char *dir, int n, const char *last)
{
    char name[64], target[64];

    if (mkdir(dir, 0755) != 0)
        return false;
    for (int i = 0; i < n; i++) {
        snprintf(name, sizeof(name), "%s/l%d", dir, i);
        if (i + 1 < n)
            snprintf(target, sizeof(target), "l%d", i + 1);
        else
            snprintf(target, sizeof(target), "%s", last);
        if (symlink(target, name) != 0)
            return false;
    }
    return true;
}

/* /dev/bus/@name/l0 starts 25 links, and @n more under @top/@name end at its
 * directory d, which holds a file x.
 */
static bool make_split(const char *top, const char *name, int n)
{
    char a[64], b[64], first[64], d[64], x[64];
    snprintf(a, sizeof(a), "/dev/bus/%s", name);
    snprintf(b, sizeof(b), "%s/%s", top, name);
    snprintf(first, sizeof(first), "%s/%s/l0", top, name);
    snprintf(d, sizeof(d), "%s/%s/d", top, name);
    snprintf(x, sizeof(x), "%s/%s/d/x", top, name);
    return make_chain(a, 25, first) && make_chain(b, n, "d") &&
           mkdir(d, 0755) == 0 && make_file(x);
}

/* /dev/bus/@name/l0 starts @n links there that end at its directory d, which
 * holds a file x.
 */
static bool make_local(const char *name, int n)
{
    char a[64], d[64], x[64];
    snprintf(a, sizeof(a), "/dev/bus/%s", name);
    snprintf(d, sizeof(d), "/dev/bus/%s/d", name);
    snprintf(x, sizeof(x), "/dev/bus/%s/d/x", name);
    return make_chain(a, n, "d") && mkdir(d, 0755) == 0 && make_file(x);
}

static bool same_file(const char *path, const struct stat *want)
{
    struct stat st;
    return stat(path, &st) == 0 && st.st_dev == want->st_dev &&
           st.st_ino == want->st_ino;
}

static void check_backing_names(void)
{
    struct stat node, dir, st;
    char buf[16];

    TEST("the names to test are made");
    bool made = make_split("/lk", "c40", 15) && make_split("/lk", "c41", 16);
    made = made && (mkdir("/tmp", 01777) == 0 || errno == EEXIST) &&
           make_split("/tmp", "t40", 15) && make_split("/tmp", "t41", 16);
    made = made && make_local("w40", 40) && make_local("w41", 41) &&
           symlink("usb", "/dev/bus/ulnk") == 0 &&
           symlink("usb/001/001", "/dev/bus/unode") == 0 &&
           symlink("/nonexist/cf", "/dev/bus/cn") == 0;
    for (const char *c = "xyms"; made && *c; c++) {
        char name[16], target[16];
        snprintf(name, sizeof(name), "/dev/bus/cl%c", *c);
        snprintf(target, sizeof(target), "../../lk/cf%c", *c);
        made = symlink(target, name) == 0;
    }
    made = made && make_file("/System") &&
           symlink("../../System/Library", "/dev/bus/sx") == 0;
    EXPECT_TRUE(made, "make the fixture");

    /* Linux follows a link where the walk meets it, in the guest namespace. */
    TEST("/dev/bus/usb/001/001 is a char device");
    EXPECT_TRUE(stat("/dev/bus/usb/001/001", &node) == 0 &&
                    S_ISCHR(node.st_mode) && stat("/dev/bus/usb", &dir) == 0,
                "stat(\"/dev/bus/usb/001/001\")");

    TEST("/dev/bus/ulnk/001/001 is the node");
    EXPECT_TRUE(same_file("/dev/bus/ulnk/001/001", &node),
                "stat(\"/dev/bus/ulnk/001/001\")");

    TEST("/dev/bus/ulnk/001/../001/001 is the node");
    EXPECT_TRUE(same_file("/dev/bus/ulnk/001/../001/001", &node),
                "stat(\"/dev/bus/ulnk/001/../001/001\")");

    TEST("stat follows /dev/bus/ulnk, lstat and readlink do not");
    ssize_t n = readlink("/dev/bus/ulnk", buf, sizeof(buf));
    EXPECT_TRUE(same_file("/dev/bus/ulnk", &dir) &&
                    same_file("/dev/bus/ulnk/", &dir) &&
                    lstat("/dev/bus/ulnk", &st) == 0 && S_ISLNK(st.st_mode) &&
                    n == 3 && !memcmp(buf, "usb", 3),
                "stat, lstat and readlink of /dev/bus/ulnk");

    TEST("lstat follows it with a trailing slash");
    EXPECT_TRUE(lstat("/dev/bus/ulnk/", &st) == 0 && st.st_dev == dir.st_dev &&
                    st.st_ino == dir.st_ino,
                "lstat(\"/dev/bus/ulnk/\")");

    TEST("and keeps the slash for a link to the node");
    EXPECT_ERRNO(stat("/dev/bus/unode/", &st), ENOTDIR,
                 "stat(\"/dev/bus/unode/\")");

    /* Linux counts the links of one walk toward MAXSYMLINKS, 40
     * (include/linux/namei.h), and c40 and c41 start 25 under /dev/bus.
     */
    TEST("40 links before a '..' resolve");
    EXPECT_TRUE(stat("/dev/bus/c40/l0/../d/x", &st) == 0 && S_ISREG(st.st_mode),
                "stat(\"/dev/bus/c40/l0/../d/x\")");

    TEST("41 links before a '..' are ELOOP");
    EXPECT_ERRNO(stat("/dev/bus/c41/l0/../d/x", &st), ELOOP,
                 "stat(\"/dev/bus/c41/l0/../d/x\")");

    TEST("a create through them likewise");
    EXPECT_TRUE(mkdir("/dev/bus/c40/l0/../d/m", 0755) == 0,
                "mkdir(\"/dev/bus/c40/l0/../d/m\")");
    EXPECT_ERRNO(mkdir("/dev/bus/c41/l0/../d/m", 0755), ELOOP,
                 "mkdir(\"/dev/bus/c41/l0/../d/m\")");

    /* The sysroot keeps /tmp whether or not it holds the name. */
    TEST("links that go on under /tmp count the same");
    EXPECT_TRUE(stat("/dev/bus/t40/l0/../d/x", &st) == 0 && S_ISREG(st.st_mode),
                "stat(\"/dev/bus/t40/l0/../d/x\")");
    EXPECT_ERRNO(stat("/dev/bus/t41/l0/../d/x", &st), ELOOP,
                 "stat(\"/dev/bus/t41/l0/../d/x\")");
    EXPECT_ERRNO(mkdir("/dev/bus/t41/l0/../d/m", 0755), ELOOP,
                 "mkdir(\"/dev/bus/t41/l0/../d/m\")");

    TEST("40 links and 41 with no '..' likewise");
    EXPECT_TRUE(stat("/dev/bus/c40/l0/x", &st) == 0 && S_ISREG(st.st_mode) &&
                    mkdir("/dev/bus/c40/l0/n", 0755) == 0,
                "stat and mkdir through /dev/bus/c40/l0");
    EXPECT_TRUE(stat("/dev/bus/t40/l0/x", &st) == 0 && S_ISREG(st.st_mode) &&
                    mkdir("/dev/bus/t40/l0/n", 0755) == 0,
                "stat and mkdir through /dev/bus/t40/l0");
    EXPECT_ERRNO(stat("/dev/bus/c41/l0/x", &st), ELOOP,
                 "stat(\"/dev/bus/c41/l0/x\")");
    EXPECT_ERRNO(mkdir("/dev/bus/c41/l0/n", 0755), ELOOP,
                 "mkdir(\"/dev/bus/c41/l0/n\")");
    EXPECT_ERRNO(stat("/dev/bus/t41/l0/x", &st), ELOOP,
                 "stat(\"/dev/bus/t41/l0/x\")");
    EXPECT_ERRNO(mkdir("/dev/bus/t41/l0/n", 0755), ELOOP,
                 "mkdir(\"/dev/bus/t41/l0/n\")");

    TEST("40 links under /dev/bus alone resolve and 41 are ELOOP");
    EXPECT_TRUE(stat("/dev/bus/w40/l0/x", &st) == 0 && S_ISREG(st.st_mode),
                "stat(\"/dev/bus/w40/l0/x\")");
    EXPECT_ERRNO(stat("/dev/bus/w41/l0/x", &st), ELOOP,
                 "stat(\"/dev/bus/w41/l0/x\")");

    /* The lane plants dev/bus/usb for the backing to walk. */
    TEST("a '..' that pops /dev/bus/usb counts the link before it");
    EXPECT_ERRNO(stat("/dev/bus/ulnk/../c40/l0/x", &st), ELOOP,
                 "stat(\"/dev/bus/ulnk/../c40/l0/x\")");

    TEST("open with O_CREAT follows a link to the node");
    int fd = open("/dev/bus/unode", O_RDWR | O_CREAT, 0644);
    EXPECT_TRUE(fd >= 0 && fstat(fd, &st) == 0 && st.st_dev == node.st_dev &&
                    st.st_ino == node.st_ino,
                "open(\"/dev/bus/unode\", O_RDWR | O_CREAT)");
    if (fd >= 0)
        close(fd);

    TEST("O_EXCL and O_NOFOLLOW stop at a dangling link");
    EXPECT_ERRNO(open("/dev/bus/clx", O_WRONLY | O_CREAT | O_EXCL, 0644),
                 EEXIST, "open(\"/dev/bus/clx\", O_CREAT | O_EXCL)");
    EXPECT_ERRNO(open("/dev/bus/cly", O_WRONLY | O_CREAT | O_NOFOLLOW, 0644),
                 ELOOP, "open(\"/dev/bus/cly\", O_CREAT | O_NOFOLLOW)");
    EXPECT_TRUE(lstat("/lk/cfx", &st) < 0 && lstat("/lk/cfy", &st) < 0,
                "neither target is made");

    TEST("mkdir and symlink stop at a link that ends the name");
    EXPECT_ERRNO(mkdir("/dev/bus/clm", 0755), EEXIST,
                 "mkdir(\"/dev/bus/clm\")");
    EXPECT_ERRNO(symlink("x", "/dev/bus/cls"), EEXIST,
                 "symlink(\"x\", \"/dev/bus/cls\")");
    EXPECT_TRUE(lstat("/lk/cfm", &st) < 0 && lstat("/lk/cfs", &st) < 0,
                "neither target is made");

    /* The lane makes cl, whose absolute target /lk/cf the host would follow
     * outside the sysroot.
     */
    TEST("open with O_CREAT through a dangling link makes its target");
    fd = open("/dev/bus/cl", O_WRONLY | O_CREAT, 0644);
    EXPECT_TRUE(fd >= 0 && stat("/lk/cf", &st) == 0 && S_ISREG(st.st_mode),
                "open(\"/dev/bus/cl\", O_WRONLY | O_CREAT)");
    if (fd >= 0)
        close(fd);

    TEST("and through one to a missing directory is ENOENT");
    EXPECT_ERRNO(open("/dev/bus/cn", O_WRONLY | O_CREAT, 0644), ENOENT,
                 "open(\"/dev/bus/cn\", O_WRONLY | O_CREAT)");

    /* The lane links clb to a missing host file outside the sysroot. Linux
     * answers EXDEV under RESOLVE_BENEATH and, reading the target below
     * /dev/bus, ENOENT under RESOLVE_IN_ROOT. elfuse leaves the link to the
     * host, which opens the host file, so each row is an XFAIL carrying both
     * answers, and the lane reports whether the file was made.
     */
    static const struct {
        unsigned long long resolve;
        const char *flag;
        int linux_errno;
    } clb_rows[] = {{RESOLVE_BENEATH, "RESOLVE_BENEATH", EXDEV},
                    {RESOLVE_IN_ROOT, "RESOLVE_IN_ROOT", ENOENT}};
    int bfd = open("/dev/bus", O_RDONLY | O_DIRECTORY);
    for (size_t r = 0; r < sizeof(clb_rows) / sizeof(clb_rows[0]); r++) {
        struct open_how how = {.flags = O_WRONLY | O_CREAT,
                               .mode = 0644,
                               .resolve = clb_rows[r].resolve};
        errno = 0;
        long ofd =
            bfd >= 0 ? syscall(SYS_openat2, bfd, "clb", &how, sizeof(how)) : -1;
        int err = errno;
        if (ofd >= 0) {
            close((int) ofd);
            printf(
                "XFAIL: openat2 of clb, O_CREAT, %s: Linux errno %d, "
                "elfuse opened it\n",
                clb_rows[r].flag, clb_rows[r].linux_errno);
        } else {
            printf(
                "XFAIL: openat2 of clb, O_CREAT, %s: Linux errno %d, "
                "elfuse errno %d, the recorded value moved\n",
                clb_rows[r].flag, clb_rows[r].linux_errno, err);
        }
    }
    if (bfd >= 0)
        close(bfd);

    TEST("RESOLVE_NO_MAGICLINKS refuses mx, a link to a descriptor link");
    struct open_how nomagic = {.flags = O_RDONLY,
                               .resolve = RESOLVE_NO_MAGICLINKS};
    errno = 0;
    long mfd = syscall(SYS_openat2, AT_FDCWD, "/dev/bus/mx", &nomagic,
                       sizeof(nomagic));
    EXPECT_ERRNO(mfd, ELOOP, "openat2(\"/dev/bus/mx\", RESOLVE_NO_MAGICLINKS)");
    if (mfd >= 0)
        close((int) mfd);

    /* The macOS host holds /System/Library; the sysroot holds a file at
     * /System.
     */
    TEST("a create below a link through a file is ENOTDIR");
    EXPECT_ERRNO(mkdir("/dev/bus/sx/n", 0755), ENOTDIR,
                 "mkdir(\"/dev/bus/sx/n\")");

    /* A link the resolvers follow reaches the host only through an absolute
     * target, which test-sysroot-symlink-escape pins.
     */
    TEST("a relative link to the host before a '..' is ELOOP");
    EXPECT_ERRNO(stat("/dev/bus/hrel/../host/f", &st), ELOOP,
                 "stat(\"/dev/bus/hrel/../host/f\")");
    EXPECT_ERRNO(stat("/lk/hrel/../host/f", &st), ELOOP,
                 "stat(\"/lk/hrel/../host/f\")");

    TEST("an absolute one reaches the host's file");
    EXPECT_TRUE(stat("/dev/bus/habs/../host/f", &st) == 0 &&
                    S_ISREG(st.st_mode) &&
                    stat("/lk/habs/../host/f", &st) == 0 && S_ISREG(st.st_mode),
                "stat of habs/../host/f under /dev/bus and /lk");

    TEST("a create through it is ELOOP");
    EXPECT_ERRNO(mkdir("/dev/bus/habs/../host/n", 0755), ELOOP,
                 "mkdir(\"/dev/bus/habs/../host/n\")");
    EXPECT_ERRNO(mkdir("/lk/habs/../host/n", 0755), ELOOP,
                 "mkdir(\"/lk/habs/../host/n\")");

    TEST("hrel/f is ELOOP and habs/f the host's file");
    EXPECT_ERRNO(stat("/dev/bus/hrel/f", &st), ELOOP,
                 "stat(\"/dev/bus/hrel/f\")");
    EXPECT_ERRNO(stat("/lk/hrel/f", &st), ELOOP, "stat(\"/lk/hrel/f\")");
    EXPECT_TRUE(stat("/dev/bus/habs/f", &st) == 0 && S_ISREG(st.st_mode) &&
                    stat("/lk/habs/f", &st) == 0 && S_ISREG(st.st_mode),
                "stat of habs/f under /dev/bus and /lk");

    int dfd = open("/dev/bus", O_RDONLY | O_DIRECTORY);
    TEST("\"ulnk/001/001\" against a /dev/bus dirfd is the node");
    EXPECT_TRUE(dfd >= 0 && fstatat(dfd, "ulnk/001/001", &st, 0) == 0 &&
                    st.st_dev == node.st_dev && st.st_ino == node.st_ino,
                "fstatat(/dev/bus, \"ulnk/001/001\")");
    if (dfd >= 0)
        close(dfd);

    TEST("\"ulnk/001/001\" in a /dev/bus cwd is the node");
    EXPECT_TRUE(chdir("/dev/bus") == 0 && same_file("ulnk/001/001", &node),
                "stat(\"ulnk/001/001\")");
}

int main(int argc, char **argv)
{
    char buf[256];

    if (argc > 1 && !strcmp(argv[1], "search")) {
        bool root = argc > 2 && !strcmp(argv[2], "root");
        check_dotdot_search(root);
        SUMMARY(root ? "test-usb-sysfs-sysroot search root"
                     : "test-usb-sysfs-sysroot search");
        return fails ? 1 : 0;
    }
    if (argc > 1 && !strcmp(argv[1], "backing")) {
        check_backing_names();
        SUMMARY("test-usb-sysfs-sysroot backing");
        return fails ? 1 : 0;
    }

    printf(
        "test-usb-sysfs-sysroot: /sys fall-through and fchdir containment\n");

    /* F1: sysroot-backed /sys names reach the sysroot again */

    TEST("a /sys attribute we do not model opens from the sysroot");
    {
        ssize_t n = read_file("/sys/class/net/eth0/address", buf, sizeof(buf));
        if (n < 0)
            FAIL("open/read /sys/class/net/eth0/address");
        else if (strcmp(buf, "02:42:ac:11:00:02\n") != 0)
            FAIL("wrong /sys/class/net/eth0/address content");
        else
            PASS();
    }

    TEST("access() and open() agree on the sysroot /sys file");
    {
        int a = access("/sys/class/net/eth0/address", R_OK);
        int fd = open("/sys/class/net/eth0/address", O_RDONLY);
        if (a == 0 && fd >= 0)
            PASS();
        else
            FAIL("access/open disagree (readable but unopenable)");
        if (fd >= 0)
            close(fd);
    }

    TEST("readdir(/sys/class) lists the sysroot's entries");
    EXPECT_TRUE(dir_has_entry("/sys/class", "net"),
                "/sys/class did not list net");

    TEST("/sys/kernel attribute reaches the sysroot");
    EXPECT_TRUE(read_file("/sys/kernel/mm/transparent_hugepage/enabled", buf,
                          sizeof(buf)) > 0,
                "open /sys/kernel/mm/transparent_hugepage/enabled");

    TEST("/sys/devices attribute reaches the sysroot");
    EXPECT_TRUE(
        read_file("/sys/devices/system/node/online", buf, sizeof(buf)) > 0,
        "open /sys/devices/system/node/online");

    /* F1 cubic: /sys/bus/usb is still ours and still pollable */

    TEST("/sys/bus/usb/devices still serves the synthetic tree");
    {
        struct stat st;
        if (stat("/sys/bus/usb/devices", &st) == 0 && S_ISDIR(st.st_mode))
            PASS();
        else
            FAIL("stat /sys/bus/usb/devices");
    }

    TEST("a synthetic USB attribute reads its value");
    {
        ssize_t n =
            read_file("/sys/bus/usb/devices/1-1/idVendor", buf, sizeof(buf));
        if (n < 0)
            FAIL("open /sys/bus/usb/devices/1-1/idVendor");
        else if (strcmp(buf, "1d6b\n") != 0)
            FAIL("wrong idVendor");
        else
            PASS();
    }

    TEST("a synthetic USB attribute is still epoll-addable");
    {
        int afd = open("/sys/bus/usb/devices/1-1/idVendor", O_RDONLY);
        int ep = epoll_create1(0);
        struct epoll_event ev = {.events = EPOLLIN};
        int rc = -1;
        if (afd >= 0 && ep >= 0)
            rc = epoll_ctl(ep, EPOLL_CTL_ADD, afd, &ev);
        if (rc == 0)
            PASS();
        else
            FAIL("epoll_ctl ADD on a sysfs attribute (cubic 3862484162)");
        if (afd >= 0)
            close(afd);
        if (ep >= 0)
            close(ep);
    }

    /* A missing name under the subtree we own stays ENOENT, not a fall-through
     * (nothing in the sysroot carries it either, but the answer is ours).
     */
    TEST("a missing device under /sys/bus/usb is ENOENT");
    EXPECT_ERRNO(open("/sys/bus/usb/devices/9-9/idVendor", O_RDONLY), ENOENT,
                 "missing owned name should be ENOENT");

    /* F2: fchdir onto a synthetic /sys directory is contained */

    TEST("fchdir onto /sys/bus/usb/devices keeps the guest cwd");
    {
        int fd = open("/sys/bus/usb/devices", O_RDONLY | O_DIRECTORY);
        char cwd[256];
        if (fd < 0) {
            FAIL("open /sys/bus/usb/devices O_DIRECTORY");
        } else if (fchdir(fd) < 0) {
            FAIL("fchdir onto /sys/bus/usb/devices");
            close(fd);
        } else if (!getcwd(cwd, sizeof(cwd))) {
            FAIL("getcwd after fchdir");
            close(fd);
        } else if (strcmp(cwd, "/sys/bus/usb/devices") != 0) {
            FAIL("getcwd leaked the scratch tree location");
            close(fd);
        } else {
            PASS();
            close(fd);
        }
    }

    /* cwd is /sys/bus/usb/devices from here on. */

    TEST("a relative create against the /sys cwd cannot write the tree");
    EXPECT_ERRNO(open("intruder", O_WRONLY | O_CREAT, 0644), EACCES,
                 "relative O_CREAT should be refused, not land in the tree");

    TEST("fstatfs of a fd opened at the /sys cwd reports sysfs");
    {
        int fd = open(".", O_RDONLY | O_DIRECTORY);
        struct statfs sfs;
        if (fd < 0) {
            FAIL("open . at /sys cwd");
        } else if (fstatfs(fd, &sfs) < 0) {
            FAIL("fstatfs");
            close(fd);
        } else if ((unsigned) sfs.f_type != SYSFS_MAGIC) {
            FAIL("fstatfs did not report SYSFS_MAGIC (leaked /tmp fs)");
            close(fd);
        } else {
            PASS();
            close(fd);
        }
    }

    TEST("a relative walk against the /sys cwd reaches the attribute");
    {
        ssize_t n = read_file("1-1/idVendor", buf, sizeof(buf));
        if (n > 0 && strcmp(buf, "1d6b\n") == 0)
            PASS();
        else
            FAIL("relative 1-1/idVendor against the /sys cwd");
    }

    /* Linux refuses to remove or rename a final '..' (do_rmdir and do_renameat2
     * in fs/namei.c), whatever it resolves to.
     */
    TEST("rmdir and rename of /dev/bus/.. leave /dev in place");
    {
        struct stat st;
        if (rmdir("/dev/bus/..") == 0 ||
            rename("/dev/bus/..", "/dev-moved") == 0)
            FAIL("a final '..' out of /dev/bus was acted on");
        else if (stat("/dev", &st) != 0 || !S_ISDIR(st.st_mode))
            FAIL("stat(\"/dev\")");
        else
            PASS();
    }

    /* path_translate_at runs usb_sysfs_resolve_dev_climb before
     * usb_sysfs_resolve_guest_path, which applies a '..' after a subsystem link
     * to the link's target.
     */
    TEST(
        "a climb out of /dev/bus through a subsystem link reaches the sysroot");
    {
        ssize_t n = read_file(
            "/dev/bus/../../sys/bus/usb/devices/1-1/"
            "subsystem/../../class/net/eth0/address",
            buf, sizeof(buf));
        if (n < 0 || strcmp(buf, "02:42:ac:11:00:02\n") != 0)
            FAIL("read /sys/class/net/eth0/address through the climb");
        else
            PASS();
    }

    SUMMARY("test-usb-sysfs-sysroot");
    return fails ? 1 : 0;
}
