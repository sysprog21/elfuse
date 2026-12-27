/*
 * The DRM render node, /dev/dri/renderD128
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * With no argument, the cases whose answers were measured on Linux 7.3 with a
 * virtio-gpu that offers the venus capset; they run there and under elfuse.
 * With "model", also the cases that need tests/render-model.py behind the node
 * to see what reached the renderer. "slow" is the cases of that server that
 * wait for seconds. The other words name one case each, for a different server:
 * "none" for no renderer and a sysroot with a /dev/dri of its own, "virgl" and
 * "refused" for the modes of render-model.py. "after-exec" is what a case here
 * executes.
 */

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define NODE "/dev/dri/renderD128"
#define BLOB_SIZE 65536u
#define CAPSET_VENUS 4

/* The virtgpu_drm.h of the oldest supported toolchain has no blobs. */
struct version {
    int major, minor, patch;
    size_t name_len;
    char *name;
    size_t date_len;
    char *date;
    size_t desc_len;
    char *desc;
};
struct cap {
    uint64_t capability, value;
};
struct gem_close {
    uint32_t handle, pad;
};
struct prime {
    uint32_t handle, flags;
    int32_t fd;
};
struct map {
    uint64_t offset;
    uint32_t handle, pad;
};
struct exec {
    uint32_t flags, size;
    uint64_t command, bo_handles;
    uint32_t num_bo_handles;
    int32_t fence_fd;
    uint32_t ring_idx, syncobj_stride, num_in, num_out;
    uint64_t in, out;
};
struct param {
    uint64_t param, value;
};
struct info {
    uint32_t bo, res, size, blob_mem;
};
struct caps {
    uint32_t id, version;
    uint64_t addr;
    uint32_t size, pad;
};
struct blob {
    uint32_t mem, flags, bo, res;
    uint64_t size;
    uint32_t pad, cmd_size;
    uint64_t cmd, id;
};
struct context {
    uint32_t num, pad;
    uint64_t params;
};

#define IOC_VERSION _IOWR('d', 0x00, struct version)
#define IOC_GEM_CLOSE _IOW('d', 0x09, struct gem_close)
#define IOC_GET_CAP _IOWR('d', 0x0c, struct cap)
#define IOC_HANDLE_TO_FD _IOWR('d', 0x2d, struct prime)
#define IOC_FD_TO_HANDLE _IOWR('d', 0x2e, struct prime)
#define IOC_MAP _IOWR('d', 0x41, struct map)
#define IOC_EXEC _IOWR('d', 0x42, struct exec)
#define IOC_GETPARAM _IOWR('d', 0x43, struct param)
#define IOC_INFO _IOWR('d', 0x45, struct info)
#define IOC_GET_CAPS _IOWR('d', 0x49, struct caps)
#define IOC_CREATE_BLOB _IOWR('d', 0x4a, struct blob)
#define IOC_CONTEXT_INIT _IOWR('d', 0x4b, struct context)
#define IOC_SYNCOBJ_CREATE _IOWR('d', 0xbf, struct gem_close)
#define IOC_DMABUF_SYNC _IOW('b', 0, uint64_t)
#define IOC_DMABUF_NAME_A _IOW('b', 1, uint32_t)
#define IOC_DMABUF_NAME_B _IOW('b', 1, uint64_t)

#define FENCE_IN 1
#define FENCE_OUT 2
#define ON_RING 4

static int open_node(void)
{
    int fd = open(NODE, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror("open " NODE);
        exit(1);
    }
    return fd;
}

static int init_context(int fd)
{
    uint64_t params[] = {1, CAPSET_VENUS, 2, 64, 3, 0};
    struct context ctx = {.num = 3, .params = (uintptr_t) params};
    return ioctl(fd, IOC_CONTEXT_INIT, &ctx);
}

/* An open with a context, as Mesa makes one. */
static int open_context(void)
{
    int fd = open_node();
    if (init_context(fd) < 0) {
        perror("CONTEXT_INIT");
        exit(1);
    }
    return fd;
}

static uint32_t create_blob(int fd, uint32_t *res)
{
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE};
    if (ioctl(fd, IOC_CREATE_BLOB, &blob) < 0)
        return 0;
    if (res)
        *res = blob.res;
    return blob.bo;
}

static int blob_error(int fd, struct blob blob)
{
    return ioctl(fd, IOC_CREATE_BLOB, &blob) < 0 ? errno : 0;
}

static uint64_t map_offset(int fd, uint32_t bo)
{
    struct map map = {.handle = bo};
    return ioctl(fd, IOC_MAP, &map) < 0 ? 0 : map.offset;
}

static uint32_t *map_blob(int fd, uint32_t bo)
{
    void *p = mmap(NULL, BLOB_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                   (off_t) map_offset(fd, bo));
    return p == MAP_FAILED ? NULL : p;
}

static int map_error(int fd, size_t len, uint64_t offset)
{
    void *p = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, (off_t) offset);
    if (p == MAP_FAILED)
        return errno;
    munmap(p, len);
    return 0;
}

static int gem_close(int fd, uint32_t bo)
{
    struct gem_close arg = {.handle = bo};
    return ioctl(fd, IOC_GEM_CLOSE, &arg);
}

static int export_mode(int fd, uint32_t bo, uint32_t flags)
{
    struct prime arg = {.handle = bo, .flags = flags};
    return ioctl(fd, IOC_HANDLE_TO_FD, &arg) < 0 ? -1 : arg.fd;
}

static int export_blob(int fd, uint32_t bo)
{
    return export_mode(fd, bo, O_CLOEXEC | O_RDWR);
}

/* The handle, or 0 with errno set. */
static uint32_t import_blob(int fd, int dmabuf)
{
    struct prime arg = {.fd = dmabuf};
    return ioctl(fd, IOC_FD_TO_HANDLE, &arg) < 0 ? 0 : arg.handle;
}

/* Submit on ring 0, the one that is no Vulkan queue.
 *
 * Returns the fence, 0 without FENCE_OUT, or -1.
 */
static int submit(int fd, uint32_t flags, const void *cmd, uint32_t len, int in)
{
    struct exec exec = {.flags = flags | ON_RING,
                        .size = len,
                        .command = (uintptr_t) cmd,
                        .fence_fd = in};
    if (ioctl(fd, IOC_EXEC, &exec) < 0)
        return -1;
    return flags & FENCE_OUT ? exec.fence_fd : 0;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool readable(int fd, int timeout_ms)
{
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    return poll(&pfd, 1, timeout_ms) == 1 && (pfd.revents & POLLIN);
}

static bool link_ends(const char *path, const char *tail)
{
    char target[256];
    ssize_t n = readlink(path, target, sizeof(target) - 1);
    if (n < 0)
        return false;
    target[n] = '\0';
    size_t len = strlen(tail);
    return (size_t) n >= len && !strcmp(target + n - len, tail);
}

static int get_param(int fd, uint64_t param)
{
    uint32_t value[2] = {0, 0xdead};
    struct param arg = {.param = param, .value = (uintptr_t) value};
    if (ioctl(fd, IOC_GETPARAM, &arg) < 0)
        return -errno;
    return value[1] == 0xdead ? (int) value[0] : -1000;
}

static bool fd_link(int fd, char *out, size_t size)
{
    char path[32];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    memset(out, 0, size);
    return readlink(path, out, size - 1) > 0;
}

/* The errno of each vector call on @fd with no entries, 0 for success: at the
 * file's position, then at offset 0. Whether splice, sendfile and fallocate all
 * refuse @fd. None of the three files has the operation; @mode_err is what the
 * open's mode answers first when the file is not open for writing.
 */
static bool no_bulk_transfer(int fd, int mode_err)
{
    int ends[2], file = memfd_create("bulk", 0);
    if (file < 0 || pipe(ends) < 0)
        return false;
    bool ok = write(ends[1], "ab", 2) == 2 && write(file, "ab", 2) == 2 &&
              lseek(file, 0, SEEK_SET) == 0;
    int got[] = {
        splice(fd, NULL, ends[1], NULL, 1, SPLICE_F_NONBLOCK) < 0 ? errno : 0,
        sendfile(file, fd, NULL, 1) < 0 ? errno : 0,
        splice(ends[0], NULL, fd, NULL, 1, SPLICE_F_NONBLOCK) < 0 ? errno : 0,
        sendfile(fd, file, NULL, 1) < 0 ? errno : 0,
        fallocate(fd, 0, 0, 4096) < 0 ? errno : 0,
        splice(fd, NULL, ends[0], NULL, 1, SPLICE_F_NONBLOCK) < 0 ? errno : 0,
        splice(ends[1], NULL, fd, NULL, 1, SPLICE_F_NONBLOCK) < 0 ? errno : 0,
        vmsplice(fd, &(struct iovec) {"x", 1}, 1, SPLICE_F_NONBLOCK) < 0 ? errno
                                                                         : 0,
    };
    off_t at = 0;
    if (!mode_err && (sendfile(fd, file, &at, 1) >= 0 || errno != EINVAL))
        ok = false;
    int out = mode_err ? mode_err : EINVAL;
    int want[] = {
        EINVAL, EINVAL, out,   out, mode_err ? mode_err : ENODEV,
        EBADF,  EBADF,  EBADF,
    };
    close(ends[0]);
    close(ends[1]);
    close(file);
    return ok && !memcmp(got, want, sizeof(got));
}

/* Whether FIONBIO sets the flag that F_GETFL reports, and FIOASYNC is refused:
 * the kernel answers both itself, and none of the files has a fasync operation.
 */
static bool flag_ioctls(int fd)
{
    int on = 1, off = 0;
    bool ok =
        ioctl(fd, FIONBIO, &on) == 0 && (fcntl(fd, F_GETFL) & O_NONBLOCK) &&
        ioctl(fd, FIONBIO, &off) == 0 && !(fcntl(fd, F_GETFL) & O_NONBLOCK);
    return ok && ioctl(fd, FIOASYNC, &on) < 0 && errno == ENOTTY &&
           ioctl(fd, FIOASYNC, &off) == 0;
}

static long fs_type(int fd)
{
    struct statfs fs;
    return fstatfs(fd, &fs) == 0 ? (long) fs.f_type : -1;
}

/* What poll reports of @fd when asked for everything, or -1 unless select
 * agrees with it. select's third set stands for POLLPRI, which none of the
 * files has.
 */
static int poll_bits(int fd)
{
    struct pollfd pfd = {.fd = fd, .events = POLLIN | POLLOUT | POLLPRI};
    struct timeval zero = {0};
    fd_set r, w, x;
    FD_ZERO(&r);
    FD_ZERO(&w);
    FD_ZERO(&x);
    FD_SET(fd, &r);
    FD_SET(fd, &w);
    FD_SET(fd, &x);
    if (poll(&pfd, 1, 0) < 0 || select(fd + 1, &r, &w, &x, &zero) < 0)
        return -1;
    int seen = (FD_ISSET(fd, &r) ? POLLIN : 0) |
               (FD_ISSET(fd, &w) ? POLLOUT : 0) |
               (FD_ISSET(fd, &x) ? POLLPRI : 0);
    return seen == pfd.revents ? seen : -1;
}

static sigjmp_buf after_fault;

static void on_fault(int sig)
{
    (void) sig;
    siglongjmp(after_fault, 1);
}

static bool store_faults(volatile uint32_t *place)
{
    struct sigaction act = {.sa_handler = on_fault}, old;
    sigaction(SIGSEGV, &act, &old);
    volatile bool faulted = true;
    if (sigsetjmp(after_fault, 1) == 0) {
        *place = 0xbad;
        faulted = false;
    }
    sigaction(SIGSEGV, &old, NULL);
    return faulted;
}

/* A dma-buf and a fence have no open operation, so only O_PATH reopens one, and
 * what that gives is still the same file.
 */
static bool cannot_reopen(int fd)
{
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    if (open(link, O_RDONLY) >= 0 || errno != ENXIO)
        return false;
    char name[64], other[64];
    int path = open(link, O_PATH);
    snprintf(link, sizeof(link), "/proc/self/fd/%d", path);
    bool ok = path >= 0 && open(link, O_RDWR) < 0 && errno == ENXIO &&
              fd_link(fd, name, sizeof(name)) &&
              fd_link(path, other, sizeof(other)) && !strcmp(name, other) &&
              fs_type(path) == fs_type(fd);
    close(path);
    return ok;
}

static bool empty_vectors(int fd, int rd, int wr, int rd_at, int wr_at)
{
    struct iovec none = {0};
    int got[] = {
        readv(fd, &none, 0) < 0 ? errno : 0,
        preadv2(fd, &none, 0, -1, 0) < 0 ? errno : 0,
        writev(fd, &none, 0) < 0 ? errno : 0,
        pwritev2(fd, &none, 0, -1, 0) < 0 ? errno : 0,
        preadv(fd, &none, 0, 0) < 0 ? errno : 0,
        preadv2(fd, &none, 0, 0, 0) < 0 ? errno : 0,
        pwritev(fd, &none, 0, 0) < 0 ? errno : 0,
        pwritev2(fd, &none, 0, 0, 0) < 0 ? errno : 0,
    };
    int want[] = {rd, rd, wr, wr, rd_at, rd_at, wr_at, wr_at};
    return !memcmp(got, want, sizeof(got));
}

/* What libdrm reads to find the device. */
static void test_names(void)
{
    struct stat st;
    TEST("node is char 226:128");
    EXPECT_TRUE(stat(NODE, &st) == 0 && S_ISCHR(st.st_mode) &&
                    st.st_rdev == makedev(226, 128),
                "wrong stat");

    TEST("root owns the names");
    struct stat dri_st = {0}, sys_st = {0};
    EXPECT_TRUE(st.st_uid == 0 && stat("/dev/dri", &dri_st) == 0 &&
                    dri_st.st_uid == 0 && dri_st.st_gid == 0 &&
                    stat("/sys/dev/char/226:128/uevent", &sys_st) == 0 &&
                    sys_st.st_uid == 0 && sys_st.st_gid == 0,
                "another owner");

    TEST("/dev/dri lists the node");
    bool listed = false;
    DIR *dir = opendir("/dev/dri");
    for (struct dirent *ent; dir && (ent = readdir(dir));)
        listed |= !strcmp(ent->d_name, "renderD128") && ent->d_type == DT_CHR;
    if (dir)
        closedir(dir);
    EXPECT_TRUE(listed, "not listed as a character device");

    TEST("a name that leaves /dev/dri");
    int again = open("/dev/dri/../dri/renderD128", O_RDWR);
    struct stat null = {0};
    EXPECT_TRUE(
        stat("/dev/null", &null) == 0 && stat("/dev/dri/../null", &st) == 0 &&
            st.st_rdev == null.st_rdev && get_param(again, 3) == 1 &&
            stat("/dev/dri/..", &st) == 0 && S_ISDIR(st.st_mode) &&
            stat(NODE "/../renderD128", &st) < 0 && errno == ENOTDIR &&
            stat("/dev/dri/none/../renderD128", &st) < 0 && errno == ENOENT,
        "wrong answer");
    close(again);

    TEST("statfs names the filesystem of /dev");
    struct statfs fs1 = {0}, fs2 = {0};
    int listing = open("/dev/dri", O_RDONLY);
    EXPECT_TRUE(statfs(NODE, &fs1) == 0 && fs1.f_type == 0x01021994 &&
                    statfs("/dev/dri", &fs2) == 0 && fs2.f_type == 0x01021994 &&
                    fs_type(listing) == 0x01021994,
                "want TMPFS_MAGIC");
    close(listing);

    TEST("sysfs names the device");
    EXPECT_TRUE(
        link_ends("/sys/dev/char/226:128", "/drm/renderD128") &&
            link_ends("/sys/dev/char/226:128/subsystem", "/class/drm") &&
            link_ends("/sys/dev/char/226:128/device/subsystem",
                      "/bus/platform") &&
            stat("/sys/dev/char/226:128/device/drm", &st) == 0,
        "wrong links");

    TEST("sysfs uevent");
    char text[256] = "";
    int fd = open("/sys/dev/char/226:128/uevent", O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof(text) - 1);
    close(fd);
    EXPECT_TRUE(n > 0 && strstr(text, "DEVNAME=dri/renderD128\n"), text);

    TEST("O_PATH descriptors keep the names");
    char link[64] = "", dir_link[64] = "";
    int node = open(NODE, O_PATH), dri = open("/dev/dri", O_PATH);
    int below = openat(dri, "renderD128", O_PATH);
    EXPECT_TRUE(fstat(node, &st) == 0 && st.st_rdev == makedev(226, 128) &&
                    fstat(below, &st) == 0 && st.st_rdev == makedev(226, 128) &&
                    fd_link(node, link, sizeof(link)) && !strcmp(link, NODE) &&
                    fd_link(dri, dir_link, sizeof(dir_link)) &&
                    !strcmp(dir_link, "/dev/dri"),
                link);
    TEST("a node reopened through /proc is a new open");
    snprintf(link, sizeof(link), "/proc/self/fd/%d", node);
    again = open(link, O_RDWR);
    EXPECT_EQ(get_param(again, 3), 1, "want RESOURCE_BLOB");
    close(again);
    close(below);
    close(dri);
    close(node);

    TEST("node is no directory");
    EXPECT_TRUE(open(NODE, O_RDONLY | O_DIRECTORY) < 0 && errno == ENOTDIR &&
                    open(NODE "/x", O_RDONLY) < 0 && errno == ENOTDIR,
                "want ENOTDIR");
}

static void on_alarm(int sig)
{
    (void) sig;
}

static void test_file_operations(int fd)
{
    char byte = 0;
    struct stat st;

    TEST("fstat of the open node");
    EXPECT_TRUE(fstat(fd, &st) == 0 && st.st_rdev == makedev(226, 128),
                "wrong st_rdev");
    TEST("the open node's link and filesystem");
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    EXPECT_TRUE(stat(link, &st) == 0 && S_ISCHR(st.st_mode) &&
                    st.st_rdev == makedev(226, 128) &&
                    fs_type(fd) == 0x01021994,
                "wrong stat or statfs");
    TEST("an O_PATH open through the node's link");
    struct stat via;
    int path = open(link, O_PATH);
    snprintf(link, sizeof(link), "/proc/self/fd/%d", path);
    EXPECT_TRUE(fstat(path, &st) == 0 && S_ISCHR(st.st_mode) &&
                    st.st_rdev == makedev(226, 128) && stat(link, &via) == 0 &&
                    S_ISCHR(via.st_mode) && via.st_rdev == st.st_rdev,
                "not the node");
    close(path);
    TEST("write");
    EXPECT_ERRNO(write(fd, &byte, 1), EINVAL, "want EINVAL");
    TEST("the node moves no bytes in bulk");
    EXPECT_TRUE(no_bulk_transfer(fd, 0), "wrong errno");
    TEST("FIONBIO and FIOASYNC on the node");
    EXPECT_TRUE(flag_ioctls(fd), "wrong answer");
    TEST("poll has no event");
    EXPECT_EQ(poll_bits(fd), 0, "want none, writable included");
    TEST("nonblocking read");
    fcntl(fd, F_SETFL, O_NONBLOCK);
    EXPECT_TRUE(read(fd, &byte, 1) < 0 && errno == EAGAIN &&
                    pread(fd, &byte, 1, 0) < 0 && errno == EAGAIN &&
                    pread(fd, &byte, 1, -1) < 0 && errno == EINVAL,
                "want EAGAIN");
    TEST("a read looks for an event before its buffer");
    EXPECT_TRUE(read(fd, &byte, 0) < 0 && errno == EAGAIN &&
                    pread(fd, &byte, 0, 0) < 0 && errno == EAGAIN &&
                    read(fd, (void *) 8, 1) < 0 && errno == EAGAIN,
                "want EAGAIN");
    fcntl(fd, F_SETFL, 0);
    TEST("a blocking read waits for an event");
    struct sigaction act = {.sa_handler = on_alarm}, old;
    struct itimerval soon = {.it_value.tv_usec = 200000};
    sigaction(SIGALRM, &act, &old);
    setitimer(ITIMER_REAL, &soon, NULL);
    EXPECT_ERRNO(read(fd, &byte, 1), EINTR, "want EINTR from the timer");
    sigaction(SIGALRM, &old, NULL);
    TEST("vectors with no entries");
    EXPECT_TRUE(empty_vectors(fd, 0, EINVAL, 0, EINVAL), "wrong errno");
    TEST("lseek");
    EXPECT_TRUE(lseek(fd, 0, SEEK_END) == 0 && lseek(fd, 0, 4) == 0 &&
                    lseek(fd, 0, 5) < 0 && errno == EINVAL,
                "want 0, and EINVAL past SEEK_MAX");
}

static bool shared_map_refused(int fd, int prot)
{
    void *view = mmap(NULL, BLOB_SIZE, prot, MAP_SHARED, fd, 0);
    if (view == MAP_FAILED)
        return errno == EACCES;
    munmap(view, BLOB_SIZE);
    return false;
}

/* The mode the node was opened with, which Mesa never restricts. */
static void test_open_mode(void)
{
    char byte = 0;
    struct iovec iov = {&byte, 1};
    int rd = open(NODE, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    int wr = open(NODE, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    TEST("write to a read-only open");
    EXPECT_TRUE(write(rd, &byte, 1) < 0 && errno == EBADF &&
                    pwrite(rd, &byte, 1, 0) < 0 && errno == EBADF &&
                    writev(rd, &iov, 1) < 0 && errno == EBADF,
                "want EBADF");
    TEST("read from a write-only open");
    EXPECT_TRUE(read(wr, &byte, 1) < 0 && errno == EBADF &&
                    pread(wr, &byte, 1, 0) < 0 && errno == EBADF &&
                    readv(wr, &iov, 1) < 0 && errno == EBADF,
                "want EBADF");
    TEST("readv checks the vector, not its buffers");
    struct iovec none[] = {{&byte, 0}, {NULL, 0}};
    struct iovec bad[] = {{&byte, 1}, {(void *) 16, 8}};
    struct iovec negative = {&byte, (size_t) -1};
    EXPECT_TRUE(readv(rd, bad, 2) < 0 && errno == EAGAIN &&
                    preadv(rd, bad, 2, 0) < 0 && errno == EAGAIN &&
                    readv(rd, none, 2) == 0 && readv(rd, none, 1) == 0 &&
                    preadv(rd, none, 1, 0) == 0 &&
                    readv(rd, &negative, 1) < 0 && errno == EINVAL,
                "want EAGAIN, 0 for no bytes, EINVAL for a negative length");
    TEST("sendfile asks both modes first, then the count");
    int file = memfd_create("ends", 0);
    EXPECT_TRUE(sendfile(file, wr, NULL, 1) < 0 && errno == EBADF &&
                    sendfile(rd, file, NULL, 1) < 0 && errno == EBADF &&
                    sendfile(rd, file, NULL, 0) < 0 && errno == EBADF &&
                    sendfile(file, rd, NULL, 0) == 0,
                "want EBADF, then 0");
    TEST("an empty sendfile from a negative offset");
    off_t below = -1;
    EXPECT_TRUE(sendfile(wr, file, &below, 0) < 0 && errno == EINVAL,
                "want EINVAL");
    close(file);
    TEST("mmap asks the open's mode first");
    EXPECT_TRUE(shared_map_refused(rd, PROT_READ | PROT_WRITE) &&
                    shared_map_refused(wr, PROT_READ),
                "want EACCES");
    TEST("a read-only open maps for reading");
    uint32_t bo = init_context(rd) == 0 ? create_blob(rd, NULL) : 0;
    void *view = mmap(NULL, BLOB_SIZE, PROT_READ, MAP_SHARED, rd,
                      (off_t) map_offset(rd, bo));
    EXPECT_TRUE(view != MAP_FAILED &&
                    mprotect(view, BLOB_SIZE, PROT_READ | PROT_WRITE) < 0 &&
                    errno == EACCES,
                "refused, or mprotect made it writable");
    TEST("a store through a read-only mapping of the node");
    int both = open_context();
    bo = create_blob(both, NULL);
    volatile uint32_t *mem = map_blob(both, bo);
    volatile uint32_t *seen = mmap(NULL, BLOB_SIZE, PROT_READ, MAP_SHARED, both,
                                   (off_t) map_offset(both, bo));
    EXPECT_TRUE(mem && seen != MAP_FAILED && store_faults(seen) && mem[0] == 0,
                "it reached the blob");
    close(both);
    TEST("an occupied address outranks the open's mode");
    EXPECT_TRUE(mmap(view, BLOB_SIZE, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_FIXED_NOREPLACE, rd, 0) == MAP_FAILED &&
                    errno == EEXIST,
                "want EEXIST");
    close(rd);
    close(wr);
}

static int get_caps(int fd, struct caps caps, void *buf)
{
    caps.addr = (uintptr_t) buf;
    return ioctl(fd, IOC_GET_CAPS, &caps) < 0 ? errno : 0;
}

static void test_queries(int fd)
{
    char name[16] = "";
    struct version version = {.name_len = 6, .name = name};
    TEST("VERSION");
    EXPECT_TRUE(ioctl(fd, IOC_VERSION, &version) == 0 && version.major == 0 &&
                    version.minor == 1 && version.name_len == 10 &&
                    !strcmp(name, "virtio"),
                "want virtio_gpu 0.1, cut at the buffer");
    TEST("VERSION, bad pointer");
    EXPECT_ERRNO(ioctl(fd, IOC_VERSION, (void *) 8), EFAULT, "want EFAULT");
    TEST("unknown DRM request");
    EXPECT_ERRNO(ioctl(fd, _IO('d', 0x5f), 0), EINVAL, "want EINVAL");
    TEST("not a DRM request");
    EXPECT_ERRNO(ioctl(fd, _IO('x', 1), 0), ENOTTY, "want ENOTTY");

    struct cap cap = {.capability = 5};
    TEST("GET_CAP PRIME");
    EXPECT_TRUE(ioctl(fd, IOC_GET_CAP, &cap) == 0 && cap.value == 3, "want 3");
    TEST("GET_CAP, unknown");
    cap.capability = 0x99;
    EXPECT_ERRNO(ioctl(fd, IOC_GET_CAP, &cap), EOPNOTSUPP, "want EOPNOTSUPP");

    /* A kernel has syncobjs on this driver or not; Mesa asks and copes. */
    TEST("syncobj capability is true");
    struct gem_close syncobj = {0};
    cap.capability = 0x13;
    bool answered = ioctl(fd, IOC_GET_CAP, &cap) == 0;
    bool works = ioctl(fd, IOC_SYNCOBJ_CREATE, &syncobj) == 0;
    EXPECT_TRUE(
        answered && cap.value == works && (works || errno == EOPNOTSUPP),
        "capability and ioctl disagree");

    TEST("GETPARAM");
    bool features = true;
    for (int param = 1; param <= 6; param++)
        features &= get_param(fd, (uint64_t) param) == 1;
    EXPECT_TRUE(features && get_param(fd, 9) == 0x4000 &&
                    (get_param(fd, 7) & (1 << CAPSET_VENUS)),
                "wrong value");
    TEST("GETPARAM, unknown");
    EXPECT_TRUE(get_param(fd, 0) == -EINVAL && get_param(fd, 99) == -EINVAL,
                "want EINVAL");

    uint32_t caps[64], cut[2] = {0, 0xdead};
    TEST("GET_CAPS venus");
    EXPECT_EQ(get_caps(fd, (struct caps) {4, 0, 0, sizeof(caps), 0}, caps), 0,
              "refused");
    TEST("GET_CAPS into a short buffer");
    EXPECT_TRUE(get_caps(fd, (struct caps) {4, 0, 0, 4, 0}, cut) == 0 &&
                    cut[0] == caps[0] && cut[1] == 0xdead,
                "wrote past the size");
    TEST("GET_CAPS errors");
    EXPECT_TRUE(
        get_caps(fd, (struct caps) {4, 9, 0, 160, 0}, caps) == EINVAL &&
            get_caps(fd, (struct caps) {9, 0, 0, 160, 0}, caps) == EINVAL &&
            get_caps(fd, (struct caps) {4, 0, 0, 0, 0}, caps) == EINVAL &&
            get_caps(fd, (struct caps) {4, 0, 0, 160, 0}, (void *) 8) == EFAULT,
        "wrong errno");
}

/* drm_ioctl.c keeps its other commands from a render node with EACCES, which is
 * how libdrm learns that the node is no master. A number without a command is
 * EINVAL.
 */
static void test_core_commands(int fd)
{
    static const uint8_t refused[] = {0x01, 0x05, 0x0b, 0x0d, 0x11,
                                      0x1e, 0x27, 0x3c, 0x3f, 0xa0,
                                      0xbe, 0xc6, 0xc9, 0xce, 0xd0};
    static const uint8_t unknown[] = {0x03, 0x08, 0x20, 0x40, 0x4c, 0x9f, 0xd2};
    char arg[16];
    bool ok = true;
    for (size_t i = 0; i < sizeof(refused); i++) {
        memset(arg, 0, sizeof(arg));
        ok &= ioctl(fd, _IOC(_IOC_READ | _IOC_WRITE, 'd', refused[i], 16),
                    arg) < 0 &&
              errno == EACCES;
    }
    for (size_t i = 0; i < sizeof(unknown); i++) {
        memset(arg, 0, sizeof(arg));
        ok &= ioctl(fd, _IOC(_IOC_READ | _IOC_WRITE, 'd', unknown[i], 16),
                    arg) < 0 &&
              errno == EINVAL;
    }
    TEST("core commands closed to a render node");
    EXPECT_TRUE(ok, "want EACCES, and EINVAL for no command");
}

static int context_error(uint32_t num, const uint64_t *params)
{
    int fd = open_node();
    struct context ctx = {.num = num, .params = (uintptr_t) params};
    int err = ioctl(fd, IOC_CONTEXT_INIT, &ctx) < 0 ? errno : 0;
    close(fd);
    return err;
}

static void test_context(void)
{
    TEST("CONTEXT_INIT errors");
    EXPECT_TRUE(
        context_error(2, (uint64_t[]) {1, 4, 1, 4}) == EINVAL &&
            context_error(2, (uint64_t[]) {1, 4, 3, 1}) == EINVAL &&
            context_error(2, (uint64_t[]) {1, 4, 3, 0}) == 0 &&
            context_error(3, (uint64_t[]) {1, 4, 3, 0, 3, 0}) == 0 &&
            context_error(3, (uint64_t[]) {1, 4, 3, 5, 2, 3}) == 0 &&
            context_error(3, (uint64_t[]) {1, 4, 2, 3, 3, 9}) == EINVAL &&
            context_error(3, (uint64_t[]) {1, 4, 2, 64, 3, -1}) == 0 &&
            context_error(4, (uint64_t[]) {1, 4, 2, 3, 3, 1, 3, 1}) == EINVAL &&
            context_error(2, (uint64_t[]) {1, 4, 2, 65}) == EINVAL &&
            context_error(1, (uint64_t[]) {99, 0}) == EINVAL &&
            context_error(99, NULL) == EINVAL &&
            context_error(1, (uint64_t *) 8) == EFAULT,
        "wrong errno");
    TEST("CONTEXT_INIT debug names");

    /* A name with no end in its first 64 bytes is cut, unless one of them
     * cannot be read.
     */
    long page = sysconf(_SC_PAGESIZE);
    char *text = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (text == MAP_FAILED || munmap(text + page, page) < 0) {
        FAIL("mmap failed");
    } else {
        memset(text, 'a', page);
        uint64_t end = (uintptr_t) text + page, name = (uintptr_t) "a";
        EXPECT_TRUE(
            context_error(2, (uint64_t[]) {1, 4, 4, end - 64}) == 0 &&
                context_error(2, (uint64_t[]) {1, 4, 4, end - 63}) == EFAULT &&
                context_error(2, (uint64_t[]) {1, 4, 4, 0}) == EFAULT &&
                context_error(3, (uint64_t[]) {1, 4, 4, name, 4, 8}) == EINVAL,
            "wrong errno");
        munmap(text, page);
    }
    TEST("a second CONTEXT_INIT");
    int fd = open_context();
    EXPECT_ERRNO(init_context(fd), EEXIST, "want EEXIST");
    close(fd);
}

static void test_blobs(int fd)
{
    TEST("CREATE_BLOB errors");
    EXPECT_TRUE(
        blob_error(fd, (struct blob) {.mem = 2, .flags = 1, .size = 4096}) ==
                EINVAL &&
            blob_error(fd, (struct blob) {.mem = 0, .size = BLOB_SIZE}) ==
                EINVAL &&
            blob_error(fd, (struct blob) {.mem = 4, .size = BLOB_SIZE}) ==
                EINVAL &&
            blob_error(
                fd, (struct blob) {.mem = 2, .flags = 8, .size = BLOB_SIZE}) ==
                EINVAL &&
            blob_error(fd,
                       (struct blob) {.mem = 1, .id = 1, .size = BLOB_SIZE}) ==
                EINVAL,
        "want EINVAL");

    TEST("a blob larger than the node's offsets");
    EXPECT_EQ(blob_error(
                  fd, (struct blob) {.mem = 2, .flags = 1, .size = 1ull << 40}),
              ENOSPC, "want ENOSPC");

    uint32_t res = 0, first = create_blob(fd, &res);
    uint32_t second = create_blob(fd, NULL);
    TEST("handles count from 1");
    EXPECT_TRUE(first == 1 && second == 2, "wrong handles");
    TEST("RESOURCE_INFO");
    struct info info = {.bo = first};
    EXPECT_TRUE(ioctl(fd, IOC_INFO, &info) == 0 && info.res == res &&
                    info.size == BLOB_SIZE && info.blob_mem == 2,
                "wrong info");
    TEST("GEM_CLOSE");
    EXPECT_TRUE(gem_close(fd, first) == 0 && gem_close(fd, first) < 0 &&
                    errno == EINVAL,
                "want 0, then EINVAL");
    TEST("an argument is copied only as the command says");
    uint32_t *fixed = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fixed[0] = create_blob(fd, NULL);
    mprotect(fixed, 4096, PROT_READ);
    EXPECT_EQ(ioctl(fd, _IOWR('d', 0x09, struct gem_close), fixed), 0,
              "GEM_CLOSE wrote to its argument");
    munmap(fixed, 4096);
    TEST("a failed command still returns its argument");
    struct version version = {.name_len = 1, .name = (char *) 8};
    EXPECT_TRUE(ioctl(fd, IOC_VERSION, &version) < 0 && errno == EFAULT &&
                    version.name_len == strlen("virtio_gpu"),
                "want EFAULT and the full length");
    TEST("a closed handle is unknown");
    struct map map = {.handle = first};
    info.bo = first;
    EXPECT_TRUE(ioctl(fd, IOC_INFO, &info) < 0 && errno == ENOENT &&
                    ioctl(fd, IOC_MAP, &map) < 0 && errno == ENOENT,
                "want ENOENT");
    TEST("the lowest number is reused");
    first = create_blob(fd, NULL);
    EXPECT_EQ(first, 1, "want 1");
    TEST("handles keep their numbers past a hundred");
    bool in_order = true;
    for (uint32_t want = 3; want <= 150; want++)
        in_order &= create_blob(fd, NULL) == want;
    gem_close(fd, 70);
    EXPECT_TRUE(
        in_order && create_blob(fd, NULL) == 70 && create_blob(fd, NULL) == 151,
        "wrong handles");
    for (uint32_t bo = 1; bo <= 151; bo++)
        gem_close(fd, bo);
}

/* Whether @view shows a store through @mem, or was refused with ENOMEM as
 * elfuse refuses a place that no 16 KiB host page can map.
 */
static bool shared_or_refused(void *view, uint32_t *mem)
{
    if (view == MAP_FAILED)
        return errno == ENOMEM;
    mem[3]++;
    return ((volatile uint32_t *) view)[3] == mem[3];
}

static void test_shared_places(int fd)
{
    uint32_t bo = create_blob(fd, NULL);
    uint32_t *mem = map_blob(fd, bo), *moved = map_blob(fd, bo);
    int dmabuf = export_blob(fd, bo);
    char *place = mmap(NULL, 4 * BLOB_SIZE, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!mem || !moved || place == MAP_FAILED) {
        TEST("shared mappings at any page");
        FAIL("mmap failed");
        return;
    }
    place += -(uintptr_t) place % 16384 + 4096;

    TEST("a shared mapping is never a copy");
    void *node = mmap(place, BLOB_SIZE, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_FIXED, fd, (off_t) map_offset(fd, bo));
    bool ok = shared_or_refused(node, mem);
    void *buf = mmap(place + BLOB_SIZE, BLOB_SIZE, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_FIXED, dmabuf, 0);
    ok = ok && shared_or_refused(buf, mem);
    void *tail = mmap(NULL, 4096, PROT_READ, MAP_SHARED, dmabuf, 4096);
    EXPECT_TRUE(ok && shared_or_refused(tail, mem + 1024), "a copy");

    TEST("a private mapping does not grow");
    void *copy =
        mmap(NULL, BLOB_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE, dmabuf, 0);
    EXPECT_TRUE(copy != MAP_FAILED &&
                    mremap(copy, BLOB_SIZE, 2 * BLOB_SIZE, MREMAP_MAYMOVE) ==
                        MAP_FAILED &&
                    errno == EFAULT,
                "want EFAULT");
    TEST("mremap of a mapping");
    ok =
        mremap(moved, BLOB_SIZE, 2 * BLOB_SIZE, MREMAP_MAYMOVE) == MAP_FAILED &&
        errno == EFAULT;
    void *to = mremap(moved, BLOB_SIZE, BLOB_SIZE,
                      MREMAP_MAYMOVE | MREMAP_FIXED, place + 2 * BLOB_SIZE);
    ok = ok && shared_or_refused(to, mem);
    EXPECT_TRUE(ok && (to != MAP_FAILED || shared_or_refused(moved, mem)),
                "a copy, or it grew");
    close(dmabuf);
    gem_close(fd, bo);
}

/* Whether @view, mapped with PROT_NONE, shows what @mem has once mprotect opens
 * it, and @mem what is stored there.
 */
static bool opens_shared(void *view, uint32_t *mem)
{
    if (view == MAP_FAILED ||
        mprotect(view, BLOB_SIZE, PROT_READ | PROT_WRITE) < 0)
        return false;
    volatile uint32_t *seen = view;
    bool ok = seen[4] == mem[4] && seen[BLOB_SIZE / 4 - 1] == 0x77;
    seen[4]++;
    return ok && mem[4] == seen[4];
}

/* Map anonymous memory at @at, closed at first, and open it. */
static bool reserves_zeroes(void *at)
{
    uint32_t *next = mmap(at, BLOB_SIZE, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    return next != MAP_FAILED &&
           mprotect(next, BLOB_SIZE, PROT_READ | PROT_WRITE) == 0 &&
           next[BLOB_SIZE / 4 - 1] == 0;
}

static void test_reserved_mappings(int fd)
{
    uint32_t bo = create_blob(fd, NULL);
    uint32_t *mem = map_blob(fd, bo);
    int dmabuf = export_blob(fd, bo);
    off_t offset = (off_t) map_offset(fd, bo);
    void *place =
        mmap(NULL, BLOB_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST("a PROT_NONE mapping opens onto the blob");
    if (!mem || place == MAP_FAILED) {
        FAIL("mmap failed");
        return;
    }
    mem[4] = 0x1234;
    mem[BLOB_SIZE / 4 - 1] = 0x77;
    void *node = mmap(NULL, BLOB_SIZE, PROT_NONE, MAP_SHARED, fd, offset);
    void *buf = mmap(NULL, BLOB_SIZE, PROT_NONE, MAP_SHARED, dmabuf, 0);
    void *fixed =
        mmap(place, BLOB_SIZE, PROT_NONE, MAP_SHARED | MAP_FIXED, fd, offset);
    bool closed = store_faults(node) && store_faults(buf) &&
                  store_faults(fixed) && mem[0] == 0;
    EXPECT_TRUE(closed && opens_shared(node, mem) && opens_shared(buf, mem) &&
                    opens_shared(fixed, mem),
                "it was open before, or it is a copy");

    /* The first export of a blob sets the mode, so this takes another one. */
    TEST("a PROT_NONE mapping keeps the descriptor's mode");
    uint32_t other = create_blob(fd, NULL);
    uint32_t *source = map_blob(fd, other);
    int rd = export_mode(fd, other, 0);
    void *view = mmap(NULL, BLOB_SIZE, PROT_NONE, MAP_SHARED, rd, 0);
    if (source)
        source[4] = 0x4321;
    EXPECT_TRUE(source && view != MAP_FAILED &&
                    mprotect(view, BLOB_SIZE, PROT_READ | PROT_WRITE) < 0 &&
                    errno == EACCES &&
                    mprotect(view, BLOB_SIZE, PROT_READ) == 0 &&
                    ((volatile uint32_t *) view)[4] == 0x4321,
                "want EACCES for writing, and the blob for reading");

    TEST("an unmapped PROT_NONE mapping leaves the blob alone");
    void *gone = mmap(NULL, BLOB_SIZE, PROT_NONE, MAP_SHARED, fd, offset);
    uint32_t *next = MAP_FAILED;
    if (gone != MAP_FAILED && munmap(gone, BLOB_SIZE) == 0)
        next = mmap(gone, BLOB_SIZE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    bool fresh = next != MAP_FAILED && next[4] == 0;
    if (fresh)
        next[5] = 1;
    EXPECT_TRUE(fresh && mem[5] == 0 && mem[BLOB_SIZE / 4 - 1] == 0x77,
                "the memory after it is still the blob");

    /* elfuse copies a mapping's bytes into its own memory for the child. */
    TEST("memory after a PROT_NONE mapping is zero, after a fork too");
    void *held = mmap(NULL, BLOB_SIZE, PROT_NONE, MAP_SHARED, fd, offset);
    pid_t pid = held == MAP_FAILED ? -1 : fork();
    if (pid == 0)
        _exit(reserves_zeroes(held) ? 0 : 1);
    int status = -1;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0 &&
                    reserves_zeroes(held) && mem[BLOB_SIZE / 4 - 1] == 0x77,
                "it has the blob's bytes");
    void *maps[] = {node, buf, fixed, view, next, held, mem, source};
    for (size_t i = 0; i < sizeof(maps) / sizeof(maps[0]); i++)
        if (maps[i] && maps[i] != MAP_FAILED)
            munmap(maps[i], BLOB_SIZE);
    close(dmabuf);
    close(rd);
    gem_close(fd, bo);
    gem_close(fd, other);
}

/* macOS gives every blob inode 0, which must not make two of them one file. */
static void test_msync(int fd)
{
    uint32_t one = create_blob(fd, NULL), two = create_blob(fd, NULL);
    uint32_t *a = map_blob(fd, one);
    volatile uint32_t *b = map_blob(fd, two);
    TEST("msync of one blob leaves another alone");
    bool ok = a && b;
    if (ok) {
        const size_t at = (BLOB_SIZE - 16384) / 4;
        b[at] = 1;
        munmap((char *) b + BLOB_SIZE - 4096, 4096);
        b[at] = 2;
        ok = msync(a, BLOB_SIZE, MS_ASYNC) == 0 && b[at] == 2 &&
             msync((void *) b, BLOB_SIZE - 4096, MS_ASYNC) == 0 && b[at] == 2;
        void *to =
            mmap(NULL, 16384, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        uint32_t *rest = mremap((void *) &b[at], 12288, 12288,
                                MREMAP_MAYMOVE | MREMAP_FIXED, to);
        ok = ok && to != MAP_FAILED && rest == to && rest[0] == 2;
        munmap(to, 16384);
        munmap(a, BLOB_SIZE);
        munmap((void *) b, BLOB_SIZE - 4096);
    }
    EXPECT_TRUE(ok, "a store was undone, or it failed");
    gem_close(fd, one);
    gem_close(fd, two);
}

static void test_mappings(int fd)
{
    uint32_t bo = create_blob(fd, NULL);
    uint64_t offset = map_offset(fd, bo);
    uint32_t *a = map_blob(fd, bo), *b = map_blob(fd, bo);

    TEST("two mappings share memory");
    if (!a || !b) {
        FAIL("mmap failed");
        return;
    }
    a[0] = 0x11223344;
    a[BLOB_SIZE / 4 - 1] = 7;
    EXPECT_TRUE(b[0] == 0x11223344 && b[BLOB_SIZE / 4 - 1] == 7, "not shared");

    TEST("MAP_FIXED and MAP_PRIVATE");
    void *place =
        mmap(NULL, BLOB_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *fixed = mmap(place, BLOB_SIZE, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_FIXED, fd, (off_t) offset);
    uint32_t *copy =
        mmap(NULL, BLOB_SIZE, PROT_READ, MAP_PRIVATE, fd, (off_t) offset);
    EXPECT_TRUE(fixed != MAP_FAILED && copy != MAP_FAILED &&
                    fixed[0] == 0x11223344 && copy[0] == 0x11223344,
                "wrong contents");

    TEST("mmap errors");
    EXPECT_TRUE(map_error(fd, 2 * BLOB_SIZE, offset) == EINVAL &&
                    map_error(fd, 4096, offset + 16384) == EINVAL &&
                    map_error(fd, 4096, 0) == EINVAL,
                "want EINVAL");
    TEST("an occupied address outranks a bad offset");
    EXPECT_TRUE(mmap(a, BLOB_SIZE, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE,
                     fd, 0) == MAP_FAILED &&
                    errno == EEXIST,
                "want EEXIST");
    TEST("another open has no access");
    int other = open_node();
    EXPECT_TRUE(map_error(other, BLOB_SIZE, offset) == EACCES &&
                    map_error(other, 2 * BLOB_SIZE, offset) == EINVAL &&
                    map_error(other, 4096, offset + 16384) == EINVAL,
                "want EACCES at its start, EINVAL past its end or inside");
    close(other);

    TEST("a fork child shares the mapping");
    pid_t pid = fork();
    if (pid == 0) {
        a[1] = 0x55;
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    EXPECT_EQ(b[1], 0x55, "the child's store is missing");

    TEST("a mapping outlives its handle");
    gem_close(fd, bo);
    a[2] = 9;
    EXPECT_EQ(b[2], 9, "not shared");
    munmap(a, BLOB_SIZE);
    munmap(b, BLOB_SIZE);
}

/* Whether @fd refuses an offset the way a file without a position does. */
static bool no_position(int fd)
{
    char byte = 0;
    return pread(fd, &byte, 1, 0) < 0 && errno == ESPIPE &&
           pwrite(fd, &byte, 1, 0) < 0 && errno == ESPIPE &&
           pread(fd, &byte, 1, -1) < 0 && errno == EINVAL &&
           pwrite(fd, &byte, 1, -1) < 0 && errno == EINVAL;
}

/* The first export sets the access mode of every later one. */
static void test_export_mode(int fd)
{
    uint32_t bo = create_blob(fd, NULL);
    uint32_t *mem = map_blob(fd, bo);
    int one = export_mode(fd, bo, 0), two = export_blob(fd, bo);
    char byte = 0;

    TEST("an export without DRM_RDWR is read-only");
    EXPECT_TRUE((fcntl(one, F_GETFL) & O_ACCMODE) == O_RDONLY &&
                    (fcntl(two, F_GETFL) & O_ACCMODE) == O_RDONLY &&
                    write(one, &byte, 1) < 0 && errno == EBADF,
                "writable");
    TEST("a read-only dma-buf maps for reading");
    volatile uint32_t *view =
        mmap(NULL, BLOB_SIZE, PROT_READ, MAP_SHARED, one, 0);
    bool shared = mem && view != MAP_FAILED;
    if (shared) {
        mem[0] = 0x1234;
        shared = view[0] == 0x1234;
    }
    EXPECT_TRUE(
        shared && shared_map_refused(two, PROT_READ | PROT_WRITE) &&
            mprotect((void *) view, BLOB_SIZE, PROT_READ | PROT_WRITE) < 0 &&
            errno == EACCES,
        "want EACCES for writing");
    TEST("a store through a read-only dma-buf's mapping");
    EXPECT_TRUE(shared && store_faults(view) && mem[0] == 0x1234,
                "it reached the blob");
    TEST("a read-only dma-buf stays read-only");
    EXPECT_TRUE(no_bulk_transfer(one, EBADF) && cannot_reopen(one),
                "wrong errno, or reopened");
    TEST("an occupied address outranks the mode");
    EXPECT_TRUE(
        shared &&
            mmap((void *) view, BLOB_SIZE, PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_FIXED_NOREPLACE, one, 0) == MAP_FAILED &&
            errno == EEXIST,
        "want EEXIST");
    TEST("the mode outlives the descriptors");
    close(one);
    close(two);
    one = export_blob(fd, bo);
    EXPECT_TRUE(one >= 0 && (fcntl(one, F_GETFL) & O_ACCMODE) == O_RDONLY &&
                    import_blob(fd, one) == bo,
                "writable");
    close(one);
    gem_close(fd, bo);
}

/* Whether epoll reports @want for a registration of @fd for @events, twice, and
 * once with EPOLLONESHOT, after which the wait runs to its end. An event that
 * is there ends a wait at once, even one without a limit.
 */
static bool epoll_reports(int fd, uint32_t events, uint32_t want)
{
    int ep = epoll_create1(0), n = want ? 1 : 0;
    struct epoll_event ev = {.events = events}, got = {0};
    long from = now_ms();
    bool ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0;
    for (int i = 0; ok && i < 2; i++) {
        got.events = 0;
        ok = epoll_wait(ep, &got, 1, want ? 5000 : 20) == n &&
             got.events == want && readable(ep, 0) == (want != 0);
    }
    ev.events = events | EPOLLONESHOT;
    ok = ok && epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev) == 0 &&
         epoll_wait(ep, &got, 1, want ? -1 : 20) == n && now_ms() - from < 2000;
    from = now_ms();
    ok = ok && epoll_wait(ep, &got, 1, 100) == 0 && now_ms() - from >= 90 &&
         epoll_ctl(ep, EPOLL_CTL_DEL, fd, &ev) == 0;
    close(ep);
    return ok;
}

/* Whether a wait for one event at a time also reports a readable pipe that is
 * registered with @flags next to @fd, which is always ready.
 */
static bool epoll_shares(int fd, uint32_t flags)
{
    int ep = epoll_create1(0), ends[2];
    if (pipe(ends) < 0)
        return false;
    struct epoll_event ready = {.events = EPOLLIN, .data.fd = fd};
    struct epoll_event other = {.events = EPOLLIN | flags, .data.fd = ends[0]};
    bool ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ready) == 0 &&
              epoll_ctl(ep, EPOLL_CTL_ADD, ends[0], &other) == 0 &&
              write(ends[1], "x", 1) == 1;
    bool seen = false;
    for (int i = 0; ok && !seen && i < 4; i++) {
        struct epoll_event got = {0};
        ok = epoll_wait(ep, &got, 1, 1000) == 1;
        seen = got.data.fd == ends[0];
    }
    close(ep);
    close(ends[0]);
    close(ends[1]);
    return ok && seen;
}

/* Whether single-event waits report @fd, registered with @flags, a readable
 * pipe and /dev/random, none of which ever stops being ready, the same number
 * of times.
 */
static bool epoll_takes_turns(int fd, uint32_t flags)
{
    int ep = epoll_create1(0), ends[2];
    if (pipe(ends) < 0)
        return false;
    int files[] = {ends[0], open("/dev/random", O_RDONLY), fd};
    int seen[3] = {0};
    bool ok = write(ends[1], "x", 1) == 1;
    for (uint32_t i = 0; ok && i < 3; i++) {
        struct epoll_event ev = {.events = EPOLLIN | (i == 2 ? flags : 0),
                                 .data.u32 = i};
        ok = epoll_ctl(ep, EPOLL_CTL_ADD, files[i], &ev) == 0;
    }
    for (int i = 0; ok && i < 9; i++) {
        struct epoll_event got = {0};
        ok = epoll_wait(ep, &got, 1, 1000) == 1 && got.data.u32 < 3;
        if (ok)
            seen[got.data.u32]++;
    }
    close(ep);
    close(files[1]);
    close(ends[0]);
    close(ends[1]);
    return ok && seen[0] == 3 && seen[1] == 3 && seen[2] == 3;
}

struct epoll_waiter {
    int ep, events;
    long waited;
};

static void *epoll_waiter(void *arg)
{
    struct epoll_waiter *waiter = arg;
    struct epoll_event got;
    long from = now_ms();
    waiter->events = epoll_wait(waiter->ep, &got, 1, 200);
    waiter->waited = now_ms() - from;
    return NULL;
}

/* One EPOLLONESHOT event of @fd is for one of four waiting threads, and the
 * others wait out their 200 ms.
 */
static bool epoll_wakes_one(int fd)
{
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = 0};
    bool ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0;
    ev.events = EPOLLIN | EPOLLONESHOT;
    for (int round = 0; ok && round < 10; round++) {
        pthread_t threads[4];
        struct epoll_waiter waiters[4];
        int started = 0, events = 0, err = 0;
        while (started < 4) {
            waiters[started] = (struct epoll_waiter) {.ep = ep};
            err = pthread_create(&threads[started], NULL, epoll_waiter,
                                 &waiters[started]);
            if (err != 0)
                break;
            started++;
        }
        usleep(20000);
        ok = started == 4 && epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev) == 0;
        for (int i = 0; i < started; i++) {
            pthread_join(threads[i], NULL);
            events += waiters[i].events;
            ok = ok && waiters[i].events >= 0 &&
                 (waiters[i].events || waiters[i].waited >= 190);
        }
        ok = ok && events == 1;
        if (err != 0)
            errno = err;
    }
    close(ep);
    return ok;
}

/* A registration lasts until the file goes, not only the number it names. */
static void test_closed_epoll(int fd)
{
    uint32_t bo = create_blob(fd, NULL);
    int one = export_blob(fd, bo), two = export_blob(fd, bo);
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN}, got;
    TEST("epoll follows a dma-buf to its last descriptor");
    bool ok = epoll_ctl(ep, EPOLL_CTL_ADD, one, &ev) == 0;
    close(one);
    ok = ok && epoll_wait(ep, &got, 1, 1000) == 1;
    gem_close(fd, bo);
    ok = ok && epoll_wait(ep, &got, 1, 1000) == 1;
    close(two);
    EXPECT_TRUE(ok && epoll_wait(ep, &got, 1, 50) == 0,
                "want an event until the last close");
    close(ep);
}

/* drm_prime.c takes the descriptor's number before it looks at the handle. */
static void test_failed_export(int fd)
{
    uint32_t bo = create_blob(fd, NULL);
    struct rlimit limit, low;
    getrlimit(RLIMIT_NOFILE, &limit);
    low = limit;
    int next = dup(0);
    close(next);
    low.rlim_cur = (rlim_t) next;
    setrlimit(RLIMIT_NOFILE, &low);
    bool ok = export_mode(fd, bo, 0) < 0 && errno == EMFILE &&
              export_mode(fd, 9999, 0) < 0 && errno == EMFILE;
    setrlimit(RLIMIT_NOFILE, &limit);
    int one = export_blob(fd, bo);
    TEST("a failed export sets no mode");
    EXPECT_TRUE(ok && (fcntl(one, F_GETFL) & O_ACCMODE) == O_RDWR,
                "want EMFILE, then a writable dma-buf");
    TEST("a later export is the same file");
    struct stat before, after;
    ok = fstat(one, &before) == 0;
    close(one);
    one = export_blob(fd, bo);
    EXPECT_TRUE(ok && fstat(one, &after) == 0 && before.st_ino == after.st_ino,
                "another inode");
    close(one);
    gem_close(fd, bo);
}

/* mmap's errno for one page of @fd at @offset, or 0. */
static int page_error(int fd, int prot, int flags, off_t offset)
{
    void *p = mmap(NULL, 4096, prot, flags, fd, offset);
    if (p == MAP_FAILED)
        return errno;
    munmap(p, 4096);
    return 0;
}

/* A name has room for 31 characters, and one that ends in unmapped memory is a
 * bad address unless it is too long before that.
 */
static void test_dma_buf_name(int dmabuf)
{
    static const unsigned long set_name[] = {IOC_DMABUF_NAME_A,
                                             IOC_DMABUF_NAME_B};
    long page = sysconf(_SC_PAGESIZE);
    char *mem = mmap(NULL, (size_t) page * 2, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST("DMA_BUF_SET_NAME");
    if (mem == MAP_FAILED || munmap(mem + page, (size_t) page) < 0) {
        FAIL("no memory");
        return;
    }
    char *end = mem + page;
    memset(mem, 'x', (size_t) page);
    mem[31] = '\0';
    const struct {
        const char *name;
        int want;
    } cases[] = {
        {"", 0},
        {mem, 0},
        {end - 32, EINVAL},
        {end - 31, EFAULT},
        {(char *) 8, EFAULT},
    };
    bool right = true;
    for (size_t i = 0; i < 10; i++) {
        int rc = ioctl(dmabuf, set_name[i % 2], cases[i / 2].name);
        right &= (rc < 0 ? errno : 0) == cases[i / 2].want;
    }
    EXPECT_TRUE(right, "wrong errno");
    munmap(mem, (size_t) page);
}

static void test_dma_buf(int fd)
{
    uint32_t bo = create_blob(fd, NULL);
    uint32_t *mem = map_blob(fd, bo);
    int one = export_blob(fd, bo), two = export_blob(fd, bo);
    struct stat st1 = {0}, st2 = {0};
    char byte;

    if (!mem || one < 0 || two < 0) {
        TEST("PRIME_HANDLE_TO_FD");
        FAIL("export failed");
        return;
    }
    mem[0] = 0xabcd;

    TEST("exports are one file");
    EXPECT_TRUE(fstat(one, &st1) == 0 && fstat(two, &st2) == 0 &&
                    st1.st_ino == st2.st_ino && st1.st_size == BLOB_SIZE,
                "wrong stat");
    TEST("a later export has the flags and owner of the file");
    int flags = fcntl(one, F_GETFL);
    int late = fcntl(one, F_SETFL, flags | O_NONBLOCK) == 0 &&
                       fcntl(one, F_SETOWN, getpid()) == 0
                   ? export_mode(fd, bo, O_RDWR)
                   : -1;
    bool kept = late >= 0 && fcntl(late, F_GETFL) == (flags | O_NONBLOCK) &&
                fcntl(late, F_GETFD) == 0 && fcntl(late, F_GETOWN) == getpid();
    EXPECT_TRUE(kept && fcntl(late, F_SETFL, flags) == 0 &&
                    fcntl(one, F_GETFL) == flags,
                "O_NONBLOCK or the owner is missing");
    close(late);
    TEST("dma-buf lseek and read");
    EXPECT_TRUE(lseek(one, 0, SEEK_END) == BLOB_SIZE &&
                    lseek(one, 4, SEEK_SET) < 0 && errno == EINVAL &&
                    read(one, &byte, 1) < 0 && errno == EINVAL,
                "wrong answer");
    TEST("dma-buf pread and pwrite");
    EXPECT_TRUE(no_position(one), "want ESPIPE");
    TEST("dma-buf vectors with no entries");
    EXPECT_TRUE(empty_vectors(one, EINVAL, EINVAL, ESPIPE, ESPIPE),
                "wrong errno");
    TEST("dma-buf mapping shares memory");
    uint32_t *view =
        mmap(NULL, BLOB_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, one, 0);
    uint64_t sync = 3;
    EXPECT_TRUE(view != MAP_FAILED && view[0] == 0xabcd &&
                    ioctl(one, IOC_DMABUF_SYNC, &sync) == 0,
                "not shared");
    TEST("a dma-buf maps only within its size");
    EXPECT_TRUE(
        page_error(one, PROT_READ, MAP_PRIVATE, BLOB_SIZE) == EINVAL &&
            page_error(one, PROT_READ, MAP_SHARED, BLOB_SIZE) == EINVAL &&
            page_error(one, PROT_NONE, MAP_PRIVATE, BLOB_SIZE) == EINVAL &&
            page_error(one, PROT_NONE, MAP_SHARED, BLOB_SIZE) == EINVAL &&
            page_error(one, PROT_READ, MAP_PRIVATE, BLOB_SIZE - 4096) == 0,
        "want EINVAL");
    TEST("poll and select on an idle dma-buf");
    EXPECT_EQ(poll_bits(one), POLLIN | POLLOUT, "want readable and writable");
    TEST("DMA_BUF_IOCTL_SYNC flags");
    bool right = true;
    for (sync = 0; sync < 9; sync++) {
        int want = sync < 8 && (sync & 3) ? 0 : EINVAL;
        right &= (ioctl(one, IOC_DMABUF_SYNC, &sync) < 0 ? errno : 0) == want;
    }
    EXPECT_TRUE(right, "wrong errno");
    test_dma_buf_name(one);
    TEST("the other calls on a dma-buf");
    EXPECT_TRUE(no_bulk_transfer(one, 0) && flag_ioctls(one) &&
                    cannot_reopen(one) && fs_type(one) == 0x444d4142,
                "wrong answer");
    TEST("epoll on an idle dma-buf");
    EXPECT_TRUE(epoll_reports(one, EPOLLIN | EPOLLOUT, EPOLLIN | EPOLLOUT) &&
                    epoll_reports(one, EPOLLOUT, EPOLLOUT) &&
                    epoll_reports(one, EPOLLPRI, 0),
                "want what was asked of EPOLLIN and EPOLLOUT");
    TEST("a ready dma-buf does not hide another event");
    EXPECT_TRUE(epoll_shares(one, 0) && epoll_shares(one, EPOLLET) &&
                    epoll_shares(one, EPOLLONESHOT),
                "the pipe's event never came");
    TEST("nor does a readable pipe");
    int ends[2] = {-1, -1};
    EXPECT_TRUE(pipe(ends) == 0 && write(ends[1], "x", 1) == 1 &&
                    epoll_shares(ends[0], 0) && epoll_shares(ends[0], EPOLLET),
                "the other pipe's event never came");
    close(ends[0]);
    close(ends[1]);
    TEST("ready files take turns in a short epoll_wait");
    EXPECT_TRUE(epoll_takes_turns(one, 0) && epoll_takes_turns(one, EPOLLET),
                "one was reported more often");
    TEST("one waiter gets a dma-buf's EPOLLONESHOT event");
    EXPECT_TRUE(epoll_wakes_one(one),
                "no event, two, or a wait that ended early");
    TEST("PRIME_HANDLE_TO_FD errors");
    struct prime arg = {.handle = bo, .flags = 0x10};
    EXPECT_TRUE(ioctl(fd, IOC_HANDLE_TO_FD, &arg) < 0 && errno == EINVAL &&
                    export_blob(fd, 77) < 0 && errno == ENOENT,
                "wrong errno");

    TEST("import returns the same handle");
    EXPECT_TRUE(import_blob(fd, one) == bo && import_blob(fd, two) == bo,
                "wrong handle");
    TEST("import after GEM_CLOSE");
    int dup_fd = dup(one);
    close(one);
    close(two);
    gem_close(fd, bo);
    bo = import_blob(fd, dup_fd);
    uint32_t *again = bo ? map_blob(fd, bo) : NULL;
    EXPECT_TRUE(again && again[0] == 0xabcd, "the blob is gone");
    close(dup_fd);
    gem_close(fd, bo);

    TEST("import errors");
    int event = eventfd(0, 0);
    EXPECT_TRUE(!import_blob(fd, event) && errno == EINVAL &&
                    !import_blob(fd, fd) && errno == EINVAL &&
                    !import_blob(fd, 999) && errno == EBADF,
                "wrong errno");
    close(event);
}

static bool no_ftruncate(int fd)
{
    return ftruncate(fd, 4096) < 0 && errno == EINVAL &&
           ftruncate(fd, 2 * BLOB_SIZE) < 0 && errno == EINVAL;
}

static void test_fences(int fd)
{
    char byte = 0;
    TEST("an empty submit");
    EXPECT_EQ(submit(fd, 0, NULL, 0, 0), 0, "refused");
    TEST("a fence turns readable");
    int fence = submit(fd, FENCE_OUT, NULL, 0, 0);
    EXPECT_TRUE(fence > 0 && readable(fence, 5000), "never signalled");
    TEST("a fence is never writable");
    struct pollfd normal = {.fd = fence, .events = POLLRDNORM};
    EXPECT_TRUE(
        poll_bits(fence) == POLLIN && poll(&normal, 1, 0) == 0 &&
            epoll_reports(fence, EPOLLIN | EPOLLOUT | EPOLLPRI, EPOLLIN) &&
            epoll_reports(fence, EPOLLIN | EPOLLRDNORM, EPOLLIN) &&
            epoll_reports(fence, EPOLLRDNORM, 0),
        "want readable alone");
    TEST("a fence has no file type");
    struct stat st;
    EXPECT_TRUE(fstat(fence, &st) == 0 && st.st_mode == 0600, "wrong mode");
    TEST("a fence is not a stream");
    EXPECT_TRUE(read(fence, &byte, 1) < 0 && errno == EINVAL &&
                    write(fence, &byte, 1) < 0 && errno == EBADF &&
                    readable(fence, 0),
                "want EINVAL and EBADF");
    TEST("an empty sendfile from a fence");
    int file = memfd_create("empty", 0), ends[2] = {-1, -1};
    EXPECT_TRUE(sendfile(file, fence, NULL, 0) < 0 && errno == EINVAL &&
                    pipe(ends) == 0 && sendfile(ends[1], fence, NULL, 0) == 0,
                "want EINVAL, and 0 into a pipe");
    close(file);
    close(ends[0]);
    close(ends[1]);
    TEST("fence pread and pwrite");
    EXPECT_TRUE(no_position(fence), "want ESPIPE");
    TEST("fence lseek");
    EXPECT_TRUE(lseek(fence, 0, SEEK_SET) < 0 && errno == ESPIPE &&
                    lseek(fence, 0, 5) < 0 && errno == EINVAL,
                "want ESPIPE, and EINVAL past SEEK_MAX");
    TEST("fence vectors with no entries");
    EXPECT_TRUE(empty_vectors(fence, EINVAL, EBADF, ESPIPE, ESPIPE),
                "wrong errno");
    TEST("ftruncate of a fence, a dma-buf and the node");
    uint32_t sized = create_blob(fd, NULL);
    int dmabuf = export_blob(fd, sized);
    EXPECT_TRUE(no_ftruncate(fence) && no_ftruncate(dmabuf) && no_ftruncate(fd),
                "want EINVAL");
    close(dmabuf);
    gem_close(fd, sized);
    TEST("fence ftruncate and fsync");
    EXPECT_TRUE(ftruncate(fence, 4096) < 0 && errno == EINVAL &&
                    fsync(fence) < 0 && errno == EINVAL,
                "want EINVAL");
    TEST("the other calls on a fence");
    EXPECT_TRUE(no_bulk_transfer(fence, EBADF) && flag_ioctls(fence) &&
                    cannot_reopen(fence) && fs_type(fence) == 0x09041934 &&
                    readable(fence, 0),
                "wrong answer, or no longer signalled");
    TEST("a fence to wait for");
    int next = submit(fd, FENCE_IN | FENCE_OUT, NULL, 0, fence);
    EXPECT_TRUE(next > 0 && readable(next, 5000), "refused");
    close(next);
    TEST("an in-fence number stays in the argument");
    struct exec in = {.flags = FENCE_IN, .fence_fd = fence};
    EXPECT_TRUE(ioctl(fd, IOC_EXEC, &in) == 0 && in.fence_fd == fence,
                "changed");
    close(fence);

    TEST("EXECBUFFER errors");
    struct exec ring = {.flags = ON_RING, .ring_idx = 64};
    struct exec flags = {.flags = 8};
    EXPECT_TRUE(ioctl(fd, IOC_EXEC, &ring) < 0 && errno == EINVAL &&
                    ioctl(fd, IOC_EXEC, &flags) < 0 && errno == EINVAL &&
                    submit(fd, FENCE_IN, NULL, 0, -1) < 0 && errno == EINVAL &&
                    submit(fd, 0, (void *) 8, 64, 0) < 0 && errno == EFAULT,
                "wrong errno");
    TEST("more handles than fit in memory");
    uint32_t handle = create_blob(fd, NULL);
    struct exec many = {.num_bo_handles = UINT32_MAX,
                        .bo_handles = (uintptr_t) &handle};
    EXPECT_TRUE(ioctl(fd, IOC_EXEC, &many) < 0 && errno == ENOMEM,
                "want ENOMEM");

    /* One more than an open can have blobs here. Linux says EALREADY. */
    TEST("a list too long to have no handle twice");
    static uint32_t same[8193];
    for (int i = 0; i < 8193; i++)
        same[i] = handle;
    many.num_bo_handles = 8193;
    many.bo_handles = (uintptr_t) same;
    EXPECT_TRUE(ioctl(fd, IOC_EXEC, &many) < 0 &&
                    (errno == ENOMEM || errno == EALREADY),
                "accepted, or a wrong errno");
    gem_close(fd, handle);
}

/* What EXECBUFFER looks at first: the ring, the handles and the commands, then
 * a number for the fence, then the in-fence.
 */
static void test_submit_order(int fd)
{
    uint32_t unknown = 9999;
    const uint32_t out = FENCE_OUT | ON_RING;
    struct exec calls[] = {
        {.flags = out, .ring_idx = 64},
        {.flags = out, .num_bo_handles = 1, .bo_handles = (uintptr_t) &unknown},
        {.flags = out, .num_bo_handles = 1, .bo_handles = 8},
        {.flags = out, .size = 64, .command = 8},
        {.flags = out | FENCE_IN, .fence_fd = -1},
        {.flags = out},
    };
    static const int want[] = {EINVAL, ENOENT, EFAULT, EFAULT, EMFILE, EMFILE};
    struct rlimit limit, low;
    getrlimit(RLIMIT_NOFILE, &limit);
    low = limit;
    int next = dup(0);
    close(next);
    low.rlim_cur = (rlim_t) next;
    setrlimit(RLIMIT_NOFILE, &low);
    bool right = true;
    for (int i = 0; i < 6; i++)
        right &= ioctl(fd, IOC_EXEC, &calls[i]) < 0 && errno == want[i];
    setrlimit(RLIMIT_NOFILE, &limit);
    TEST("a full table hides no bad argument");
    EXPECT_TRUE(right, "wrong errno");
}

static void *close_worker(void *arg)
{
    close(*(int *) arg);
    return NULL;
}

/* A dup that wins against the close of the last other name is a whole one. */
static void test_dup_against_close(int fd)
{
    uint32_t bo = create_blob(fd, NULL);
    bool ok = bo != 0;
    int won = 0;
    TEST("a dup racing the last close");
    for (int i = 0; ok && i < 2000; i++) {
        int dmabuf = export_blob(fd, bo);
        if (dmabuf < 0) {
            ok = false;
            break;
        }
        pthread_t closer;
        int err = pthread_create(&closer, NULL, close_worker, &dmabuf);
        if (err != 0) {
            errno = err;
            ok = false;
            break;
        }
        int alias = dup(dmabuf);
        ok = alias >= 0 || errno == EBADF;
        pthread_join(closer, NULL);
        if (alias >= 0) {
            won++;
            ok = import_blob(fd, alias) == bo;
            close(alias);
        }
    }
    EXPECT_TRUE(ok && won > 0, "no dup won, or one lost its blob");
    gem_close(fd, bo);
}

static void test_dup(void)
{
    int fd = open_context();
    uint32_t bo = create_blob(fd, NULL);
    int alias = dup(fd);
    close(fd);
    TEST("a dup keeps the handles");
    EXPECT_TRUE(map_blob(alias, bo) != NULL && gem_close(alias, bo) == 0,
                "handle lost");
    close(alias);

    TEST("a dma-buf outlives its open");
    fd = open_context();
    bo = create_blob(fd, NULL);
    int dmabuf = export_blob(fd, bo);
    uint32_t *mem = map_blob(fd, bo);
    close(fd);
    alias = dup(dmabuf);
    close(dmabuf);
    uint32_t *view =
        mmap(NULL, BLOB_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, alias, 0);
    bool same = mem && view != MAP_FAILED;
    if (same) {
        mem[0] = 0x5678;
        same = view[0] == 0x5678;
    }
    EXPECT_TRUE(same, "the dup is refused or maps other memory");
    close(alias);
}

/* The rest needs render-model.py; the word sequences are its commands. */

static void test_model_commands(int fd)
{
    uint32_t res = 0, bo = create_blob(fd, &res);
    uint32_t *mem = map_blob(fd, bo);
    uint32_t fill[] = {1, res, 8, 3, 0xfeed};
    if (!mem) {
        TEST("model blob");
        FAIL("mmap failed");
        return;
    }
    TEST("commands reach the renderer");
    int fence = submit(fd, FENCE_OUT, fill, sizeof(fill), 0);
    EXPECT_TRUE(fence > 0 && readable(fence, 5000) && mem[1] == 0 &&
                    mem[2] == 0xfeed && mem[4] == 0xfeed && mem[5] == 0,
                "wrong memory");
    close(fence);

    TEST("a fence waits for its ring");
    uint32_t delay[] = {2, 300};
    fence = submit(fd, FENCE_OUT, delay, sizeof(delay), 0);
    bool early = readable(fence, 0);
    EXPECT_TRUE(fence > 0 && !early && readable(fence, 5000), "wrong time");
    close(fence);

    TEST("each ring has a timeline of its own");
    struct exec first = {.flags = FENCE_OUT | ON_RING,
                         .size = sizeof(delay),
                         .command = (uintptr_t) delay,
                         .ring_idx = 1};
    struct exec none = first;
    none.flags = FENCE_OUT;
    none.ring_idx = 0;
    delay[1] = 1000;
    bool sent =
        ioctl(fd, IOC_EXEC, &first) == 0 && ioctl(fd, IOC_EXEC, &none) == 0;
    fence = submit(fd, FENCE_OUT, NULL, 0, 0);
    bool alone = readable(fence, 500) && readable(none.fence_fd, 500) &&
                 !readable(first.fence_fd, 0);
    EXPECT_TRUE(sent && alone && readable(first.fence_fd, 5000),
                "one waited for another");
    close(fence);
    close(first.fence_fd);
    close(none.fence_fd);
    delay[1] = 300;

    TEST("a submit waits for another ring's fence");
    fill[4] = 0xbeef;
    bool waits = ioctl(fd, IOC_EXEC, &first) == 0 &&
                 submit(fd, FENCE_IN, fill, sizeof(fill), first.fence_fd) == 0;
    EXPECT_TRUE(waits && readable(first.fence_fd, 0), "sent before the fence");
    close(first.fence_fd);

    TEST("a submit waits for another open's fence");
    int another = open_context();
    fence = submit(another, FENCE_OUT, delay, sizeof(delay), 0);
    waits = submit(fd, FENCE_IN, NULL, 0, fence) == 0;
    EXPECT_TRUE(waits && readable(fence, 0), "sent before the fence");
    close(fence);
    close(another);

    TEST("a submit does not wait for its own ring's fence");
    fence = submit(fd, FENCE_OUT, delay, sizeof(delay), 0);
    int alias = dup(fence);
    close(fence);
    waits = submit(fd, FENCE_IN, NULL, 0, alias) != 0 || readable(alias, 0);
    EXPECT_TRUE(!waits && readable(alias, 5000), "refused, or waited");
    close(alias);

    /* The handle, then the last dma-buf name, then the count. */
    TEST("a blob is freed with its last name");
    uint32_t count[] = {3, res, 0};
    uint32_t extra = create_blob(fd, NULL);
    int dmabuf = export_blob(fd, extra);
    gem_close(fd, extra);
    fence = submit(fd, FENCE_OUT, count, sizeof(count), 0);
    bool kept = readable(fence, 5000) && mem[0] == 2;
    close(fence);
    close(dmabuf);
    fence = submit(fd, FENCE_OUT, count, sizeof(count), 0);
    EXPECT_TRUE(kept && readable(fence, 5000) && mem[0] == 1, "wrong count");
    close(fence);

    /* Linux imports this one. vtest has no message for it. */
    TEST("import into another open");
    int other = open_context();
    dmabuf = export_blob(fd, bo);
    EXPECT_TRUE(!import_blob(other, dmabuf) && errno == EINVAL, "want EINVAL");
    close(dmabuf);
    close(other);
}

struct swap {
    int files[2];
    int slot;
    atomic_bool stop;
};

static void *swap_files(void *arg)
{
    struct swap *swap = arg;
    for (int i = 0; !atomic_load(&swap->stop); i ^= 1)
        dup2(swap->files[i], swap->slot);
    return NULL;
}

/* Another thread puts a dma-buf and a fence at one number in turn. Each look
 * has to name one of the two, and not the size of one with the other's inode.
 */
static void test_stat_race(int fd)
{
    int dmabuf = export_blob(fd, create_blob(fd, NULL));
    struct swap swap = {.files = {dmabuf, submit(fd, FENCE_OUT, NULL, 0, 0)}};
    struct stat first = {0}, st;
    char path[32];
    pthread_t thread;
    TEST("a stat of /proc/self/fd/N names one file");
    swap.slot = dup(dmabuf);
    snprintf(path, sizeof(path), "/proc/self/fd/%d", swap.slot);
    bool ok = swap.files[1] > 0 && fstat(dmabuf, &first) == 0 &&
              pthread_create(&thread, NULL, swap_files, &swap) == 0;
    if (ok) {
        for (int i = 0; ok && i < 20000; i++)
            ok = stat(path, &st) == 0 &&
                 (st.st_ino == first.st_ino) == (st.st_size == first.st_size);
        atomic_store(&swap.stop, true);
        pthread_join(thread, NULL);
    }
    EXPECT_TRUE(ok, "it failed, or mixed two files");
    TEST("an lseek asks one file");
    atomic_store(&swap.stop, false);
    ok = ok && pthread_create(&thread, NULL, swap_files, &swap) == 0;
    if (ok) {
        for (int i = 0; ok && i < 200000; i++) {
            off_t size = lseek(swap.slot, 0, SEEK_END);
            ok = size == BLOB_SIZE || (size < 0 && errno == ESPIPE);
        }
        atomic_store(&swap.stop, true);
        pthread_join(thread, NULL);
    }
    EXPECT_TRUE(ok, "want the dma-buf's size or the fence's ESPIPE");
    close(swap.slot);
    close(swap.files[1]);
    close(dmabuf);
}

static bool select_ready(int fd)
{
    struct timeval wait = {.tv_usec = 50000};
    fd_set r, w;
    FD_ZERO(&r);
    FD_ZERO(&w);
    FD_SET(fd, &r);
    FD_SET(fd, &w);
    return select(fd + 1, &r, &w, NULL, &wait) == 1;
}

/* Another thread puts a finished fence and an empty pipe's write end at one
 * number in turn. Each is always ready, so no wait may time out.
 */
static void test_poll_race(int fd)
{
    int ends[2] = {-1, -1}, fence = submit(fd, FENCE_OUT, NULL, 0, 0);
    pthread_t thread;
    TEST("poll and select ask the file they hold");
    bool ok = fence > 0 && readable(fence, 5000) && pipe(ends) == 0;
    struct swap swap = {.files = {fence, ends[1]}, .slot = dup(ends[1])};
    struct pollfd pfd = {.fd = swap.slot, .events = POLLIN | POLLOUT};
    ok = ok && pthread_create(&thread, NULL, swap_files, &swap) == 0;
    if (ok) {
        for (long end = now_ms() + 1000; ok && now_ms() < end;)
            ok = poll(&pfd, 1, 50) == 1 && select_ready(swap.slot);
        atomic_store(&swap.stop, true);
        pthread_join(thread, NULL);
    }
    EXPECT_TRUE(ok, "a wait timed out");
    close(swap.slot);
    close(ends[0]);
    close(ends[1]);
    close(fence);
}

/* A wait on the node in one thread, which another closes meanwhile. */
struct node_wait {
    int kind, fd;
    atomic_bool done;
    int64_t ret;
    int err;
};

static void *wait_on_node(void *arg)
{
    struct node_wait *wait = arg;
    struct pollfd pfd = {.fd = wait->fd, .events = POLLIN};
    struct timeval limit = {.tv_usec = 400000};
    struct epoll_event ev = {.events = EPOLLIN};
    char byte;
    fd_set r;
    if (wait->kind == 0) {
        wait->ret = read(wait->fd, &byte, 1);
    } else if (wait->kind == 1) {
        wait->ret = poll(&pfd, 1, 400);
    } else if (wait->kind == 2) {
        FD_ZERO(&r);
        FD_SET(wait->fd, &r);
        wait->ret = select(wait->fd + 1, &r, NULL, NULL, &limit);
    } else {
        int ep = epoll_create1(0);
        wait->ret = ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, wait->fd, &ev) < 0
                        ? -1
                        : epoll_wait(ep, &ev, 1, 400);
        close(ep);
    }
    wait->err = errno;
    atomic_store(&wait->done, true);
    return NULL;
}

/* Linux's wait holds the file, so it goes on after the close. */
static void test_close_during_wait(void)
{
    struct sigaction act = {.sa_handler = on_alarm}, old;
    TEST("a sibling's close does not end a wait on the node");
    sigaction(SIGUSR1, &act, &old);
    bool ok = true;
    for (int kind = 0; ok && kind < 4; kind++) {
        struct node_wait wait = {.kind = kind, .fd = open_node()};
        pthread_t thread;
        int err = pthread_create(&thread, NULL, wait_on_node, &wait);
        if (err != 0) {
            errno = err;
            ok = false;
            break;
        }
        usleep(100000);
        close(wait.fd);
        usleep(100000);
        ok = !atomic_load(&wait.done);
        if (kind == 0 && ok)
            pthread_kill(thread, SIGUSR1);
        pthread_join(thread, NULL);
        if (kind == 0)
            ok = ok && wait.ret < 0 && wait.err == EINTR;
    }
    sigaction(SIGUSR1, &old, NULL);
    EXPECT_TRUE(ok, "read, poll, select or epoll_wait returned");
}

struct stall {
    int fd;
    uint32_t cmds[7]; /* store a mark, then answer nothing for a second */
    int fence;        /* the number it had; closed by now */
    atomic_bool answered;
};

static void *stalled_submit(void *arg)
{
    struct stall *stall = arg;
    stall->fence =
        submit(stall->fd, FENCE_OUT, stall->cmds, sizeof(stall->cmds), 0);
    atomic_store(&stall->answered, true);
    if (stall->fence > 0)
        close(stall->fence);
    return NULL;
}

/* These answers were measured on Linux. virglrenderer refuses to create either
 * blob, which ends the connection, so only the model is asked.
 */
static void test_model_unmappable(int fd)
{
    struct blob blob = {.mem = 2, .size = BLOB_SIZE};
    struct blob both = {.mem = 3, .size = BLOB_SIZE};
    TEST("a blob made without USE_MAPPABLE");
    bool ok =
        blob_error(fd, blob) == 0 && ioctl(fd, IOC_CREATE_BLOB, &blob) == 0;
    int dmabuf = export_blob(fd, blob.bo);
    void *view = mmap(NULL, BLOB_SIZE, PROT_READ, MAP_PRIVATE, dmabuf, 0);
    ok = ok && view == MAP_FAILED && errno == EINVAL &&
         map_error(fd, BLOB_SIZE, map_offset(fd, blob.bo)) == EINVAL &&
         ioctl(fd, IOC_CREATE_BLOB, &both) == 0 && map_blob(fd, both.bo);
    EXPECT_TRUE(ok, "want EINVAL, and success for HOST3D_GUEST");
    TEST("the mode outranks a missing USE_MAPPABLE");
    struct blob sealed = {.mem = 2, .size = BLOB_SIZE};
    ok = ioctl(fd, IOC_CREATE_BLOB, &sealed) == 0;
    int rd = export_mode(fd, sealed.bo, 0);
    EXPECT_TRUE(ok && shared_map_refused(rd, PROT_READ | PROT_WRITE),
                "want EACCES");
    close(rd);
    gem_close(fd, sealed.bo);

    TEST("a missing USE_MAPPABLE outlives the node");
    int other = open_context(), alias = -1;
    if (ioctl(other, IOC_CREATE_BLOB, &sealed) == 0)
        alias = export_blob(other, sealed.bo);
    close(other);
    pid_t pid = fork();
    if (pid == 0)
        _exit(map_error(dmabuf, BLOB_SIZE, 0) == EINVAL ? 0 : 1);
    int status = -1;
    waitpid(pid, &status, 0);
    EXPECT_TRUE(
        status == 0 && alias >= 0 && map_error(alias, BLOB_SIZE, 0) == EINVAL,
        "want EINVAL, in a fork child too");
    close(alias);
    close(dmabuf);
    gem_close(fd, blob.bo);
    gem_close(fd, both.bo);
}

static void test_model_descriptors(int fd)
{
    uint32_t res = 0, bo = create_blob(fd, &res);
    volatile uint32_t *mem = map_blob(fd, bo);
    TEST("no descriptor left, no command sent");
    uint32_t fill[] = {1, res, 0, 1, 0xabcd};
    struct rlimit limit, low;
    getrlimit(RLIMIT_NOFILE, &limit);
    low = limit;
    low.rlim_cur = dup(0);
    close((int) low.rlim_cur);
    setrlimit(RLIMIT_NOFILE, &low);
    int fence = submit(fd, FENCE_OUT, fill, sizeof(fill), 0), err = errno;
    setrlimit(RLIMIT_NOFILE, &limit);
    int next = submit(fd, FENCE_OUT, NULL, 0, 0);
    EXPECT_TRUE(mem && fence < 0 && err == EMFILE && readable(next, 5000) &&
                    mem[0] == 0,
                "want EMFILE and an untouched blob");
    close(next);

    TEST("a failed submit gives its number back");
    int before = dup(0);
    close(before);
    fence = submit(fd, FENCE_OUT, (void *) 8, 64, 0);
    err = errno;
    int after = dup(0);
    EXPECT_TRUE(fence < 0 && err == EFAULT && after == before, "it is lost");
    close(after);

    TEST("a shared mapping of a read-only blob");
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x0d};
    bool ok = ioctl(fd, IOC_CREATE_BLOB, &blob) == 0;
    void *shared = mmap(NULL, BLOB_SIZE, PROT_READ, MAP_SHARED, fd,
                        (off_t) map_offset(fd, blob.bo));
    EXPECT_TRUE(ok && shared == MAP_FAILED && errno == ENOMEM,
                "want ENOMEM, not a copy");
    gem_close(fd, blob.bo);

    TEST("surplus descriptors are closed");
    blob = (struct blob) {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x1d};
    ok = ioctl(fd, IOC_CREATE_BLOB, &blob) == 0 && map_blob(fd, blob.bo);
    gem_close(fd, blob.bo);
    blob = (struct blob) {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x2d};
    ok = ok && ioctl(fd, IOC_CREATE_BLOB, &blob) == 0 && map_blob(fd, blob.bo);
    int other = open_context();
    blob.id = 0x3d;
    ok = ok && blob_error(other, blob) == EIO;
    close(other);
    uint32_t held[] = {5, res, 4};
    if (mem)
        mem[1] = 99;
    fence = submit(fd, FENCE_OUT, held, sizeof(held), 0);
    EXPECT_TRUE(ok && mem && readable(fence, 5000) && mem[1] == 0, "leaked");
    close(fence);
    gem_close(fd, blob.bo);
    gem_close(fd, bo);
}

/* render-model.py names its socket relative to where elfuse starts. */
static void test_model_chdir(void)
{
    TEST("a guest chdir keeps the server reachable");
    int here = open(".", O_RDONLY | O_DIRECTORY);

    /* Deeper than the name's leading ".."s, which stop at the root. */
    char top[] = "/tmp/render-chdir-XXXXXX";
    bool works = mkdtemp(top) && chdir(top) == 0;
    int depth = 0;
    while (works && depth < 24 && mkdir("d", 0700) == 0 && chdir("d") == 0)
        depth++;
    int fd = open_node();
    works = works && depth == 24 && get_param(fd, 3) == 1;
    while (depth-- > 0 && chdir("..") == 0)
        rmdir("d");
    rmdir(top);
    EXPECT_TRUE(fchdir(here) == 0 && works, "cannot open the node");
    close(fd);
    close(here);
}

static void test_model_close(int fd)
{
    uint32_t res = 0, bo = create_blob(fd, &res), extra = create_blob(fd, NULL);
    volatile uint32_t *mem = map_blob(fd, bo);
    int dmabuf = export_blob(fd, extra);
    struct stall stall = {.fd = fd, .cmds = {1, res, 0, 1, 1, 4, 1000}};
    pthread_t thread;
    TEST("a close does not wait for the server");
    int err = mem ? pthread_create(&thread, NULL, stalled_submit, &stall) : 0;
    if (!mem || err) {
        errno = err;
        FAIL("setup failed");
        return;
    }
    for (int i = 0; i < 5000 && !mem[0]; i++)
        usleep(1000);
    gem_close(fd, extra);
    close(dmabuf);
    EXPECT_TRUE(mem[0] && !atomic_load(&stall.answered), "it waited");
    pthread_join(thread, NULL);
    gem_close(fd, bo);
}

/* A blob that server_blobs counts, or 0. */
static uint32_t counted_blob(int fd)
{
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x7a};
    return ioctl(fd, IOC_CREATE_BLOB, &blob) == 0 ? blob.bo : 0;
}

/* How many of those the server has for all connections, asked over @fd, or -1.
 */
static int server_blobs(int fd, uint32_t res, volatile uint32_t *mem)
{
    uint32_t ask[] = {7, res, 0};
    int fence = submit(fd, FENCE_OUT, ask, sizeof(ask), 0);
    int live = fence > 0 && readable(fence, 5000) ? (int) mem[0] : -1;
    close(fence);
    return live;
}

/* Wait up to 5 s until the server has @want of them. A question without an
 * answer ends the wait too.
 */
static bool server_reaches(int fd,
                           uint32_t res,
                           volatile uint32_t *mem,
                           int want)
{
    long end = now_ms() + 5000;
    int live;
    while ((live = server_blobs(fd, res, mem)) != want) {
        if (live < 0 || now_ms() >= end)
            return false;
        usleep(10000);
    }
    return true;
}

/* The count is asked over another open, so that nothing else is sent on the one
 * that has the blobs.
 */
static void test_model_idle_close(void)
{
    uint32_t res = 0, mark = 0;
    int ask = open_context(), fd = open_context();
    volatile uint32_t *mem = map_blob(ask, create_blob(ask, &res));
    uint32_t one = counted_blob(fd), two = counted_blob(fd);
    uint32_t three = counted_blob(fd), kept = create_blob(fd, &mark);
    int dmabuf = export_blob(fd, two);
    volatile uint32_t *seen = map_blob(fd, kept);
    TEST("the server frees a blob without another request");
    if (!mem || !seen || dmabuf < 0) {
        FAIL("setup failed");
        return;
    }
    bool ok = server_blobs(ask, res, mem) == 3 && gem_close(fd, one) == 0 &&
              server_reaches(ask, res, mem, 2);
    ok = ok && gem_close(fd, two) == 0 && server_blobs(ask, res, mem) == 2;
    ok = ok && close(dmabuf) == 0 && server_reaches(ask, res, mem, 1);
    EXPECT_TRUE(ok, "it still has a closed blob");

    TEST("a blob closed during a request goes after it");
    struct stall stall = {.fd = fd, .cmds = {1, mark, 0, 1, 1, 4, 700}};
    pthread_t thread;
    int err = pthread_create(&thread, NULL, stalled_submit, &stall);
    if (err) {
        errno = err;
        FAIL("setup failed");
        return;
    }
    for (int i = 0; i < 5000 && !seen[0]; i++)
        usleep(1000);
    ok = seen[0] && gem_close(fd, three) == 0 && !atomic_load(&stall.answered);
    pthread_join(thread, NULL);
    EXPECT_TRUE(ok && server_reaches(ask, res, mem, 0),
                "the close waited, or the server still has the blob");
    close(fd);
    close(ask);
}

struct held_submit {
    struct exec exec;
    int fd;
    int err;
};

static void *send_held(void *arg)
{
    struct held_submit *held = arg;
    held->err = ioctl(held->fd, IOC_EXEC, &held->exec) < 0 ? errno : 0;
    return NULL;
}

/* Submit with a blob whose handle goes while the submit waits for a fence of
 * @other, and let the server count the blobs when the commands arrive.
 *
 * Returns the count, -1 when a step failed, or -2 when the handle went too
 * early or too late to tell.
 */
static int count_at_submit(int fd,
                           int other,
                           uint32_t res,
                           volatile uint32_t *mem)
{
    uint32_t delay[] = {2, 400}, ask[] = {7, res, 0};
    uint32_t bo = counted_blob(fd), handles[] = {bo, bo};
    int fence = submit(other, FENCE_OUT, delay, sizeof(delay), 0);
    if (!bo || fence < 0)
        return -1;
    struct held_submit held = {
        .fd = fd,
        .exec = {.flags = FENCE_IN | ON_RING,
                 .fence_fd = fence,
                 .size = sizeof(ask),
                 .command = (uintptr_t) ask,
                 .num_bo_handles = 2,
                 .bo_handles = (uintptr_t) handles},
    };
    pthread_t thread;
    mem[0] = 0xdead;
    int err = pthread_create(&thread, NULL, send_held, &held);
    if (err) {
        errno = err;
        return -1;
    }
    usleep(100000);
    bool closed = gem_close(fd, bo) == 0, pending = !readable(fence, 0);
    pthread_join(thread, NULL);
    close(fence);
    if (!closed || (held.err && held.err != ENOENT))
        return -1;
    if (held.err || !pending)
        return -2;

    /* The commands of an earlier submit have run when a later one's have. */
    fence = submit(fd, FENCE_OUT, NULL, 0, 0);
    bool done = readable(fence, 5000);
    close(fence);
    return done ? (int) mem[0] : -1;
}

static void test_model_held_blobs(int other)
{
    uint32_t res = 0;
    int fd = open_context();
    volatile uint32_t *mem = map_blob(fd, create_blob(fd, &res));
    TEST("a submit keeps its blobs until it is sent");
    if (!mem) {
        FAIL("setup failed");
        close(fd);
        return;
    }
    int live = -2;
    for (int i = 0; live == -2 && i < 5; i++)
        live = count_at_submit(fd, other, res, mem);
    EXPECT_EQ(live, 1, "the server freed it first");
    TEST("a sent submit keeps no blob");
    EXPECT_TRUE(server_reaches(fd, res, mem, 0), "the server still has it");

    TEST("a failed submit keeps no blob");
    uint32_t bo = counted_blob(fd), handles[] = {bo, 999};
    struct exec exec = {.num_bo_handles = 2, .bo_handles = (uintptr_t) handles};
    bool failed = ioctl(fd, IOC_EXEC, &exec) < 0 && errno == ENOENT;
    exec.num_bo_handles = 1;
    exec.command = 8;
    exec.size = 64;
    failed = failed && ioctl(fd, IOC_EXEC, &exec) < 0 && errno == EFAULT;
    exec.size = 0;
    exec.flags = FENCE_IN;
    exec.fence_fd = -1;
    failed = failed && ioctl(fd, IOC_EXEC, &exec) < 0 && errno == EINVAL;
    EXPECT_TRUE(failed && server_blobs(fd, res, mem) == 1 &&
                    gem_close(fd, bo) == 0 && server_reaches(fd, res, mem, 0),
                "wrong errno, or the server still has it");
    close(fd);
}

/* Start a submit that the server answers after 700 ms, less than the second
 * that an execve waits, and wait until the server has it. false with errno set
 * when that fails.
 */
static bool start_stall(struct stall *stall, pthread_t *thread)
{
    uint32_t res = 0, bo = create_blob(stall->fd, &res);
    volatile uint32_t *mem = map_blob(stall->fd, bo);
    uint32_t cmds[7] = {1, res, 0, 1, 1, 4, 700};
    memcpy(stall->cmds, cmds, sizeof(cmds));
    int err = mem ? pthread_create(thread, NULL, stalled_submit, stall) : errno;
    for (int i = 0; !err && i < 5000 && !mem[0]; i++)
        usleep(1000);
    if (!err && !mem[0]) {
        pthread_join(*thread, NULL);
        err = ETIMEDOUT;
    }
    errno = err;
    return !err;
}

/* The fence's number is taken before the server sees the submit. The answers
 * for such a number were measured on Linux 6.18, on one that an open of a FIFO
 * holds while it waits for a writer.
 */
static void test_model_reserved(int fd)
{
    enum { NSOURCES = 4 };
    int sources[NSOURCES] = {open("/dev/null", O_RDONLY), eventfd(0, 0),
                             epoll_create1(0), fd};
    int next = dup(fd);
    close(next);
    struct stall stall = {.fd = fd};
    pthread_t thread;
    TEST("nothing takes a pending fence's number");
    bool ok = start_stall(&stall, &thread);
    if (!ok) {
        FAIL("setup failed");
        goto out;
    }
    for (int i = 0; i < NSOURCES; i++)
        ok = dup3(sources[i], next, 0) < 0 && errno == EBUSY && ok;
    ok = close(next) < 0 && errno == EBADF && ok;
    int other = dup(fd);
    ok = other > next && ok;
    bool pending = !atomic_load(&stall.answered);
    pthread_join(thread, NULL);
    EXPECT_TRUE(ok && pending && stall.fence == next,
                "want EBUSY from dup3, then the number for the fence");
    close(other);
out:
    for (int i = 0; i < NSOURCES - 1; i++)
        close(sources[i]);
}

static void test_model_signal(int fd)
{
    uint32_t res = 0, bo = create_blob(fd, &res);
    uint32_t slow[] = {4, 500};
    struct sigaction act = {.sa_handler = on_alarm}, old;
    struct itimerval soon = {.it_value.tv_usec = 100000};
    TEST("a handled signal does not end a request");
    sigaction(SIGALRM, &act, &old);
    setitimer(ITIMER_REAL, &soon, NULL);
    int fence = submit(fd, FENCE_OUT, slow, sizeof(slow), 0);
    EXPECT_TRUE(
        bo && fence > 0 && readable(fence, 5000) && create_blob(fd, NULL) != 0,
        "the request or the connection failed");
    sigaction(SIGALRM, &old, NULL);
    close(fence);
}

static void *failing_execve(void *arg)
{
    (void) arg;
    usleep(100000); /* the main thread is in its request by then */
    execl("/nonexistent", "nonexistent", (char *) NULL);
    return errno == ENOENT ? NULL : &fails;
}

static int stalled_create(int fd)
{
    return blob_error(
        fd,
        (struct blob) {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x57});
}

static void *stalled_thread(void *arg)
{
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    stalled_create(*(int *) arg);
    return NULL;
}

/* An open without O_CLOEXEC outlives an execve, and so does its connection,
 * although another thread waits for a reply when the execve ends that thread.
 */
static void test_model_exec(void)
{
    TEST("an execve during a request keeps the connection");
    pid_t pid = fork();
    if (pid == 0) {
        struct stall stall = {.fd = open_context()};
        pthread_t thread;
        char number[16];
        snprintf(number, sizeof(number), "%d", stall.fd);
        fcntl(stall.fd, F_SETFD, 0);
        if (start_stall(&stall, &thread))
            execl("/proc/self/exe", "test-render-node", "after-exec", number,
                  (char *) NULL);
        _exit(2);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    EXPECT_EQ(status, 0, "the open is no longer usable");

    /* The thread that waits gives up in time for the execve to go on. */
    TEST("an execve during a request without an answer");
    pid = fork();
    if (pid == 0) {
        int hung = open_context(), other = open_context();
        pthread_t thread;
        char number[16];
        snprintf(number, sizeof(number), "%d", other);
        fcntl(other, F_SETFD, 0);
        if (pthread_create(&thread, NULL, stalled_thread, &hung) == 0) {
            usleep(300000);
            execl("/proc/self/exe", "test-render-node", "after-exec", number,
                  (char *) NULL);
        }
        _exit(2);
    }
    long from = now_ms();
    waitpid(pid, &status, 0);
    EXPECT_TRUE(status == 0 && now_ms() - from < 4000,
                "it failed, or waited for the request's own limit");

    /* The main thread runs the execve of any other, and has to be out of its
     * request for that. The answer takes longer than an execve that ends
     * threads would wait.
     */
    TEST("a failed execve leaves a request alone");
    pid = fork();
    if (pid == 0) {
        int fd = open_context();
        uint32_t slow[] = {4, 1500};
        pthread_t thread;
        bool ok = submit(fd, 0, slow, sizeof(slow), 0) == 0 &&
                  pthread_create(&thread, NULL, failing_execve, NULL) == 0;
        void *failed = NULL;
        ok = ok && create_blob(fd, NULL) != 0 &&
             pthread_join(thread, &failed) == 0 && !failed &&
             create_blob(fd, NULL) != 0;
        _exit(ok ? 0 : 1);
    }
    status = -1;
    waitpid(pid, &status, 0);
    EXPECT_EQ(status, 0, "the request or the connection was given up");
}

/* The server would crash on these, so they must not reach it. */
static void test_model_capsets(void)
{
    struct exec exec = {.flags = FENCE_OUT};
    int fd = open_node();
    TEST("no request without a context");
    EXPECT_TRUE(!create_blob(fd, NULL) && errno == EINVAL &&
                    ioctl(fd, IOC_EXEC, &exec) < 0 && errno == EINVAL,
                "want EINVAL");
    TEST("a capset the server lacks");
    EXPECT_EQ(context_error(1, (uint64_t[]) {1, 1}), EINVAL, "want EINVAL");
    TEST("CONTEXT_INIT still works after them");
    EXPECT_TRUE(init_context(fd) == 0 && create_blob(fd, NULL) == 1, "refused");
    close(fd);
}

static void test_model_lost_server(int fd)
{
    int other = open_context();
    TEST("a refused blob ends one open");
    int err = blob_error(
        other,
        (struct blob) {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0xbad});
    EXPECT_TRUE(err == EIO && !create_blob(other, NULL) && errno == EIO &&
                    create_blob(fd, NULL) != 0,
                "want EIO there and success here");

    /* The old mapping has to stay apart from the one now at its offset. */
    TEST("freed blobs and failed creates give their offsets back");
    uint32_t bo = create_blob(fd, NULL);
    uint64_t before = map_offset(fd, bo);
    volatile uint32_t *old = map_blob(fd, bo);
    gem_close(fd, bo);
    struct blob big = {.mem = 2, .flags = 1, .size = (1ull << 40) - 16384};
    err = blob_error(other, big);
    bo = create_blob(fd, NULL);
    volatile uint32_t *new = map_blob(fd, bo);
    EXPECT_TRUE(err == EIO && before && map_offset(fd, bo) == before,
                "the next blob got another offset");
    TEST("a mapping outlives its offset");
    bool apart = old && new;
    if (apart) {
        *old = 1;
        *new = 2;
        apart = *old == 1 && msync((void *) old, BLOB_SIZE, MS_ASYNC) == 0 &&
                *new == 2 && munmap((void *) old, BLOB_SIZE) == 0 && *new == 2;
        munmap((void *) new, BLOB_SIZE);
    }
    EXPECT_TRUE(apart, "the two blobs share memory");
    gem_close(fd, bo);
    close(other);

    TEST("a blob with less memory than it asked for");
    other = open_context();
    err = blob_error(
        other,
        (struct blob) {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x5a});
    EXPECT_EQ(err, EIO, "want EIO");
    close(other);

    TEST("a blob that is a regular file");
    other = open_context();
    err = blob_error(
        other,
        (struct blob) {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x9f});
    EXPECT_EQ(err, EIO, "want EIO");
    close(other);
}

/* Each thread writes to a blob of its own through the shared connection, and
 * keeps the handle table and the dma-buf bookkeeping busy meanwhile.
 */
static void *model_worker(void *arg)
{
    int fd = *(int *) arg;
    uint32_t res = 0, bo = create_blob(fd, &res);
    uint32_t *mem = map_blob(fd, bo);
    bool ok = mem != NULL;
    for (uint32_t i = 1; ok && i <= 50; i++) {
        uint32_t fill[] = {1, res, 0, 4, i};
        uint32_t extra = create_blob(fd, NULL);
        int dmabuf = export_blob(fd, extra), alias = dup(dmabuf);
        close(dmabuf);
        ok = extra != 0 && import_blob(fd, alias) == extra &&
             gem_close(fd, extra) == 0;
        close(alias);
        int fence = submit(fd, FENCE_OUT, fill, sizeof(fill), 0);
        ok = ok && fence > 0 && readable(fence, 5000) && mem[3] == i;
        close(fence);
    }
    return ok ? NULL : arg;
}

/* Wait until the server has left more than @count requests without an answer,
 * and return how many.
 *
 * Returns 0 when that takes longer than 10 s.
 */
static uint32_t stalled_requests(uint32_t count)
{
    uint32_t res = 0, seen = 0;
    int fd = open_context();
    volatile uint32_t *mem = map_blob(fd, create_blob(fd, &res));
    uint32_t ask[] = {6, res, 0};
    for (int i = 0; mem && seen <= count && i < 200; i++) {
        int fence = submit(fd, FENCE_OUT, ask, sizeof(ask), 0);
        seen = fence > 0 && readable(fence, 5000) ? mem[0] : 0;
        close(fence);
        if (seen <= count)
            usleep(50000);
    }
    close(fd);
    return seen > count ? seen : 0;
}

/* A request ends by itself after this long. */
#define REQUEST_LIMIT_MS 5000

/* What stalled_requests returned last. A child inherits it. */
static uint32_t stalled;

/* In a child, start a request that the server never answers, with @on_thread
 * from a thread that blocks every signal, and then run @next.
 *
 * Returns the child's wait status, or -1 when it still runs shortly before the
 * request would end by itself.
 */
static int stalled_child(bool on_thread, int (*next)(int fd), int sig)
{
    pid_t pid = fork();
    if (pid == 0) {
        int fd = open_context();
        pthread_t thread;
        if (on_thread &&
            (pthread_create(&thread, NULL, stalled_thread, &fd) != 0 ||
             !stalled_requests(stalled)))
            _exit(2);
        _exit(next(fd));
    }
    if (pid < 0)
        return -1;
    stalled = stalled_requests(stalled);
    long end = now_ms() + REQUEST_LIMIT_MS - 1000;
    if (on_thread)
        usleep(500000); /* @next queues in elfuse, where nothing shows it */
    if (sig && stalled)
        kill(pid, sig);
    while (now_ms() < end) {
        int status;
        if (waitpid(pid, &status, WNOHANG) == pid)
            return status;
        usleep(50000);
    }
    kill(pid, SIGKILL);
    return -1;
}

/* The reply takes 8 s, but a byte of it comes every 50 ms. */
static int slow_caps(int fd)
{
    static uint32_t data[40];
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x51};
    struct caps caps = {.id = CAPSET_VENUS, .size = sizeof(data)};
    if (blob_error(fd, blob))
        return 2;
    return get_caps(fd, caps, data);
}

static int stalled_alarm(int fd)
{
    alarm(1);
    return stalled_create(fd);
}


static int exec_with_open(int fd)
{
    (void) fd;
    char number[16];
    int other = open_context();
    fcntl(other, F_SETFD, 0);
    snprintf(number, sizeof(number), "%d", other);
    execl("/proc/self/exe", "test-render-node", "after-exec", number,
          (char *) NULL);
    return 2;
}

enum { QUEUED = 16 };

struct queued {
    int fd;
    uint32_t cmds[7]; /* count in a word of its own, then take 10 ms */
};

static void *submit_forever(void *arg)
{
    struct queued *q = arg;
    for (;;) {
        q->cmds[4]++;
        close(submit(q->fd, FENCE_OUT, q->cmds, sizeof(q->cmds), 0));
    }
}

static uint32_t submits_served(int fd, uint32_t bo)
{
    volatile uint32_t *mem = map_blob(fd, bo);
    uint32_t sum = 0;
    for (int i = 0; mem && i < QUEUED; i++)
        sum += mem[i];
    return sum;
}

/* Execve while QUEUED threads want the connection.
 *
 * Returns how many of their requests the server still got, or -1.
 */
static int served_after_exec(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        static struct queued queued[QUEUED];
        char fd_arg[16], bo_arg[16], seen[16];
        uint32_t res = 0;
        int fd = open_context();
        uint32_t bo = create_blob(fd, &res);
        fcntl(fd, F_SETFD, 0);
        for (uint32_t i = 0; i < QUEUED; i++) {
            pthread_t thread;
            queued[i] = (struct queued) {fd, {1, res, 4 * i, 1, 0, 4, 10}};
            if (pthread_create(&thread, NULL, submit_forever, &queued[i]) != 0)
                _exit(255);
        }
        usleep(150000);
        snprintf(fd_arg, sizeof(fd_arg), "%d", fd);
        snprintf(bo_arg, sizeof(bo_arg), "%u", bo);
        snprintf(seen, sizeof(seen), "%u", submits_served(fd, bo));
        execl("/proc/self/exe", "test-render-node", "after-exec", fd_arg,
              bo_arg, seen, (char *) NULL);
        _exit(255);
    }
    int status;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) == 255)
        return -1;
    return WEXITSTATUS(status);
}

static void test_model_exec_queue(void)
{
    int least = served_after_exec();
    TEST("an execve does not wait for the requests queued behind one");
    for (int i = 0; i < 4 && least >= 0; i++) {
        int served = served_after_exec();
        least = served < least ? served : least;
    }
    EXPECT_TRUE(least >= 0 && least <= 3, "the server got them");
}

static int plain_create(int fd)
{
    return create_blob(fd, NULL) ? 0 : 1;
}

static int check_arguments(int fd)
{
    struct exec bad_ring = {.flags = 4, .ring_idx = 64};
    bool ok = ioctl(fd, IOC_EXEC, &bad_ring) < 0 && errno == EINVAL &&
              init_context(fd) < 0 && errno == EEXIST;
    return ok ? 0 : 1;
}

static void test_model_stall(void)
{
    TEST("SIGTERM ends a wait for a stalled server");
    int status = stalled_child(false, stalled_create, SIGTERM);
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
                "not ended by SIGTERM");
    TEST("SIGTERM ends a wait for a slow server");
    status = stalled_child(false, slow_caps, SIGTERM);
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
                "not ended by SIGTERM");
    TEST("alarm() ends a wait for a stalled server");
    status = stalled_child(false, stalled_alarm, 0);
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM,
                "not ended by SIGALRM");
    TEST("an execve does not wait for a stalled server");
    EXPECT_EQ(stalled_child(true, exec_with_open, 0), 0,
              "it waited, or another open is no longer usable");
    TEST("SIGTERM ends a wait behind another request");
    status = stalled_child(true, plain_create, SIGTERM);
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
                "not ended by SIGTERM");
    TEST("argument checks do not wait for another request");
    EXPECT_EQ(stalled_child(true, check_arguments, 0), 0,
              "want EINVAL and EEXIST while the server stalls");
}

/* Whether @fd is a node whose open belongs to another process: it has the
 * file's identity, and what would need the open fails.
 */
static bool is_dead_node(int fd)
{
    struct stat st;
    char byte;
    return fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) &&
           get_param(fd, 1) == -ENODEV && read(fd, &byte, 1) < 0 &&
           errno == ENODEV &&
           mmap(NULL, BLOB_SIZE, PROT_READ, MAP_SHARED, fd, 0) == MAP_FAILED &&
           errno == ENODEV;
}

/* Linux keeps the open usable in a child. elfuse keeps the number, so that no
 * other file gets it while the child's Mesa still holds it.
 */
static void test_model_child(int fd)
{
    TEST("a fork child keeps the node's number");
    pid_t pid = fork();
    if (pid == 0) {
        int copy = dup(fd), other = open(NODE, O_RDWR);
        bool ok = is_dead_node(fd) && copy > 0 && is_dead_node(copy) &&
                  other > 0 && other != fd && get_param(other, 1) >= 0;
        pid_t inner = fork();
        if (inner == 0)
            _exit(is_dead_node(fd) ? 0 : 1);
        int status = -1;
        ok = waitpid(inner, &status, 0) == inner && status == 0 && ok;
        ok = close(fd) == 0 && is_dead_node(copy) && ok;
        _exit(ok ? 0 : 1);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    EXPECT_TRUE(status == 0 && create_blob(fd, NULL) != 0,
                "want ENODEV in the child and a working open here");
}

/* The parent has the open behind the child's node. It ends here, not only the
 * node, because all nodes of a process share the pipe behind them.
 */
static void test_model_child_events(void)
{
    int fd = open_context(), gone[2], result[2];
    TEST("the parent's exit is no event in a fork child");
    if (pipe(gone) != 0 || pipe(result) != 0) {
        FAIL("setup failed");
        return;
    }
    pid_t parent = fork();
    if (parent == 0) {
        int node = open_context();
        char byte = 0;
        if (fork() != 0)
            _exit(0);
        close(gone[1]);
        bool quiet = read(gone[0], &byte, 1) == 0 && poll_bits(node) == 0 &&
                     epoll_reports(node, EPOLLIN, 0);
        write(result[1], quiet ? "y" : "n", 1);
        _exit(0);
    }
    close(gone[1]);
    close(result[1]);
    char byte = 0;
    ssize_t got = read(result[0], &byte, 1);
    waitpid(parent, NULL, 0);
    EXPECT_TRUE(parent > 0 && got == 1 && byte == 'y',
                "the child's node looks readable");
    close(gone[0]);
    close(result[0]);
    close(fd);
}

static void test_model_lost_fence(void)
{
    uint32_t busy[] = {2, 300};
    int fd = open_context();
    TEST("a pending fence is not signalled when its node closes");
    int fence = submit(fd, FENCE_OUT, busy, sizeof(busy), 0);
    close(fd);
    EXPECT_TRUE(fence > 0 && !readable(fence, 600), "it turned readable");
    close(fence);
}

/* @fd as another process would get it: a plain descriptor, whose size nobody
 * checks before the mapping is made.
 */
static int pass_fd(int fd)
{
    int pair[2], got = -1;
    char byte = 0, room[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {&byte, 1};
    struct msghdr msg = {.msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = room,
                         .msg_controllen = sizeof(room)};
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        return -1;
    if (sendmsg(pair[0], &msg, 0) == 1 && recvmsg(pair[1], &msg, 0) == 1 &&
        (cmsg = CMSG_FIRSTHDR(&msg)))
        memcpy(&got, CMSG_DATA(cmsg), sizeof(got));
    close(pair[0]);
    close(pair[1]);
    return got;
}

/* The mapping is longer than the blob, which macOS refuses when elfuse has
 * already taken the old one apart.
 */
static void test_model_failed_place(int fd)
{
    const size_t size = 4 * BLOB_SIZE;
    uint32_t bo = create_blob(fd, NULL);
    int dmabuf = export_blob(fd, bo), plain = pass_fd(dmabuf);
    TEST("a refused PROT_NONE mapping leaves the old one alone");
    uint32_t *old = mmap(NULL, size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (old == MAP_FAILED) {
        FAIL("setup failed");
        return;
    }
    old[1] = 0x1234;
    EXPECT_TRUE(plain >= 0 &&
                    mmap(old, size, PROT_NONE, MAP_SHARED | MAP_FIXED, plain,
                         0) == MAP_FAILED &&
                    old[1] == 0x1234,
                "it was accepted, or the old bytes are gone");
    munmap(old, size);
    close(plain);
    close(dmabuf);
    gem_close(fd, bo);
}

/* The server's memory for this blob is twice as large as asked. */
static void test_model_large_memory(int fd)
{
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x9c};
    TEST("a dma-buf has the size its blob was created with");
    int dmabuf =
        ioctl(fd, IOC_CREATE_BLOB, &blob) ? -1 : export_blob(fd, blob.bo);
    pid_t pid = fork();
    struct stat st;
    bool ok = dmabuf >= 0 && fstat(dmabuf, &st) == 0 &&
              st.st_size == BLOB_SIZE &&
              lseek(dmabuf, 0, SEEK_END) == BLOB_SIZE &&
              mmap(NULL, 2 * BLOB_SIZE, PROT_READ, MAP_SHARED, dmabuf, 0) ==
                  MAP_FAILED &&
              errno == EINVAL;
    if (pid == 0)
        _exit(ok ? 0 : 1);
    int status = -1;
    EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid && ok && status == 0,
                "the larger size shows, here or in a fork child");
    close(dmabuf);
    gem_close(fd, blob.bo);
}

/* Have the server answer the next open 1 s late. */
static bool delay_open(int fd)
{
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x9a};
    return blob_error(fd, blob) == 0;
}

static void test_model_open_signal(int fd)
{
    struct sigaction act = {.sa_handler = on_alarm}, old;
    struct itimerval soon = {.it_value.tv_usec = 100000};
    TEST("a handled signal does not end an open");
    sigaction(SIGALRM, &act, &old);
    bool ok = delay_open(fd);
    long from = now_ms();
    setitimer(ITIMER_REAL, &soon, NULL);
    int node = open(NODE, O_RDWR);
    EXPECT_TRUE(ok && node >= 0 && now_ms() - from >= 800,
                "it failed, or the server was not late");
    sigaction(SIGALRM, &old, NULL);
    close(node);

    TEST("a signal that ends the process ends an open");
    ok = delay_open(fd);
    from = now_ms();
    pid_t pid = fork();
    if (pid == 0) {
        setitimer(ITIMER_REAL, &soon, NULL);
        _exit(open(NODE, O_RDWR) >= 0 ? 1 : 2);
    }
    int status = 0;
    EXPECT_TRUE(ok && pid > 0 && waitpid(pid, &status, 0) == pid &&
                    WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM &&
                    now_ms() - from < 800,
                "it waited for the server");
}

static void *late_create(void *arg)
{
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x9b};
    return blob_error(*(int *) arg, blob) ? arg : NULL;
}

/* A request takes 4 s of its 5. The blobs closed meanwhile are sent after it,
 * more than the socket holds, and the server does not read for 1.5 s.
 */
static void test_model_late_unrefs(int fd)
{
    static uint32_t names[3000];
    pthread_t thread;
    void *failed = &thread;
    TEST("blobs closed during a request get time of their own");
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(names) / sizeof(names[0]); i++)
        ok = (names[i] = create_blob(fd, NULL)) != 0;
    if (!ok || pthread_create(&thread, NULL, late_create, &fd) != 0) {
        FAIL("setup failed");
        return;
    }
    usleep(500000);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        gem_close(fd, names[i]);
    pthread_join(thread, &failed);
    EXPECT_TRUE(!failed && create_blob(fd, NULL) != 0,
                "the connection is gone");
}

/* The same number of blobs closed while the server does not read. What does not
 * fit in the socket goes out with the next requests.
 */
static void test_model_unread_unrefs(int fd)
{
    static uint32_t names[3000];
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x9d};
    uint32_t res = 0, *mem = map_blob(fd, create_blob(fd, &res));
    TEST("a close does not wait for a server that does not read");
    bool ok = mem != NULL;
    for (size_t i = 0; ok && i < sizeof(names) / sizeof(names[0]); i++)
        ok = (names[i] = counted_blob(fd)) != 0;
    ok = ok && blob_error(fd, blob) == 0;
    long from = now_ms();
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        gem_close(fd, names[i]);
    long took = now_ms() - from;
    EXPECT_TRUE(ok && took < 1000 && server_reaches(fd, res, mem, 0),
                "it waited, or the server was not told later");
}

static void test_model_stopped(int fd)
{
    struct blob blob = {.mem = 2, .flags = 1, .size = BLOB_SIZE, .id = 0x99};
    TEST("the time elfuse is stopped does not count");
    EXPECT_TRUE(blob_error(fd, blob) == 0 && create_blob(fd, NULL) != 0,
                "the connection is gone, though the server answered");
}

struct unanswered {
    int fd;
    int (*request)(int fd);
    int err;
};

static void *unanswered_request(void *arg)
{
    struct unanswered *call = arg;
    call->err = call->request(call->fd);
    return NULL;
}

static int queued_create(int fd)
{
    return create_blob(fd, NULL) ? 0 : errno;
}

/* A server that hangs, or sends its reply too slowly, costs the guest 5 s and
 * the connection, not a thread for good.
 */
static void test_model_deadline(int fd)
{
    int hung = open_context();
    struct unanswered calls[] = {
        {hung, stalled_create, 0},
        {open_context(), slow_caps, 0},
        {hung, queued_create, 0},
    };
    enum { NCALLS = sizeof(calls) / sizeof(calls[0]) };
    pthread_t threads[NCALLS];
    struct timespec start, end;
    int started = 0;
    TEST("a request without an answer ends after 5 s");
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (started < NCALLS &&
           pthread_create(&threads[started], NULL, unanswered_request,
                          &calls[started]) == 0) {
        /* The last one queues behind the first, so the server has to have that.
         */
        if (++started < NCALLS)
            stalled = stalled_requests(stalled);
    }
    bool ok = started == NCALLS && stalled;
    for (int i = 0; i < started; i++) {
        pthread_join(threads[i], NULL);
        ok = ok && calls[i].err == EIO;
    }
    clock_gettime(CLOCK_MONOTONIC, &end);
    long took = end.tv_sec - start.tv_sec;
    EXPECT_TRUE(ok && took >= 4 && took < 30 && create_blob(fd, NULL) != 0,
                "want EIO from all three, and another open still usable");
    close(hung);
    close(calls[1].fd);
}

/* How many blobs @fd makes before one fails, with that one's errno. */
static int fill_with_blobs(int fd)
{
    int made = 0;
    while (create_blob(fd, NULL))
        made++;
    return made;
}

/* @host_files is the host's kern.maxfilesperproc. A blob takes two of those,
 * above the 1280 that elfuse keeps for the rest, and blobs that earlier cases
 * left open count too.
 */
static void test_model_limits(int host_files)
{
    int fd = open_context();
    int room = (host_files - 1280) / 2, most = room < 8192 ? room : 8192;
    int others = room < 8192 + 64 ? 64 : 0;
    TEST("one open has a limit on blobs");
    int made = fill_with_blobs(fd), err = errno;
    bool ok = made <= most && made >= most - others && err == ENOMEM &&
              gem_close(fd, 7) == 0 && create_blob(fd, NULL) == 7 &&
              create_blob(fd, NULL) == 0 && errno == ENOMEM;
    EXPECT_TRUE(
        ok, "want 8192 or the host's room, then ENOMEM until one is closed");
    TEST("all opens share a limit on blobs");
    int second = open_context(), third = open_context();
    int all = room < 16384 ? room : 16384, before = made + 1;
    made = fill_with_blobs(second) + fill_with_blobs(third);
    ok = made <= 8192 && before + made >= all - 64 && errno == ENOMEM;
    close(fd);
    EXPECT_TRUE(ok && create_blob(third, NULL),
                "want ENOMEM until an open is closed");
    close(second);
    close(third);
}

static void test_model_threads(int fd)
{
    pthread_t threads[4];
    int started = 0, err = 0;
    TEST("four threads on one open");
    while (started < 4 && (err = pthread_create(&threads[started], NULL,
                                                model_worker, &fd)) == 0)
        started++;
    bool ok = started == 4;
    for (int i = 0; i < started; i++) {
        void *failed = NULL;
        pthread_join(threads[i], &failed);
        ok &= !failed;
    }
    if (err != 0)
        errno = err;
    EXPECT_TRUE(ok, "a thread saw a wrong result");
}

static void test_no_renderer(void)
{
    TEST("without a renderer /dev/dri is a plain directory");
    int dir = open("/dev/dri", O_RDONLY | O_DIRECTORY);
    EXPECT_TRUE(dir >= 0 && fchdir(dir) == 0 &&
                    rename("/dev/dri", "/dev/moved") == 0 &&
                    close(open("file", O_CREAT | O_RDWR, 0600)) == 0 &&
                    access("/dev/moved/file", F_OK) == 0,
                "a relative name did not follow the directory");
    close(dir);
}

/* The server is too old, or nobody listens on its socket. */
static void test_refused(void)
{
    struct stat st;
    TEST("no open without a usable server");
    EXPECT_TRUE(stat(NODE, &st) == 0 && open(NODE, O_RDWR) < 0 &&
                    errno == ENODEV && open(NODE, O_RDWR) < 0 &&
                    errno == ENODEV,
                "want ENODEV");
}

struct later {
    int fd;
    const char *exec; /* an execve that fails, first */
};

static void *close_later(void *arg)
{
    struct later *later = arg;
    usleep(300000);
    if (later->exec)
        execl(later->exec, later->exec, (char *) NULL);
    usleep(300000);
    close(later->fd);
    return NULL;
}

/* Whether an open that waits for @later->fd to be closed gets a connection that
 * works. *@node is the new open.
 */
static bool open_after(struct later later, int *node)
{
    pthread_t thread;
    if (pthread_create(&thread, NULL, close_later, &later) != 0)
        return false;
    long from = now_ms();
    *node = open(NODE, O_RDWR);
    bool ok = *node >= 0 && now_ms() - from >= 400;
    pthread_join(thread, NULL);
    return ok && init_context(*node) == 0 && create_blob(*node, NULL) != 0;
}

/* The server serves one client at a time, and dies when it answers one that has
 * gone.
 */
static void test_single(void)
{
    int first = open_context(), second = -1, third = -1;
    TEST("an open that a busy server does not answer ends after 5 s");
    long from = now_ms();
    int node = open(NODE, O_RDWR), err = errno;
    long took = now_ms() - from;
    EXPECT_TRUE(node < 0 && err == EBUSY && took >= 4000 && took < 30000,
                "want EBUSY");
    TEST("the next open waits in its place, and the server survives");
    EXPECT_TRUE(open_after((struct later) {.fd = first}, &second),
                "refused, or the server has gone");
    TEST("a failed execve does not end the wait of an open");
    EXPECT_TRUE(open_after((struct later) {second, "/nonexistent"}, &third),
                "refused, or the server has gone");
    close(third);
}

static void test_virgl(void)
{
    int fd = open_node();
    TEST("a server with virgl gives an open its context");
    int fence = -1;
    bool ok = create_blob(fd, NULL) == 1 &&
              (fence = submit(fd, FENCE_OUT, NULL, 0, 0)) < 0 &&
              errno == EINVAL;
    struct exec exec = {.flags = FENCE_OUT};
    ok = ok && ioctl(fd, IOC_EXEC, &exec) == 0 && readable(exec.fence_fd, 5000);
    EXPECT_TRUE(ok && init_context(fd) < 0 && errno == EEXIST,
                "want success, no rings, and EEXIST from CONTEXT_INIT");
    close(fd);
}

static void test_slow(void)
{
    int fd = open_context();
    test_model_stall();
    test_model_exec_queue();
    test_model_deadline(fd);
    close(fd);
}

/* The rest of the slow cases, because the matrix gives a run 30 s. */
static void test_late(void)
{
    /* Each of these can lose its connection. */
    static void (*const tests[])(int fd) = {
        test_model_stopped, test_model_open_signal, test_model_late_unrefs,
        test_model_unread_unrefs};
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int fd = open_context();
        tests[i](fd);
        close(fd);
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc > 4 && !strcmp(argv[1], "after-exec"))
        return submits_served(atoi(argv[2]), atoi(argv[3])) - atoi(argv[4]);
    if (argc > 2 && !strcmp(argv[1], "after-exec"))
        return create_blob(atoi(argv[2]), NULL) ? 0 : 1;
    static const struct {
        const char *name;
        void (*run)(void);
    } modes[] = {{"none", test_no_renderer}, {"refused", test_refused},
                 {"slow", test_slow},        {"late", test_late},
                 {"single", test_single},    {"virgl", test_virgl}};
    for (size_t i = 0; argc > 1 && i < sizeof(modes) / sizeof(modes[0]); i++) {
        if (strcmp(argv[1], modes[i].name) != 0)
            continue;
        modes[i].run();
        SUMMARY("test-render-node");
        return fails ? 1 : 0;
    }
    test_names();
    int fd = open_context();
    test_file_operations(fd);
    test_open_mode();
    test_queries(fd);
    test_context();
    test_core_commands(fd);
    test_blobs(fd);
    test_msync(fd);
    test_mappings(fd);
    test_shared_places(fd);
    test_reserved_mappings(fd);
    test_dma_buf(fd);
    test_export_mode(fd);
    test_failed_export(fd);
    test_closed_epoll(fd);
    test_fences(fd);
    test_dup();
    test_submit_order(fd);
    test_dup_against_close(fd);
    test_stat_race(fd);
    test_poll_race(fd);
    test_close_during_wait();
    if (argc > 1 && !strcmp(argv[1], "model")) {
        int model_fd = open_context();
        test_model_commands(model_fd);
        test_model_unmappable(model_fd);
        test_model_descriptors(model_fd);
        test_model_chdir();
        test_model_close(model_fd);
        test_model_idle_close();
        test_model_held_blobs(model_fd);
        test_model_reserved(model_fd);
        test_model_signal(model_fd);
        test_model_exec();
        test_model_capsets();
        test_model_lost_server(model_fd);
        test_model_threads(model_fd);
        test_model_child(model_fd);
        test_model_child_events();
        test_model_lost_fence();
        test_model_failed_place(model_fd);
        test_model_large_memory(model_fd);
        test_model_limits(argc > 2 ? atoi(argv[2]) : INT_MAX);
        close(model_fd);
    }
    close(fd);
    SUMMARY("test-render-node");
    return fails ? 1 : 0;
}
