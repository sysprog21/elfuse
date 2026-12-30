/*
 * Sound device tests: /dev/snd as alsa-lib uses it
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Plays silence only. Every case passes on Linux with a virtio sound card.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/magic.h>
#include <sound/asound.h>

#include "test-harness.h"

#define CTL_NODE "/dev/snd/controlC0"
#define PCM_NODE "/dev/snd/pcmC0D0p"
#define PERIOD 480
#define BUFFER 1920
#define LONG_BUFFER 4800 /* 100 ms */
#define FRAME 4

int passes = 0, fails = 0;

static int16_t silence[LONG_BUFFER * 2];

/* Pass when @got is @want, and print both when it is not. */
static void expect_long(const char *name, long got, long want)
{
    TEST(name);
    if (got == want) {
        PASS();
        return;
    }
    printf("(got %ld, want %ld) ", got, want);
    FAIL("wrong value");
}

/* 0, or the errno @request failed with. */
static int call(int fd, unsigned long request, void *arg)
{
    return ioctl(fd, request, arg) < 0 ? errno : 0;
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + (double) ts.tv_nsec / 1e9;
}

static struct snd_interval *interval(struct snd_pcm_hw_params *p, int var)
{
    return &p->intervals[var - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
}

static struct snd_mask *mask(struct snd_pcm_hw_params *p, int var)
{
    return &p->masks[var - SNDRV_PCM_HW_PARAM_FIRST_MASK];
}

static void params_any(struct snd_pcm_hw_params *p)
{
    memset(p, 0, sizeof(*p));
    for (int i = 0; i <= SNDRV_PCM_HW_PARAM_LAST_MASK; i++)
        memset(mask(p, i)->bits, 0xff, sizeof(mask(p, i)->bits));
    for (int i = SNDRV_PCM_HW_PARAM_FIRST_INTERVAL;
         i <= SNDRV_PCM_HW_PARAM_LAST_INTERVAL; i++)
        interval(p, i)->max = UINT32_MAX;
    p->rmask = UINT32_MAX;
}

static void params_mask(struct snd_pcm_hw_params *p, int var, unsigned value)
{
    memset(mask(p, var), 0, sizeof(struct snd_mask));
    mask(p, var)->bits[value / 32] = 1u << (value % 32);
}

static void params_set(struct snd_pcm_hw_params *p, int var, unsigned value)
{
    memset(interval(p, var), 0, sizeof(struct snd_interval));
    interval(p, var)->min = interval(p, var)->max = value;
    interval(p, var)->integer = 1;
}

/* Two-channel 16-bit 48 kHz, the shape aplay is run with. */
static void params_stereo(struct snd_pcm_hw_params *p)
{
    params_any(p);
    params_mask(p, SNDRV_PCM_HW_PARAM_ACCESS, SNDRV_PCM_ACCESS_RW_INTERLEAVED);
    params_mask(p, SNDRV_PCM_HW_PARAM_FORMAT, SNDRV_PCM_FORMAT_S16_LE);
    params_set(p, SNDRV_PCM_HW_PARAM_CHANNELS, 2);
    params_set(p, SNDRV_PCM_HW_PARAM_RATE, 48000);
}

static struct snd_pcm_sync_ptr sync_ptr(int fd)
{
    struct snd_pcm_sync_ptr s = {
        .flags = SNDRV_PCM_SYNC_PTR_HWSYNC | SNDRV_PCM_SYNC_PTR_APPL |
                 SNDRV_PCM_SYNC_PTR_AVAIL_MIN,
    };
    if (ioctl(fd, SNDRV_PCM_IOCTL_SYNC_PTR, &s) < 0)
        s.s.status.state = -errno;
    return s;
}

/* The application pointer, in a state that refuses a hardware look. */
static unsigned long sync_ptr_quiet(int fd)
{
    struct snd_pcm_sync_ptr s = {.flags = SNDRV_PCM_SYNC_PTR_APPL |
                                          SNDRV_PCM_SYNC_PTR_AVAIL_MIN};
    call(fd, SNDRV_PCM_IOCTL_SYNC_PTR, &s);
    return s.c.control.appl_ptr;
}

static struct snd_pcm_status status(int fd)
{
    struct snd_pcm_status st;
    memset(&st, 0xff, sizeof(st));
    if (ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st) < 0)
        st.state = -errno;
    return st;
}

static int state(int fd)
{
    return status(fd).state;
}

/* The state of @fd once it is @want, or after 5 s. */
static int wait_state(int fd, int want)
{
    double start = now();
    while (state(fd) != want && now() - start < 5)
        usleep(5000);
    return state(fd);
}

/* Write @frames of silence: the frames taken, or -errno. */
static long put(int fd, unsigned long frames)
{
    struct snd_xferi x = {.buf = silence, .frames = frames};
    return ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &x) < 0 ? -errno : x.result;
}

static int set_sw(int fd, unsigned long start, unsigned long stop)
{
    struct snd_pcm_sw_params sw = {
        .tstamp_mode = SNDRV_PCM_TSTAMP_ENABLE,
        .period_step = 1,
        .avail_min = PERIOD,
        .start_threshold = start,
        .stop_threshold = stop,
        .proto = SNDRV_PCM_VERSION,
        .tstamp_type = SNDRV_PCM_TSTAMP_TYPE_MONOTONIC,
    };
    return call(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw);
}

/* An open stream in PREPARED that holds @buffer frames, or -1. */
static int open_buffer(int flags, unsigned buffer)
{
    struct snd_pcm_hw_params p;

    /* The virtio card refuses a setup for a moment after a stream that was
     * closed before it started.
     */
    for (int tries = 0; tries < 20; tries++) {
        int fd = open(PCM_NODE, O_RDWR | flags);
        params_stereo(&p);
        params_set(&p, SNDRV_PCM_HW_PARAM_PERIOD_SIZE, PERIOD);
        params_set(&p, SNDRV_PCM_HW_PARAM_BUFFER_SIZE, buffer);
        if (fd >= 0 && !call(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &p) &&
            !set_sw(fd, buffer, buffer) &&
            !call(fd, SNDRV_PCM_IOCTL_PREPARE, NULL))
            return fd;
        if (fd >= 0)
            close(fd);
        usleep(50000);
    }
    return -1;
}

/* One with aplay's buffer. */
static int open_ready(int flags)
{
    return open_buffer(flags, BUFFER);
}

static void test_nodes(void)
{
    struct stat st;
    TEST("controlC0 is 116:0");
    EXPECT_TRUE(stat(CTL_NODE, &st) == 0 && S_ISCHR(st.st_mode) &&
                    st.st_rdev == makedev(116, 0),
                "wrong node");
    TEST("pcmC0D0p is 116:16");
    EXPECT_TRUE(stat(PCM_NODE, &st) == 0 && S_ISCHR(st.st_mode) &&
                    st.st_rdev == makedev(116, 16),
                "wrong node");
    TEST("a second card is absent");
    EXPECT_ERRNO(open("/dev/snd/controlC1", O_RDONLY), ENOENT, "want ENOENT");
    TEST("O_DIRECTORY on a node");
    EXPECT_ERRNO(open(PCM_NODE, O_RDWR | O_DIRECTORY), ENOTDIR, "want ENOTDIR");

    int seen = 0;
    DIR *dir = opendir("/dev/snd");
    for (struct dirent *e; dir && (e = readdir(dir));)
        seen += e->d_type == DT_CHR && (!strcmp(e->d_name, "controlC0") ||
                                        !strcmp(e->d_name, "pcmC0D0p"));
    if (dir)
        closedir(dir);
    expect_long("/dev/snd lists both as devices", seen, 2);
}

/* The directory is served from a host one, which must not show. Ends in "/". */
static void test_directory(void)
{
    struct stat named, held;
    struct statfs fs;
    char link[32], name[64] = "";
    int dir = open("/dev/snd", O_RDONLY | O_DIRECTORY);

    TEST("fstat of the directory agrees with stat");
    EXPECT_TRUE(dir >= 0 && stat("/dev/snd", &named) == 0 &&
                    fstat(dir, &held) == 0 && named.st_dev == held.st_dev &&
                    named.st_ino == held.st_ino &&
                    named.st_mode == held.st_mode,
                "they differ");
    TEST("/dev/snd is on a tmpfs");
    EXPECT_TRUE(statfs("/dev/snd", &fs) == 0 && fs.f_type == TMPFS_MAGIC &&
                    fstatfs(dir, &fs) == 0 && fs.f_type == TMPFS_MAGIC,
                "wrong file system");
    snprintf(link, sizeof(link), "/proc/self/fd/%d", dir);
    TEST("the descriptor's link names it");
    EXPECT_TRUE(
        readlink(link, name, sizeof(name) - 1) > 0 && !strcmp(name, "/dev/snd"),
        name);
    TEST("getcwd after fchdir");
    EXPECT_TRUE(fchdir(dir) == 0 && getcwd(name, sizeof(name)) &&
                    !strcmp(name, "/dev/snd"),
                name);
    TEST("a node by its name in the current directory");
    EXPECT_TRUE(stat("controlC0", &held) == 0 && S_ISCHR(held.st_mode),
                "not a character device");
    TEST("a name that leaves the directory");
    EXPECT_TRUE(stat("/dev/snd/../null", &held) == 0 && S_ISCHR(held.st_mode),
                "not a character device");
    if (dir >= 0)
        close(dir);
    if (chdir("/") < 0)
        perror("chdir");
}

/* /proc/self/fd names the node, and an open of that link is a new open. */
static void test_fd_link(void)
{
    char link[32], name[64] = "";
    int version = 0, fd = open(CTL_NODE, O_RDONLY);
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    TEST("the link of an open node");
    EXPECT_TRUE(
        readlink(link, name, sizeof(name) - 1) > 0 && !strcmp(name, CTL_NODE),
        "wrong name");
    int again = open(link, O_RDONLY);
    expect_long("an open through the link is the node",
                call(again, SNDRV_CTL_IOCTL_PVERSION, &version), 0);
    close(again);
    close(fd);
}

/* What a descriptor opened for one direction refuses, on a fresh stream. */
static void test_modes(void)
{
    static const struct {
        int flags, ctl_read, ctl_write, pcm_read, pcm_write, ctl_map, pcm_map;
    } modes[] = {
        {O_RDONLY, EBADFD, EBADF, EINVAL, EBADF, ENODEV, EBADFD},
        {O_WRONLY, EBADF, EINVAL, EBADF, EBADFD, EACCES, EACCES},
        {O_RDWR, EBADFD, EINVAL, EINVAL, EBADFD, ENODEV, EBADFD},
    };
    int ends[2] = {-1, -1};
    char buf[16] = {0};
    if (pipe(ends) < 0 || write(ends[1], buf, sizeof(buf)) < 0)
        perror("pipe");

    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        for (int pcm = 0; pcm < 2; pcm++) {
            int fd =
                open(pcm ? PCM_NODE : CTL_NODE, modes[i].flags | O_NONBLOCK);
            int can_write = modes[i].flags != O_RDONLY;
            printf("  %s, access mode %d:\n", pcm ? "pcm" : "control",
                   modes[i].flags);
            TEST("read");
            EXPECT_ERRNO(read(fd, buf, sizeof(buf)),
                         pcm ? modes[i].pcm_read : modes[i].ctl_read,
                         "wrong errno");
            TEST("write");
            EXPECT_ERRNO(write(fd, buf, sizeof(buf)),
                         pcm ? modes[i].pcm_write : modes[i].ctl_write,
                         "wrong errno");
            TEST("pwrite");
            EXPECT_ERRNO(pwrite(fd, buf, sizeof(buf), 0), ESPIPE,
                         "want ESPIPE");
            TEST("mmap");
            EXPECT_ERRNO(mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0),
                         pcm ? modes[i].pcm_map : modes[i].ctl_map,
                         "wrong errno");
            TEST("splice into it");
            EXPECT_ERRNO(splice(ends[0], NULL, fd, NULL, 4, SPLICE_F_NONBLOCK),
                         can_write ? EINVAL : EBADF, "wrong errno");
            TEST("fallocate");
            EXPECT_ERRNO(fallocate(fd, 0, 0, 4), can_write ? ENODEV : EBADF,
                         "wrong errno");
            close(fd);
        }
    }
    close(ends[0]);
    close(ends[1]);
}

static void test_control(void)
{
    int fd = open(CTL_NODE, O_RDONLY);
    int version = 0, device = -1;
    struct snd_ctl_card_info card;
    struct snd_pcm_info info = {.stream = SNDRV_PCM_STREAM_PLAYBACK};
    struct snd_ctl_elem_list list = {0};

    TEST("open the control node");
    EXPECT_TRUE(fd >= 0, "open failed");
    TEST("control protocol 2.0");
    EXPECT_TRUE(call(fd, SNDRV_CTL_IOCTL_PVERSION, &version) == 0 &&
                    SNDRV_PROTOCOL_MAJOR(version) == 2 &&
                    SNDRV_PROTOCOL_MINOR(version) == 0,
                "wrong version");
    memset(&card, 0, sizeof(card));
    card.card = -1;
    TEST("card 0 has a name");
    EXPECT_TRUE(call(fd, SNDRV_CTL_IOCTL_CARD_INFO, &card) == 0 &&
                    card.card == 0 && card.id[0] && card.name[0] &&
                    card.driver[0],
                "wrong card");
    expect_long("next pcm", call(fd, SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE, &device),
                0);
    expect_long("first pcm device", device, 0);
    call(fd, SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE, &device);
    expect_long("no second pcm device", device, -1);
    expect_long("pcm info", call(fd, SNDRV_CTL_IOCTL_PCM_INFO, &info), 0);
    TEST("pcm info names it");
    EXPECT_TRUE(info.id[0] && info.name[0] && info.subdevices_count > 0,
                "empty info");
    info.device = 5;
    expect_long("pcm info, no such device",
                call(fd, SNDRV_CTL_IOCTL_PCM_INFO, &info), ENXIO);
    info.device = 0;
    info.subdevice = 4096;
    expect_long("pcm info, no such subdevice",
                call(fd, SNDRV_CTL_IOCTL_PCM_INFO, &info), ENXIO);
    device = -1;
    expect_long("prefer any subdevice",
                call(fd, SNDRV_CTL_IOCTL_PCM_PREFER_SUBDEVICE, &device), 0);
    expect_long("element list", call(fd, SNDRV_CTL_IOCTL_ELEM_LIST, &list), 0);
    expect_long("unknown control call", call(fd, _IO('U', 0xfe), NULL), ENOTTY);
    expect_long("null argument", call(fd, SNDRV_CTL_IOCTL_CARD_INFO, NULL),
                EFAULT);
    static struct snd_ctl_elem_value value;
    struct snd_ctl_elem_info elem = {0};
    int power = 0;
    expect_long("no element to describe",
                call(fd, SNDRV_CTL_IOCTL_ELEM_INFO, &elem), ENOENT);
    expect_long("no element to read",
                call(fd, SNDRV_CTL_IOCTL_ELEM_READ, &value), ENOENT);
    expect_long("no power control", call(fd, SNDRV_CTL_IOCTL_POWER, &power),
                ENOPROTOOPT);
    info.device = 1;
    info.stream = 5;
    expect_long("pcm info, no such direction",
                call(fd, SNDRV_CTL_IOCTL_PCM_INFO, &info), EINVAL);
    TEST("read without events");
    EXPECT_ERRNO(read(fd, &card, sizeof(card)), EBADFD, "want EBADFD");
    close(fd);

    /* Subscribed, and no event ever comes. */
    struct iovec iov[2] = {{&card, 8}, {&card, sizeof(card)}};
    struct timeval tv = {0};
    fd_set out;
    fd = open(CTL_NODE, O_RDWR | O_NONBLOCK);
    call(fd, SNDRV_CTL_IOCTL_SUBSCRIBE_EVENTS, &(int) {1});
    TEST("read of an event");
    EXPECT_ERRNO(read(fd, &card, sizeof(struct snd_ctl_event)), EAGAIN,
                 "want EAGAIN");
    TEST("read of less than an event");
    EXPECT_ERRNO(read(fd, &card, sizeof(struct snd_ctl_event) - 1), EINVAL,
                 "want EINVAL");
    TEST("readv looks at the first buffer alone");
    EXPECT_ERRNO(readv(fd, iov, 2), EINVAL, "want EINVAL");
    FD_ZERO(&out);
    FD_SET(fd, &out);
    expect_long("select does not call it writable",
                select(fd + 1, NULL, &out, NULL, &tv), 0);
    close(fd);
}

static void test_open_state(void)
{
    char byte = 0;
    int version = 0;
    int fd = open(PCM_NODE, O_RDWR | O_NONBLOCK);
    TEST("open the pcm node");
    EXPECT_TRUE(fd >= 0, "open failed");
    TEST("pcm protocol 2.0");
    EXPECT_TRUE(call(fd, SNDRV_PCM_IOCTL_PVERSION, &version) == 0 &&
                    SNDRV_PROTOCOL_MAJOR(version) == 2,
                "wrong version");
    /* Linux maps these two pages on x86, not on arm64. */
    TEST("mmap of the status page");
    EXPECT_ERRNO(mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd,
                      SNDRV_PCM_MMAP_OFFSET_STATUS_NEW),
                 ENXIO, "want ENXIO");
    TEST("mmap of the control page");
    EXPECT_ERRNO(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                      SNDRV_PCM_MMAP_OFFSET_CONTROL_NEW),
                 ENXIO, "want ENXIO");
    expect_long("fresh state", state(fd), SNDRV_PCM_STATE_OPEN);
    struct snd_pcm_sync_ptr s = {.flags = SNDRV_PCM_SYNC_PTR_APPL |
                                          SNDRV_PCM_SYNC_PTR_AVAIL_MIN};
    expect_long("sync_ptr", call(fd, SNDRV_PCM_IOCTL_SYNC_PTR, &s), 0);
    expect_long("sync_ptr with a hardware look", sync_ptr(fd).s.status.state,
                -EBADFD);
    expect_long("write before setup", put(fd, 1), -EBADFD);
    expect_long("prepare before setup", call(fd, SNDRV_PCM_IOCTL_PREPARE, NULL),
                EBADFD);
    expect_long("start before setup", call(fd, SNDRV_PCM_IOCTL_START, NULL),
                EBADFD);
    expect_long("drop before setup", call(fd, SNDRV_PCM_IOCTL_DROP, NULL),
                EBADFD);
    expect_long("drain before setup", call(fd, SNDRV_PCM_IOCTL_DRAIN, NULL),
                EBADFD);
    expect_long("hw_free before setup", call(fd, SNDRV_PCM_IOCTL_HW_FREE, NULL),
                EBADFD);
    expect_long("sw_params before setup", set_sw(fd, 1, 1), EBADFD);
    TEST("write(2) before setup");
    EXPECT_ERRNO(write(fd, silence, FRAME), EBADFD, "want EBADFD");
    TEST("read(2) from a playback node");
    EXPECT_ERRNO(read(fd, &byte, 1), EINVAL, "want EINVAL");
    expect_long("readi on playback",
                call(fd, SNDRV_PCM_IOCTL_READI_FRAMES,
                     &(struct snd_xferi) {.buf = silence, .frames = 1}),
                EBADFD);
    expect_long("unknown pcm call", call(fd, _IO('A', 0xfe), NULL), ENOTTY);
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    poll(&pfd, 1, 0);
    expect_long("poll before setup", pfd.revents, POLLOUT | POLLERR);
    TEST("mmap checks the length first");
    EXPECT_ERRNO(mmap(NULL, SIZE_MAX, PROT_READ, MAP_SHARED, fd, 0), ENOMEM,
                 "want ENOMEM");
    TEST("mmap checks a fixed address first");
    EXPECT_ERRNO(
        mmap((void *) 0x10001, 4096, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0),
        EINVAL, "want EINVAL");
    close(fd);
}

/* The calls a node lacks, and what a vector is checked for before that. */
static void test_other_calls(void)
{
    struct iovec iov = {.iov_base = silence, .iov_len = FRAME};
    const struct iovec *bad = (const struct iovec *) 8;
    int pcm = open(PCM_NODE, O_RDWR | O_NONBLOCK);
    int ctl = open(CTL_NODE, O_RDWR | O_NONBLOCK);

    TEST("preadv of an empty vector");
    EXPECT_ERRNO(preadv(pcm, &iov, 0, 0), ESPIPE, "want ESPIPE");
    TEST("pwritev2 of an empty vector");
    EXPECT_ERRNO(pwritev2(pcm, &iov, 0, 0, 0), ESPIPE, "want ESPIPE");
    TEST("pcm readv looks at no vector");
    EXPECT_ERRNO(readv(pcm, bad, 1), EINVAL, "want EINVAL");
    TEST("pcm writev of a bad vector");
    EXPECT_ERRNO(writev(pcm, bad, 1), EFAULT, "want EFAULT");
    expect_long("pcm writev of an empty vector", writev(pcm, &iov, 0), 0);
    TEST("pcm writev before setup");
    EXPECT_ERRNO(writev(pcm, &iov, 1), EBADFD, "want EBADFD");
    TEST("recv on a node");
    EXPECT_ERRNO(recv(pcm, silence, 1, MSG_DONTWAIT), ENOTSOCK,
                 "want ENOTSOCK");
    TEST("shutdown of a node");
    EXPECT_ERRNO(shutdown(pcm, SHUT_RDWR), ENOTSOCK, "want ENOTSOCK");
    TEST("control readv of a bad vector");
    EXPECT_ERRNO(readv(ctl, bad, 1), EFAULT, "want EFAULT");
    TEST("control readv without events");
    EXPECT_ERRNO(readv(ctl, &iov, 1), EBADFD, "want EBADFD");
    TEST("control writev looks at no vector");
    EXPECT_ERRNO(writev(ctl, bad, 1), EINVAL, "want EINVAL");

    /* A request that takes no pointer, or that the node does not know. */
    expect_long("tstamp", call(pcm, SNDRV_PCM_IOCTL_TSTAMP, NULL), 0);
    expect_long("unknown call with an argument",
                call(pcm, _IOW('A', 0xfe, int), NULL), ENOTTY);
    expect_long("link to itself",
                call(pcm, SNDRV_PCM_IOCTL_LINK, (void *) (long) pcm), EINVAL);
    expect_long("link to the control node",
                call(pcm, SNDRV_PCM_IOCTL_LINK, (void *) (long) ctl), EBADFD);
    expect_long("delay before setup", call(pcm, SNDRV_PCM_IOCTL_DELAY, NULL),
                EBADFD);

    off_t offset = 0;
    char name[] = "/tmp/test-sound-XXXXXX";
    int file = mkstemp(name);
    unlink(name);
    TEST("sendfile of nothing");
    EXPECT_ERRNO(sendfile(file, pcm, NULL, 0), EINVAL, "want EINVAL");
    TEST("sendfile at an offset");
    EXPECT_ERRNO(sendfile(file, pcm, &offset, 0), ESPIPE, "want ESPIPE");
    close(file);
    close(pcm);
    close(ctl);
}

static void expect_interval(const char *name,
                            struct snd_pcm_hw_params *p,
                            int var,
                            unsigned min,
                            unsigned max)
{
    struct snd_interval *i = interval(p, var);
    TEST(name);
    if (i->min == min && i->max == max && !i->empty) {
        PASS();
        return;
    }
    printf("(%u..%u, want %u..%u) ", i->min, i->max, min, max);
    FAIL("wrong interval");
}

static void test_refine(void)
{
    struct snd_pcm_hw_params p;
    int fd = open(PCM_NODE, O_RDWR | O_NONBLOCK);

    params_any(&p);
    expect_long("refine anything", call(fd, SNDRV_PCM_IOCTL_HW_REFINE, &p), 0);
    TEST("offers S16_LE writes");
    EXPECT_TRUE((mask(&p, SNDRV_PCM_HW_PARAM_FORMAT)->bits[0] &
                 (1u << SNDRV_PCM_FORMAT_S16_LE)) &&
                    (mask(&p, SNDRV_PCM_HW_PARAM_ACCESS)->bits[0] &
                     (1u << SNDRV_PCM_ACCESS_RW_INTERLEAVED)),
                "missing");
    TEST("changed parameters are named");
    EXPECT_TRUE(p.cmask & (1u << SNDRV_PCM_HW_PARAM_RATE), "rate not in cmask");

    params_stereo(&p);
    params_set(&p, SNDRV_PCM_HW_PARAM_PERIOD_SIZE, PERIOD);
    params_set(&p, SNDRV_PCM_HW_PARAM_PERIODS, 4);
    expect_long("refine to one", call(fd, SNDRV_PCM_IOCTL_HW_REFINE, &p), 0);
    expect_interval("sample bits", &p, SNDRV_PCM_HW_PARAM_SAMPLE_BITS, 16, 16);
    expect_interval("frame bits", &p, SNDRV_PCM_HW_PARAM_FRAME_BITS, 32, 32);
    expect_interval("period time", &p, SNDRV_PCM_HW_PARAM_PERIOD_TIME, 10000,
                    10000);
    expect_interval("period bytes", &p, SNDRV_PCM_HW_PARAM_PERIOD_BYTES, 1920,
                    1920);
    expect_interval("buffer size", &p, SNDRV_PCM_HW_PARAM_BUFFER_SIZE, 1920,
                    1920);
    expect_interval("buffer time", &p, SNDRV_PCM_HW_PARAM_BUFFER_TIME, 40000,
                    40000);
    expect_interval("buffer bytes", &p, SNDRV_PCM_HW_PARAM_BUFFER_BYTES, 7680,
                    7680);
    expect_long("rate numerator", p.rate_num, 48000);
    expect_long("significant bits", p.msbits, 16);

    /* 44100 / 48000 leaves fractions, which the open bounds carry. */
    params_stereo(&p);
    params_set(&p, SNDRV_PCM_HW_PARAM_RATE, 44100);
    params_set(&p, SNDRV_PCM_HW_PARAM_PERIOD_TIME, 10000);
    expect_long("refine a fraction", call(fd, SNDRV_PCM_IOCTL_HW_REFINE, &p),
                0);
    expect_interval("441 frames", &p, SNDRV_PCM_HW_PARAM_PERIOD_SIZE, 441, 441);
    params_stereo(&p);
    params_set(&p, SNDRV_PCM_HW_PARAM_RATE, 44100);
    params_set(&p, SNDRV_PCM_HW_PARAM_PERIOD_SIZE, 512);
    call(fd, SNDRV_PCM_IOCTL_HW_REFINE, &p);
    expect_interval("512 frames in us", &p, SNDRV_PCM_HW_PARAM_PERIOD_TIME,
                    11609, 11610);

    params_stereo(&p);
    params_set(&p, SNDRV_PCM_HW_PARAM_CHANNELS, 77);
    expect_long("77 channels", call(fd, SNDRV_PCM_IOCTL_HW_REFINE, &p), EINVAL);
    params_stereo(&p);
    params_set(&p, SNDRV_PCM_HW_PARAM_PERIOD_SIZE, 1000);
    params_set(&p, SNDRV_PCM_HW_PARAM_BUFFER_SIZE, 2500);
    expect_long("half a period", call(fd, SNDRV_PCM_IOCTL_HW_REFINE, &p),
                EINVAL);
    expect_long("refine keeps the state", state(fd), SNDRV_PCM_STATE_OPEN);

    params_stereo(&p);
    expect_long("hw_params picks", call(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &p), 0);
    TEST("one buffer size is left");
    EXPECT_TRUE(interval(&p, SNDRV_PCM_HW_PARAM_BUFFER_SIZE)->min ==
                    interval(&p, SNDRV_PCM_HW_PARAM_BUFFER_SIZE)->max,
                "still a range");
    expect_long("state after hw_params", state(fd), SNDRV_PCM_STATE_SETUP);
    params_stereo(&p);
    params_set(&p, SNDRV_PCM_HW_PARAM_CHANNELS, 77);
    expect_long("refused hw_params", call(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &p),
                EINVAL);
    expect_long("lose the old setup", state(fd), SNDRV_PCM_STATE_OPEN);
    params_stereo(&p);
    call(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &p);
    expect_long("write in setup", put(fd, 1), -EBADFD);
    expect_long("hw_free", call(fd, SNDRV_PCM_IOCTL_HW_FREE, NULL), 0);
    expect_long("state after hw_free", state(fd), SNDRV_PCM_STATE_OPEN);

    struct snd_pcm_channel_info channel = {.channel = 0};
    params_stereo(&p);
    params_set(&p, SNDRV_PCM_HW_PARAM_CHANNELS, 1);
    call(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &p);
    call(fd, SNDRV_PCM_IOCTL_CHANNEL_INFO, &channel);
    expect_long("bits from one mono sample to the next", channel.step, 16);
    channel.channel = 1;
    expect_long("mono has no second channel",
                call(fd, SNDRV_PCM_IOCTL_CHANNEL_INFO, &channel), EINVAL);
    close(fd);
}

static void test_play(void)
{
    int fd = open_buffer(O_NONBLOCK, LONG_BUFFER);
    long done, total;
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    struct snd_pcm_sync_ptr s;

    TEST("prepare a 100 ms buffer");
    EXPECT_TRUE(fd >= 0, "setup failed");
    expect_long("prepared", state(fd), SNDRV_PCM_STATE_PREPARED);
    expect_long("start with nothing", call(fd, SNDRV_PCM_IOCTL_START, NULL),
                EPIPE);
    expect_long("poll an empty buffer", poll(&pfd, 1, 0), 1);
    expect_long("write below the threshold", put(fd, LONG_BUFFER - 1),
                LONG_BUFFER - 1);
    expect_long("not started yet", state(fd), SNDRV_PCM_STATE_PREPARED);
    s = sync_ptr(fd);
    expect_long("appl_ptr", (long) s.c.control.appl_ptr, LONG_BUFFER - 1);
    expect_long("hw_ptr", (long) s.s.status.hw_ptr, 0);
    expect_long("poll a full buffer", poll(&pfd, 1, 0), 0);
    double start = now();
    expect_long("the last frame starts it", put(fd, 1), 1);
    expect_long("running", state(fd), SNDRV_PCM_STATE_RUNNING);
    expect_long("start twice", call(fd, SNDRV_PCM_IOCTL_START, NULL), EBADFD);
    expect_long("hw_free while running",
                call(fd, SNDRV_PCM_IOCTL_HW_FREE, NULL), EBADFD);

    /* 0.5 s of silence, written as room appears. A busy host makes it take
     * longer, never less.
     */
    for (total = 0; total < 24000;) {
        poll(&pfd, 1, 1000);
        done = put(fd, PERIOD);
        if (done == -EAGAIN)
            continue;
        if (done < 0)
            break;
        total += done;
    }
    double took = now() - start;
    expect_long("no underrun", total, 24000);
    TEST("0.5 s takes 0.5 s");
    if (took < 0.42)
        printf("(%.3f s) ", took);
    EXPECT_TRUE(took >= 0.42, "too fast");

    long delay = 0;
    TEST("delay is what is queued");
    EXPECT_TRUE(call(fd, SNDRV_PCM_IOCTL_DELAY, &delay) == 0 && delay > 0 &&
                    delay <= 2 * LONG_BUFFER,
                "wrong delay");
    s = sync_ptr(fd);
    TEST("the pointers agree");
    EXPECT_TRUE(s.c.control.appl_ptr == 24000 + LONG_BUFFER &&
                    s.s.status.hw_ptr <= s.c.control.appl_ptr &&
                    s.s.status.hw_ptr + LONG_BUFFER >= s.c.control.appl_ptr,
                "wrong pointers");

    expect_long("a drain that may not wait",
                call(fd, SNDRV_PCM_IOCTL_DRAIN, NULL), EAGAIN);
    fcntl(fd, F_SETFL, O_RDWR);
    start = now();
    expect_long("drain", call(fd, SNDRV_PCM_IOCTL_DRAIN, NULL), 0);
    TEST("drain waits for the end");
    took = now() - start;
    EXPECT_TRUE(took > 0.005 && took < 10, "wrong time");
    expect_long("state after drain", state(fd), SNDRV_PCM_STATE_SETUP);
    fcntl(fd, F_SETFL, O_RDWR | O_NONBLOCK);
    expect_long("nor with nothing left", call(fd, SNDRV_PCM_IOCTL_DRAIN, NULL),
                EAGAIN);
    close(fd);
}

static void test_blocking(void)
{
    int fd = open_ready(0);
    set_sw(fd, BUFFER, LONG_MAX);
    double start = now();
    expect_long("a write of two buffers", put(fd, 2 * BUFFER), 2 * BUFFER);
    double took = now() - start;
    TEST("waits for room, about one buffer");
    if (took < 0.015 || took > 10)
        printf("(%.3f s) ", took);
    EXPECT_TRUE(took >= 0.015 && took <= 10, "wrong time");
    TEST("write(2) counts bytes");
    EXPECT_EQ(write(fd, silence, PERIOD * FRAME), PERIOD * FRAME,
              "wrong count");
    struct iovec iov[1] = {{.iov_base = silence, .iov_len = PERIOD * FRAME}};
    TEST("write(2) of half a frame");
    EXPECT_ERRNO(write(fd, silence, FRAME / 2), EINVAL, "want EINVAL");
    TEST("writev of one interleaved buffer");
    EXPECT_ERRNO(writev(fd, iov, 1), EINVAL, "want EINVAL");
    expect_long("drop", call(fd, SNDRV_PCM_IOCTL_DROP, NULL), 0);
    expect_long("state after drop", state(fd), SNDRV_PCM_STATE_SETUP);
    expect_long("bad buffer address",
                (call(fd, SNDRV_PCM_IOCTL_PREPARE, NULL),
                 call(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES,
                      &(struct snd_xferi) {.buf = (void *) 8, .frames = 8})),
                EFAULT);
    expect_long("no buffer is silence",
                call(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES,
                     &(struct snd_xferi) {.frames = 8}),
                0);
    close(fd);
}

/* A full buffer that nothing plays: Linux gives up after 100 ms, or after 1.1
 * times the buffer when that is longer.
 */
static void test_stuck(void)
{
    int fd = open_ready(0);
    set_sw(fd, LONG_MAX, BUFFER);
    put(fd, BUFFER);
    double start = now();
    alarm(10);
    expect_long("a write that never gets room", put(fd, PERIOD), -EIO);
    alarm(0);
    TEST("gives up after 0.1 s");
    EXPECT_TRUE(now() - start >= 0.09, "too early");
    struct snd_pcm_sync_ptr s = {.flags = SNDRV_PCM_SYNC_PTR_APPL};
    call(fd, SNDRV_PCM_IOCTL_SYNC_PTR, &s);
    alarm(10);
    expect_long("nor with an avail_min of 0", put(fd, PERIOD), -EIO);
    alarm(0);
    close(fd);
}

/* A transfer blocks as the descriptor said at open or at the last PREPARE. */
static void test_nonblock(void)
{
    int fd = open_ready(O_NONBLOCK);
    set_sw(fd, LONG_MAX, BUFFER);
    put(fd, BUFFER);
    fcntl(fd, F_SETFL, O_RDWR);
    expect_long("O_NONBLOCK cleared after PREPARE", put(fd, PERIOD), -EAGAIN);
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    set_sw(fd, 1, LONG_MAX);
    put(fd, 1);
    call(fd, SNDRV_PCM_IOCTL_START, NULL);
    while (put(fd, 1) == 1)
        ;
    expect_long("room comes back", poll(&pfd, 1, 10000), 1);
    struct snd_pcm_status st = status(fd);
    TEST("a refused write leaves avail_min alone");
    EXPECT_TRUE(st.avail >= PERIOD, "woke early");
    close(fd);
}

static void test_underrun(void)
{
    int fd = open_ready(O_NONBLOCK);
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    put(fd, BUFFER);
    expect_long("an empty buffer stops", wait_state(fd, SNDRV_PCM_STATE_XRUN),
                SNDRV_PCM_STATE_XRUN);
    poll(&pfd, 1, 0);
    expect_long("poll reports it", pfd.revents, POLLOUT | POLLERR);
    pfd.events = POLLIN;
    poll(&pfd, 1, 0);
    expect_long("also to a poll that does not ask to write", pfd.revents,
                POLLERR);
    pfd.events = POLLWRNORM;
    poll(&pfd, 1, 0);
    expect_long("and to one that asks for POLLWRNORM", pfd.revents,
                POLLWRNORM | POLLERR);
    pfd.events = POLLIN;
    expect_long("write after it", put(fd, PERIOD), -EPIPE);
    expect_long("start after it", call(fd, SNDRV_PCM_IOCTL_START, NULL),
                EBADFD);
    expect_long("delay after it", call(fd, SNDRV_PCM_IOCTL_DELAY, &(long) {0}),
                EPIPE);
    expect_long("reset after it", call(fd, SNDRV_PCM_IOCTL_RESET, NULL),
                EBADFD);
    expect_long("prepare again", call(fd, SNDRV_PCM_IOCTL_PREPARE, NULL), 0);
    expect_long("pointers are reset", (long) sync_ptr(fd).c.control.appl_ptr,
                0);
    expect_long("poll is quiet again", poll(&pfd, 1, 0), 0);
    expect_long("write again", put(fd, BUFFER), BUFFER);
    double start = now();
    expect_long("the next underrun ends a poll", poll(&pfd, 1, 5000), 1);
    TEST("when it happens");
    EXPECT_TRUE(now() - start < 4, "too late");
    close(fd);

    /* A stop threshold at the boundary plays on through an empty buffer. */
    fd = open_ready(O_NONBLOCK);
    struct snd_pcm_sw_params sw = {.period_step = 1, .avail_min = 1};
    sw.start_threshold = 1;
    call(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw);
    TEST("boundary is a multiple");
    EXPECT_TRUE(sw.boundary >= BUFFER && sw.boundary % BUFFER == 0,
                "wrong boundary");
    sw.stop_threshold = sw.boundary;
    call(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw);
    put(fd, PERIOD);
    usleep(150000);
    expect_long("no stop at the boundary", state(fd), SNDRV_PCM_STATE_RUNNING);
    sw.avail_min = 0;
    expect_long("avail_min of 0", call(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw),
                EINVAL);
    unsigned long boundary = sw.boundary;
    sw.avail_min = 1;
    sw.stop_threshold = BUFFER;
    sw.boundary = 0;
    expect_long("a threshold it is past",
                call(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw), EPIPE);
    expect_long("still fills in the boundary", (long) sw.boundary,
                (long) boundary);
    expect_long("and stops it", state(fd), SNDRV_PCM_STATE_XRUN);
    close(fd);

    /* One that is never started stops as well, and the write is taken. */
    fd = open_ready(O_NONBLOCK);
    set_sw(fd, LONG_MAX, 2 * PERIOD);
    expect_long("write less than stop_threshold", put(fd, PERIOD), PERIOD);
    struct snd_pcm_status st = status(fd);
    expect_long("stops the stream", st.state, SNDRV_PCM_STATE_XRUN);
    expect_long("the most that was free", (long) st.avail_max, BUFFER - PERIOD);
    close(fd);

    fd = open_ready(O_NONBLOCK);
    set_sw(fd, LONG_MAX, LONG_MAX);
    expect_long("such a stream starts empty",
                call(fd, SNDRV_PCM_IOCTL_START, NULL), 0);
    close(fd);
    fd = open_ready(O_NONBLOCK);
    set_sw(fd, ULONG_MAX, BUFFER);
    put(fd, 1);
    expect_long("start_threshold is signed", state(fd),
                SNDRV_PCM_STATE_RUNNING);
    close(fd);
}

/* What select says of @fd: 1 for writable, 2 for readable, or both added. */
static int select_both(int fd, int ms)
{
    struct timeval tv = {.tv_sec = ms / 1000, .tv_usec = ms % 1000 * 1000};
    fd_set in, out;
    FD_ZERO(&in);
    FD_ZERO(&out);
    FD_SET(fd, &in);
    FD_SET(fd, &out);
    if (select(fd + 1, &in, &out, NULL, &tv) <= 0)
        return 0;
    return (FD_ISSET(fd, &out) ? 1 : 0) + (FD_ISSET(fd, &in) ? 2 : 0);
}

/* The events that @ep reports for its one descriptor, or 0. */
static int epoll_events(int ep, int ms)
{
    struct epoll_event ev = {0};
    return epoll_wait(ep, &ev, 1, ms) == 1 ? (int) ev.events : 0;
}

/* The same waits as poll in test_play, for programs with another event loop. */
static void test_select_epoll(void)
{
    int fd = open_ready(O_NONBLOCK), ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLOUT};
    set_sw(fd, BUFFER, LONG_MAX);
    expect_long("epoll takes a pcm", epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev), 0);
    expect_long("select an empty buffer", select_both(fd, 0), 1);
    expect_long("epoll an empty buffer", epoll_events(ep, 0), EPOLLOUT);
    put(fd, BUFFER - 1);
    expect_long("select a full buffer", select_both(fd, 0), 0);
    expect_long("epoll a full buffer", epoll_events(ep, 0), 0);
    put(fd, 1);
    expect_long("epoll wakes when room appears", epoll_events(ep, 1000),
                EPOLLOUT);
    expect_long("fill it again", put(fd, BUFFER) > 0, 1);
    expect_long("select wakes when room appears", select_both(fd, 1000), 1);
    set_sw(fd, BUFFER, BUFFER);
    expect_long("the stream ran empty", wait_state(fd, SNDRV_PCM_STATE_XRUN),
                SNDRV_PCM_STATE_XRUN);
    expect_long("select after an underrun", select_both(fd, 0), 3);
    expect_long("epoll after an underrun", epoll_events(ep, 0),
                EPOLLOUT | EPOLLERR);
    ev.events = 0;
    epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev);
    expect_long("epoll with no events asked for", epoll_events(ep, 0),
                EPOLLERR);
    call(fd, SNDRV_PCM_IOCTL_PREPARE, NULL);
    expect_long("epoll once it is prepared", epoll_events(ep, 0), 0);
    close(ep);
    close(fd);
}

/* Linux wakes an edge-triggered wait after each write that leaves room, and
 * after each period played.
 */
static void test_epoll_edge(void)
{
    int fd = open_ready(O_NONBLOCK), ep = epoll_create1(0), edges = 0;
    struct epoll_event ev = {.events = EPOLLOUT | EPOLLET};
    set_sw(fd, BUFFER, LONG_MAX);
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
    while (edges < BUFFER / PERIOD && epoll_events(ep, 1000)) {
        edges++;
        put(fd, PERIOD);
    }
    expect_long("an edge for each period of the first fill", edges,
                BUFFER / PERIOD);
    for (edges = 0; edges < 10 && epoll_events(ep, 1000); edges++)
        put(fd, 100);
    expect_long("an edge while there is room left", edges, 10);
    close(ep);
    close(fd);
}

/* A program that starts a helper while it plays. The stream may run empty
 * during a slow fork, so nothing stops it here.
 */
static void test_fork(void)
{
    int fd = open_ready(O_NONBLOCK), wstatus = -1;
    set_sw(fd, BUFFER, LONG_MAX);
    put(fd, BUFFER);
    pid_t pid = fork();
    if (pid == 0) {
        int version;
        close(fd);
        _exit(
            call(open(CTL_NODE, O_RDONLY), SNDRV_CTL_IOCTL_PVERSION, &version));
    }
    waitpid(pid, &wstatus, 0);
    expect_long("a child opens the card", wstatus, 0);
    expect_long("the parent's stream runs", state(fd), SNDRV_PCM_STATE_RUNNING);
    long before = (long) sync_ptr(fd).s.status.hw_ptr;
    double start = now();
    while ((long) sync_ptr(fd).s.status.hw_ptr < before + PERIOD &&
           now() - start < 5)
        usleep(5000);
    TEST("and still plays");
    EXPECT_TRUE((long) sync_ptr(fd).s.status.hw_ptr >= before + PERIOD,
                "hw_ptr stands still");
    expect_long("and takes frames", put(fd, PERIOD), PERIOD);
    close(fd);
}

static void test_rewind(void)
{
    int fd = open_ready(O_NONBLOCK);
    unsigned long frames = 100;
    struct snd_pcm_info info;
    put(fd, PERIOD);
    memset(&info, 0, sizeof(info));
    expect_long("info", call(fd, SNDRV_PCM_IOCTL_INFO, &info), 0);
    /* Both devices declare SNDRV_PCM_INFO_NO_REWINDS. */
    expect_long("rewind", call(fd, SNDRV_PCM_IOCTL_REWIND, &frames), 0);
    expect_long("rewinds nothing", (long) frames, 0);
    frames = 50;
    expect_long("forward", call(fd, SNDRV_PCM_IOCTL_FORWARD, &frames), 0);
    expect_long("appl_ptr went on", (long) sync_ptr(fd).c.control.appl_ptr,
                PERIOD + 50);
    frames = 5000;
    call(fd, SNDRV_PCM_IOCTL_FORWARD, &frames);
    expect_long("forward stops at a full buffer", (long) frames,
                BUFFER - PERIOD - 50);
    expect_long("reset", call(fd, SNDRV_PCM_IOCTL_RESET, NULL), 0);
    expect_long("resume without suspend",
                call(fd, SNDRV_PCM_IOCTL_RESUME, NULL), EBADFD);
    call(fd, SNDRV_PCM_IOCTL_DROP, NULL);
    frames = 9;
    expect_long("forward in setup", call(fd, SNDRV_PCM_IOCTL_FORWARD, &frames),
                EBADFD);
    expect_long("reports it in the argument too", (long) frames, -EBADFD);
    frames = 0;
    expect_long("rewind of nothing", call(fd, SNDRV_PCM_IOCTL_REWIND, &frames),
                0);
    close(fd);
}

/* Set the application pointer to @appl: 0, or the errno. */
static int move_to(int fd, unsigned long appl)
{
    struct snd_pcm_sync_ptr s = {.flags = SNDRV_PCM_SYNC_PTR_AVAIL_MIN};
    s.c.control.appl_ptr = appl;
    return call(fd, SNDRV_PCM_IOCTL_SYNC_PTR, &s);
}

static void test_sync_ptr(void)
{
    int fd = open_ready(O_NONBLOCK);
    struct snd_pcm_sync_ptr s = {.flags = SNDRV_PCM_SYNC_PTR_APPL};
    set_sw(fd, 1, BUFFER);
    expect_long("move the pointer", move_to(fd, PERIOD), 0);
    expect_long("which starts nothing", state(fd), SNDRV_PCM_STATE_PREPARED);
    expect_long("move it back", move_to(fd, 1), EINVAL);
    expect_long("move it past the buffer", move_to(fd, PERIOD + BUFFER + 1),
                EINVAL);
    expect_long("it stays", (long) sync_ptr(fd).c.control.appl_ptr, PERIOD);
    expect_long("avail_min of 0", call(fd, SNDRV_PCM_IOCTL_SYNC_PTR, &s), 0);
    expect_long("is stored", (long) sync_ptr(fd).c.control.avail_min, 0);
    call(fd, SNDRV_PCM_IOCTL_DROP, NULL);
    expect_long("move it in setup", move_to(fd, PERIOD + 9), 0);
    expect_long("is stored too", (long) sync_ptr_quiet(fd), PERIOD + 9);
    close(fd);

    /* Two buffers ahead, the room wraps around to almost the boundary. */
    unsigned long frames = 5000;
    fd = open_ready(O_NONBLOCK);
    move_to(fd, BUFFER);
    move_to(fd, 2 * BUFFER);
    expect_long("forward by more than a buffer",
                call(fd, SNDRV_PCM_IOCTL_FORWARD, &frames), EINVAL);
    expect_long("reports that in the argument", (long) frames, -EINVAL);
    expect_long("and moves nothing", (long) sync_ptr_quiet(fd), 2 * BUFFER);
    close(fd);
}

/* STATUS of a stream that stands still. */
static void test_status(void)
{
    int fd = open_ready(O_NONBLOCK);
    struct snd_pcm_hw_params p;
    put(fd, PERIOD);
    usleep(20000);
    double before = now();
    struct snd_pcm_status st = status(fd);
    TEST("the time is now");
    EXPECT_TRUE((double) st.tstamp.tv_sec + (double) st.tstamp.tv_nsec / 1e9 >
                    before - 0.005,
                "an old time");
    expect_long("no delay", st.delay, 0);
    expect_long("no word on the audio time", st.audio_tstamp_data, 0);
    close(fd);

    /* A new open: the virtio card refuses new parameters after playback. */
    fd = open_ready(O_NONBLOCK);
    params_stereo(&p);
    call(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &p);
    call(fd, SNDRV_PCM_IOCTL_PREPARE, NULL);
    before = now();
    put(fd, 1);
    st = status(fd);
    double trigger = (double) st.trigger_tstamp.tv_sec +
                     (double) st.trigger_tstamp.tv_nsec / 1e9;
    TEST("hw_params keeps the chosen clock");
    EXPECT_TRUE(trigger > before - 0.005 && trigger < now() + 0.005,
                "another clock");
    close(fd);
}

static void on_alarm(int sig)
{
    (void) sig;
}

/* Interrupt a call that blocks. The signal comes again and again, because the
 * first one can arrive before the call.
 */
static void alarm_every(int usec)
{
    struct sigaction sa = {.sa_handler = on_alarm};
    struct itimerval it = {{.tv_usec = usec}, {.tv_usec = usec}};
    sigaction(SIGALRM, &sa, NULL);
    setitimer(ITIMER_REAL, &it, NULL);
}

static void test_signal(void)
{
    int fd = open_ready(0);
    unsigned long queued = 0;

    /* Paused by never starting: a full buffer that nothing plays. */
    set_sw(fd, LONG_MAX, BUFFER);
    put(fd, BUFFER);
    alarm_every(60000);
    double start = now();
    long got = put(fd, PERIOD);
    alarm_every(0);
    TEST("a signal ends a blocked write");
    if (got != -EINTR)
        printf("(got %ld after %.3f s) ", got, now() - start);
    EXPECT_TRUE(got == -EINTR && now() - start < 5, "not interrupted");
    queued = sync_ptr(fd).c.control.appl_ptr;
    expect_long("and queues nothing", (long) queued, BUFFER);
    close(fd);
}

/* False, with a failed test, when there is no second thread. */
static bool start_thread(pthread_t *thread, void *(*run)(void *), int *fd)
{
    errno = pthread_create(thread, NULL, run, fd);
    if (errno == 0)
        return true;
    TEST("a second thread");
    FAIL("pthread_create");
    return false;
}

/* Set a large avail_min over and over while the stream runs. */
static void *set_avail_min(void *arg)
{
    struct snd_pcm_sync_ptr s;
    do {
        memset(&s, 0, sizeof(s));
        s.flags = SNDRV_PCM_SYNC_PTR_APPL;
        s.c.control.avail_min = LONG_BUFFER;
        usleep(1000);
    } while (!call(*(int *) arg, SNDRV_PCM_IOCTL_SYNC_PTR, &s) &&
             s.s.status.state == SNDRV_PCM_STATE_RUNNING);
    return NULL;
}

/* A blocked write waits for the room it needs, and an avail_min that another
 * thread sets meanwhile does not make it wait for more.
 */
static void test_two_threads(void)
{
    int fd = open_buffer(0, LONG_BUFFER);
    unsigned long least = LONG_BUFFER;
    pthread_t thread;

    set_sw(fd, LONG_BUFFER, LONG_MAX);
    put(fd, LONG_BUFFER);
    if (!start_thread(&thread, set_avail_min, &fd)) {
        close(fd);
        return;
    }

    /* A busy host can make a write late, but hardly each of them. */
    for (int i = 0; i < 5; i++) {
        unsigned long more = status(fd).avail + 2 * PERIOD;
        put(fd, more < LONG_BUFFER ? more : LONG_BUFFER);
        struct snd_pcm_status st = status(fd);
        if (st.avail < least)
            least = st.avail;
    }
    call(fd, SNDRV_PCM_IOCTL_DROP, NULL);
    pthread_join(thread, NULL);
    TEST("a blocked write wakes before avail_min");
    if (least >= LONG_BUFFER / 2)
        printf("(%lu frames free) ", least);
    EXPECT_TRUE(least < LONG_BUFFER / 2, "woke late");
    close(fd);
}

static _Atomic int forwards;

/* Move on by one frame over and over, for as long as *@arg is a stream. */
static void *forward(void *arg)
{
    unsigned long frames;
    int err;
    do {
        frames = 1;
        err = call(*(int *) arg, SNDRV_PCM_IOCTL_FORWARD, &frames);
        forwards += err == 0 && frames == 1;
    } while (err != EBADF);
    return NULL;
}

/* A second thread that moves appl_ptr during a write leaves it in the buffer.
 */
static void test_forward_race(void)
{
    int fd = open_buffer(O_NONBLOCK, LONG_BUFFER), past = 0;
    pthread_t thread;

    set_sw(fd, LONG_MAX, LONG_MAX);
    if (!start_thread(&thread, forward, &fd)) {
        close(fd);
        return;
    }
    alarm(10);
    while (forwards == 0)
        usleep(100);
    alarm(0);
    int before = forwards;
    for (int i = 0; i < 2000; i++) {
        call(fd, SNDRV_PCM_IOCTL_DROP, NULL);
        call(fd, SNDRV_PCM_IOCTL_PREPARE, NULL);
        put(fd, LONG_BUFFER);
        past += status(fd).avail > LONG_BUFFER;
    }
    close(fd);
    pthread_join(thread, NULL);
    TEST("a second thread moves appl_ptr");
    EXPECT_TRUE(forwards > before, "not during the writes");
    expect_long("no write ends past the buffer", past, 0);
}

static _Atomic int writes;

/* Write one frame over and over, for as long as *@arg is a stream. */
static void *write_one(void *arg)
{
    long n;
    while ((n = put(*(int *) arg, 1)) != -EBADF)
        writes += n == 1;
    return NULL;
}

/* A write that ends while a second thread stops or prepares the stream does not
 * put it into the underrun state.
 */
static void test_drop_race(void)
{
    int fd = open_ready(O_NONBLOCK), xruns = 0;
    pthread_t thread;

    set_sw(fd, LONG_MAX, BUFFER);
    if (!start_thread(&thread, write_one, &fd)) {
        close(fd);
        return;
    }
    alarm(10);
    while (writes == 0)
        usleep(100);
    alarm(0);
    int before = writes;
    for (int i = 0; i < 5000; i++) {
        call(fd, SNDRV_PCM_IOCTL_DROP, NULL);
        xruns += state(fd) == SNDRV_PCM_STATE_XRUN;
        call(fd, SNDRV_PCM_IOCTL_PREPARE, NULL);
        xruns += state(fd) == SNDRV_PCM_STATE_XRUN;
    }
    close(fd);
    pthread_join(thread, NULL);
    TEST("a second thread writes");
    EXPECT_TRUE(writes > before, "not during the stops");
    expect_long("no stopped stream underruns", xruns, 0);
}

static _Atomic bool swapping;

/* What poll reports for @fd right now. */
static short poll_now(int fd)
{
    struct pollfd pfd = {.fd = fd, .events = POLLIN | POLLOUT};
    poll(&pfd, 1, 0);
    return pfd.revents;
}

/* Make calls that fit a socket on the number at @arg. Not read and write:
 * elfuse's fast path for those looks at the type without a lock first, which
 * ThreadSanitizer reports.
 */
static void *call_number(void *arg)
{
    int fd = *(int *) arg;
    char bytes[2] = {0};
    struct iovec iov[2] = {{&bytes[0], 1}, {&bytes[1], 1}};
    while (swapping) {
        recv(fd, bytes, 1, MSG_DONTWAIT);
        send(fd, bytes, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (readv(fd, iov, 2) > 0 || writev(fd, iov, 2) > 0)
            continue;
    }
    return NULL;
}

/* Turn a number from a socket into @stream and back while a second thread makes
 * calls on it.
 */
static void swap_number(int stream)
{
    int ends[2], number = -1, swaps = 0;
    pthread_t thread;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, ends) == 0)
        number = dup(ends[0]);
    swapping = true;
    if (number >= 0 && start_thread(&thread, call_number, &number)) {
        while (swaps < 10000 && dup2(stream, number) == number &&
               dup2(ends[0], number) == number)
            swaps++;
        swapping = false;
        pthread_join(thread, NULL);
    }
    if (swaps < 10000) {
        TEST("a number that swaps during calls");
        FAIL("socketpair, dup or dup2");
    }
    close(number);
    close(ends[0]);
    close(ends[1]);
}

/* No such call reaches what poll reports for the stream. */
static void test_number_race(void)
{
    signal(SIGPIPE, SIG_IGN);
    int fd = open(PCM_NODE, O_RDWR | O_NONBLOCK);
    short before = poll_now(fd);
    swap_number(fd);
    expect_long("a socket's number becomes a stream", poll_now(fd), before);
    close(fd);

    fd = open_ready(O_NONBLOCK);
    set_sw(fd, LONG_MAX, BUFFER);
    swap_number(fd);
    expect_long("and one that is set up", poll_now(fd), POLLOUT);
    put(fd, BUFFER);
    expect_long("which still fills", poll_now(fd), 0);
    close(fd);
    signal(SIGPIPE, SIG_DFL);
}

/* Send @fd over a socket: the received descriptor, or -1. */
static int send_fd(int fd)
{
    int ends[2], got = -1;
    char byte = 0;
    union {
        struct cmsghdr header;
        char space[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct iovec iov = {&byte, 1};
    struct msghdr msg = {.msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = &control,
                         .msg_controllen = sizeof(control)};
    control.header.cmsg_level = SOL_SOCKET;
    control.header.cmsg_type = SCM_RIGHTS;
    control.header.cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(&control.header), &fd, sizeof(int));
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ends) < 0)
        return -1;
    if (sendmsg(ends[0], &msg, 0) == 1 && recvmsg(ends[1], &msg, 0) == 1)
        memcpy(&got, CMSG_DATA(&control.header), sizeof(int));
    close(ends[0]);
    close(ends[1]);
    return got;
}

/* elfuse refuses to send a stream. Where it is sent, as on Linux, the receiver
 * can write to it, and the sender's own writes still go through.
 */
static void test_send(void)
{
    int fd = open_ready(0), received = send_fd(fd);
    alarm(10);
    if (received >= 0) {
        expect_long("a received stream takes frames",
                    write(received, silence, (size_t) PERIOD * FRAME),
                    (long) PERIOD * FRAME);
        close(received);
    } else {
        expect_long("a stream is not sent", errno, EINVAL);
    }
    put(fd, BUFFER);
    expect_long("and the sender still plays", put(fd, BUFFER), BUFFER);
    alarm(0);
    close(fd);
}

static void test_dup(void)
{
    int fd = open_ready(O_NONBLOCK);
    int alias = dup(fd);
    put(fd, PERIOD);
    close(fd);
    expect_long("dup shares the stream",
                (long) sync_ptr(alias).c.control.appl_ptr, PERIOD);
    close(alias);
    fd = open_ready(O_NONBLOCK);
    expect_long("a new open is empty", (long) sync_ptr(fd).c.control.appl_ptr,
                0);
    close(fd);
}

/* Open streams into @fds until none is free: how many there were. */
static int open_all(int fds[64])
{
    int count = 0;
    while (count < 64 &&
           (fds[count] = open(PCM_NODE, O_RDWR | O_NONBLOCK)) >= 0)
        count++;
    return count;
}

/* The card has a fixed number of streams; Linux's virtio card has one. */
static void test_streams(void)
{
    int fds[64], control = open(CTL_NODE, O_RDWR), first = open_ready(0);
    int alias = dup(first);
    struct snd_pcm_info info;

    int count = open_all(fds);
    TEST("with every stream in use");
    EXPECT_ERRNO(open(PCM_NODE, O_RDWR | O_NONBLOCK), EBUSY, "want EBUSY");
    alarm_every(60000);
    TEST("a blocking open waits");
    EXPECT_ERRNO(open(PCM_NODE, O_RDWR), EINTR, "want EINTR");
    alarm_every(0);
    for (int i = 0; i < count; i++)
        close(fds[i]);
    close(alias);
    close(first);

    int all = open_all(fds);
    TEST("the last close frees a stream");
    EXPECT_TRUE(all > count, "one is still taken");
    for (int i = 0; i < all; i++)
        close(fds[i]);

    int last = all - 1;
    call(control, SNDRV_CTL_IOCTL_PCM_PREFER_SUBDEVICE, &last);
    int fd = open(PCM_NODE, O_RDWR | O_NONBLOCK);
    memset(&info, 0, sizeof(info));
    call(fd, SNDRV_PCM_IOCTL_INFO, &info);
    expect_long("an open gets the preferred stream", info.subdevice, last);
    close(fd);
    call(control, SNDRV_CTL_IOCTL_PCM_PREFER_SUBDEVICE, &all);
    TEST("and waits for one that does not exist");
    EXPECT_ERRNO(open(PCM_NODE, O_RDWR | O_NONBLOCK), EBUSY, "want EBUSY");
    close(control);
}

int main(void)
{
    if (access(PCM_NODE, F_OK) != 0) {
        TEST("a sound card");
        FAIL("no " PCM_NODE);
        SUMMARY("test-sound");
        return 1;
    }
    test_nodes();
    test_directory();
    test_modes();
    test_fd_link();
    test_control();
    test_open_state();
    test_other_calls();
    test_refine();
    test_play();
    test_blocking();
    test_stuck();
    test_nonblock();
    test_underrun();
    test_select_epoll();
    test_epoll_edge();
    test_fork();
    test_rewind();
    test_forward_race();
    test_drop_race();
    test_number_race();
    test_send();
    test_sync_ptr();
    test_status();
    test_signal();
    test_two_threads();
    test_dup();
    test_streams();
    SUMMARY("test-sound");
    return fails ? 1 : 0;
}
