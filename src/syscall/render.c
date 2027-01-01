/*
 * DRM render node (/dev/dri/renderD128) over a virglrenderer vtest server
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * One open file description of the node is one connection to the server, and
 * one rendering context there. A blob's memory is a POSIX shared memory object
 * the server creates and passes back, so a guest mapping and the renderer share
 * the pages and no request copies them.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <unistd.h>

#include "elfuse-limits.h"
#include "utils.h"

#include "debug/log.h"
#include "runtime/procemu-internal.h"
#include "runtime/procemu.h"
#include "runtime/thread.h"
#include "syscall/internal.h"
#include "syscall/io.h"
#include "syscall/mem.h"
#include "syscall/path.h"
#include "syscall/proc.h"
#include "syscall/render.h"
#include "syscall/signal.h"
#include "syscall/synth-dev.h"

/* include/uapi/drm/drm.h and virtgpu_drm.h. */
#define DRM_IOCTL_BASE 'd'
#define DRM_NR_VERSION 0x00
#define DRM_NR_GEM_CLOSE 0x09
#define DRM_NR_GET_CAP 0x0c
#define DRM_NR_PRIME_HANDLE_TO_FD 0x2d
#define DRM_NR_PRIME_FD_TO_HANDLE 0x2e
#define DRM_NR_VIRTGPU_MAP 0x41
#define DRM_NR_VIRTGPU_EXECBUFFER 0x42
#define DRM_NR_VIRTGPU_GETPARAM 0x43
#define DRM_NR_VIRTGPU_RESOURCE_INFO 0x45
#define DRM_NR_VIRTGPU_GET_CAPS 0x49
#define DRM_NR_VIRTGPU_CREATE_BLOB 0x4a
#define DRM_NR_VIRTGPU_CONTEXT_INIT 0x4b
#define DRM_NR_SYNCOBJ_CREATE 0xbf
#define DRM_NR_SYNCOBJ_LAST 0xcf

#define DRM_CAP_PRIME 0x5
#define DRM_CAP_TIMESTAMP_MONOTONIC 0x6
#define DRM_CAP_SYNCOBJ 0x13
#define DRM_CAP_SYNCOBJ_TIMELINE 0x14

#define VIRTGPU_PARAM_3D_FEATURES 1
#define VIRTGPU_PARAM_CAPSET_QUERY_FIX 2
#define VIRTGPU_PARAM_RESOURCE_BLOB 3
#define VIRTGPU_PARAM_HOST_VISIBLE 4
#define VIRTGPU_PARAM_CROSS_DEVICE 5
#define VIRTGPU_PARAM_CONTEXT_INIT 6
#define VIRTGPU_PARAM_CAPSET_IDS 7
#define VIRTGPU_PARAM_DEBUG_NAME 8
#define VIRTGPU_PARAM_BLOB_ALIGNMENT 9

#define VIRTGPU_EXECBUF_FENCE_FD_IN 0x01
#define VIRTGPU_EXECBUF_FENCE_FD_OUT 0x02
#define VIRTGPU_EXECBUF_RING_IDX 0x04

#define VIRTGPU_BLOB_MEM_GUEST 1
#define VIRTGPU_BLOB_MEM_HOST3D 2
#define VIRTGPU_BLOB_MEM_HOST3D_GUEST 3
#define VIRTGPU_BLOB_FLAG_USE_MAPPABLE 0x01
#define VIRTGPU_BLOB_FLAGS 0x07

#define VIRTGPU_CAPSET_VIRGL 1

#define VIRTGPU_CTX_CAPSET_ID 1
#define VIRTGPU_CTX_NUM_RINGS 2
#define VIRTGPU_CTX_POLL_RINGS_MASK 3
#define VIRTGPU_CTX_DEBUG_NAME 4
#define VIRTGPU_CTX_DEBUG_NAME_MAX 64

/* include/uapi/linux/dma-buf.h: DMA_BUF_IOCTL_SYNC, _IOW('b', 0, __u64). */
#define DMA_BUF_IOCTL_SYNC 0x40086200u
#define DMA_BUF_SYNC_RW 0x3u
#define DMA_BUF_SYNC_VALID_FLAGS 0x7u

/* _IOW('b', 1, __u32) and _IOW('b', 1, __u64), both with a string's address. */
#define DMA_BUF_SET_NAME_A 0x40046201u
#define DMA_BUF_SET_NAME_B 0x40086201u
#define DMA_BUF_NAME_LEN 32

typedef struct {
    int32_t major, minor, patchlevel;
    uint32_t pad;
    uint64_t name_len, name, date_len, date, desc_len, desc;
} drm_version_t;

typedef struct {
    uint64_t capability, value;
} drm_get_cap_t;

typedef struct {
    uint32_t handle, pad;
} drm_gem_close_t;

typedef struct {
    uint32_t handle, flags;
    int32_t fd;
} drm_prime_t;

typedef struct {
    uint64_t offset;
    uint32_t handle, pad;
} virtgpu_map_t;

typedef struct {
    uint32_t flags, size;
    uint64_t command, bo_handles;
    uint32_t num_bo_handles;
    int32_t fence_fd;
    uint32_t ring_idx, syncobj_stride, num_in_syncobjs, num_out_syncobjs;
    uint64_t in_syncobjs, out_syncobjs;
} virtgpu_execbuffer_t;

typedef struct {
    uint64_t param, value;
} virtgpu_param_t;

typedef struct {
    uint32_t bo_handle, res_handle, size, blob_mem;
} virtgpu_info_t;

typedef struct {
    uint32_t cap_set_id, cap_set_ver;
    uint64_t addr;
    uint32_t size, pad;
} virtgpu_caps_t;

typedef struct {
    uint32_t blob_mem, blob_flags, bo_handle, res_handle;
    uint64_t size;
    uint32_t pad, cmd_size;
    uint64_t cmd, blob_id;
} virtgpu_blob_t;

typedef struct {
    uint32_t num_params, pad;
    uint64_t params;
} virtgpu_context_t;

typedef union {
    drm_version_t version;
    drm_get_cap_t cap;
    drm_gem_close_t gem_close;
    drm_prime_t prime;
    virtgpu_map_t map;
    virtgpu_execbuffer_t exec;
    virtgpu_param_t param;
    virtgpu_info_t info;
    virtgpu_caps_t caps;
    virtgpu_blob_t blob;
    virtgpu_context_t context;
} render_arg_t;

/* virglrenderer vtest/vtest_protocol.h. Every message is a length and a command
 * id followed by the payload; the length counts 32-bit words, except in
 * CREATE_RENDERER, where it counts bytes.
 */
#define VTEST_PROTOCOL_VERSION 4
#define VTEST_PROTOCOL_VERSION_MIN 3 /* adds context init and syncs */
#define VCMD_RESOURCE_UNREF 3
#define VCMD_CREATE_RENDERER 8
#define VCMD_PROTOCOL_VERSION 11
#define VCMD_GET_PARAM 15
#define VCMD_GET_CAPSET 16
#define VCMD_CONTEXT_INIT 17
#define VCMD_RESOURCE_CREATE_BLOB 18
#define VCMD_SYNC_CREATE 19
#define VCMD_SYNC_WAIT 23
#define VCMD_SUBMIT_CMD2 24
#define VCMD_PARAM_MAX_TIMELINE_COUNT 1
#define VCMD_SUBMIT_CMD2_FLAG_RING_IDX 1
#define SUBMIT_HEADER_WORDS 9   /* batch count, then one eight-word batch */
#define SOCKET_MAX_FDS 512      /* over what macOS lets one message carry */
#define RENDER_UNREF_BYTES 1536 /* 128 RESOURCE_UNREF messages */

#define RENDER_MAX_RINGS 64
#define RENDER_BLOB_ALIGN 0x4000u /* a host page, the unit of mapping */
#define RENDER_MAX_CAPSET 65536u
#define RENDER_MAX_COMMAND (64u << 20)
#define RENDER_MAP_BASE 0x100000000ull
#define RENDER_MAX_BLOB_SIZE (1ull << 40) /* refused by Linux 7.3 too */

/* Safety bounds, not ABI: Linux has none. A blob costs a host descriptor that
 * the guest's fd table does not count, and its mapping one more, so without a
 * bound a guest could leave none for the rest of elfuse. The first is well over
 * the 4096 allocations Vulkan promises a program.
 */
#define RENDER_MAX_OPEN_BLOBS 8192u
#define RENDER_MAX_BLOBS 16384u

typedef struct render_dev render_dev_t;

/* Fields other than next are immutable once published, except handle, submits
 * and the dmabuf ones, which render_lock guards. The blob goes when it has no
 * handle, no submit and dmabuf_open is false.
 */
typedef struct render_blob {
    struct render_blob *next;
    render_dev_t *dev;
    uint32_t handle;  /* 0 after GEM_CLOSE */
    uint64_t submits; /* how often a submit that is not sent yet names it */
    uint32_t res_id;
    uint32_t blob_mem;
    bool mappable;
    uint64_t size;
    uint64_t map_offset;
    uint64_t dmabuf_ofd; /* what every export shares, 0 before the first */
    int dmabuf_accmode;  /* the first export's */
    bool dmabuf_open;    /* a descriptor of dmabuf_ofd exists */
    int shm_fd;
} render_blob_t;

struct render_dev {
    render_dev_t *next;
    uint64_t ofd_id;
    int refs;             /* the list's, plus one for each call in flight */
    render_blob_t *blobs; /* render_lock */

    /* render_lock; freed here, not yet at the server. When nobody has the
     * connection, it holds only what did not fit in the socket.
     */
    render_blob_t *unref;
    render_blob_t **by_handle; /* render_lock; handle N is at N - 1 */
    uint32_t handle_cap;
    uint32_t nblobs; /* render_lock; includes those being created */

    /* conn_busy is set from a request to the end of its reply, and what follows
     * it belongs to the thread that set it. That thread touches no guest
     * memory. The two atomics are written by such a thread and read by any.
     */
    pthread_mutex_t conn_lock; /* guards conn_busy; taken before render_lock */
    pthread_cond_t conn_idle;
    bool conn_busy;
    int64_t stop_ms;     /* when this request first saw a stop, or 0 */
    int64_t deadline_ms; /* when this request is given up */
    int64_t look_ms;     /* when its thread last looked at the clock */
    int sock;            /* -1 once the connection failed */
    _Atomic bool has_context;
    _Atomic uint32_t num_rings; /* 0: CONTEXT_INIT named no count */
    struct {
        uint32_t id; /* 0: not created yet */
        uint64_t value;
    } syncs[RENDER_MAX_RINGS + 1]; /* the last is for submits with no ring */
};

static pthread_mutex_t render_lock = PTHREAD_MUTEX_INITIALIZER;
static render_dev_t *render_devs;
static int render_publishing;
static uint64_t render_places[RENDER_MAX_BLOBS / 64]; /* a bit for each */
static uint32_t render_nblobs;    /* the sum of every open's nblobs */
static uint32_t render_max_blobs; /* set once, by render_init */

/* The scratch directory behind /dev/dri. */
static pthread_mutex_t render_dir_lock = PTHREAD_MUTEX_INITIALIZER;
static char render_dir[64];

/* ELFUSE_RENDER_SOCKET, or NULL when it is unset or empty. render_init reads it
 * before the guest runs, because every stat asks whether the node exists.
 */
static const char *render_socket;

bool render_available(void)
{
    return render_socket != NULL;
}

/* The connection. */

static int64_t conn_fail(render_dev_t *dev, const char *what)
{
    if (dev->sock >= 0) {
        log_warn("render: %s; the connection is closed", what);
        close(dev->sock);
        dev->sock = -1;
    }
    return -LINUX_EIO;
}

/* How long an execve that ends its sibling threads waits for the reply to a
 * request of theirs. A server that works answers in far less, and an open that
 * survives the execve keeps its connection.
 */
#define RENDER_EXEC_WAIT_MS 1000
_Static_assert(RENDER_EXEC_WAIT_MS <= THREAD_EXEC_CEILING_MS / 2,
               "an execve would give up on the thread before the thread does");

/* How long one request may take in all. A server that works answers without
 * waiting for the GPU; one that hangs would keep the thread here, where no
 * signal handler of the guest runs.
 */
#define RENDER_REQUEST_MS 5000

/* A wait looks at the clock every 100 ms. When this much time passed since the
 * last look, elfuse was stopped (Ctrl-Z, a debugger), which says nothing about
 * the server.
 */
#define RENDER_STOPPED_MS 1000

/* A clock that stands still while the Mac sleeps. */
static int64_t conn_now_ms(void)
{
    return (int64_t) (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000);
}

static void conn_start_clock(render_dev_t *dev)
{
    dev->look_ms = conn_now_ms();
    dev->deadline_ms = dev->look_ms + RENDER_REQUEST_MS;
}

/* Look at the clock for the request in flight. The time elfuse was stopped does
 * not count toward its limits.
 */
static int64_t conn_look(render_dev_t *dev)
{
    int64_t now = conn_now_ms(), gap = now - dev->look_ms;
    if (gap >= RENDER_STOPPED_MS) {
        dev->deadline_ms += gap;
        if (dev->stop_ms)
            dev->stop_ms += gap;
    }
    dev->look_ms = now;
    return now;
}

/* Whether the process ends: an exit_group runs, or a signal is pending here
 * that will do it.
 */
static bool conn_dying(void)
{
    if (proc_exit_group_requested())
        return true;
    signal_check_timer_real(); /* an alarm() is not pending before this */
    return signal_pending_fatal();
}

/* Whether the request in flight has to be given up. A sibling's execve that
 * only waits for the leader to run it can still fail, and then the open lives
 * on, so the leader finishes its request first.
 */
static bool conn_must_leave(render_dev_t *dev, int64_t now)
{
    if (conn_dying())
        return true;
    if (!thread_exec_stop_requested())
        return false;
    if (!dev->stop_ms)
        dev->stop_ms = now;
    return now - dev->stop_ms >= RENDER_EXEC_WAIT_MS;
}

/* Wait until the server can take or has sent bytes. A reply cut off half way
 * would leave the next request reading the rest of it, so a signal that the
 * guest survives does not end the wait. One that ends the process does, along
 * with the connection, and so do an execve after RENDER_EXEC_WAIT_MS and the
 * request's deadline.
 */
static int64_t conn_wait(render_dev_t *dev, short events)
{
    struct pollfd pfd = {.fd = dev->sock, .events = events};
    for (;;) {
        int64_t now = conn_look(dev);
        if (conn_must_leave(dev, now)) {
            (void) conn_fail(dev, "a request was given up");
            syscall_restart_forbid();
            return -LINUX_EINTR;
        }

        if (now >= dev->deadline_ms)
            return conn_fail(dev, "the server did not answer in time");
        int n = poll(&pfd, 1, 100);
        if (n > 0)
            return 0;
        if (n < 0 && errno != EINTR)
            return conn_fail(dev, "poll failed");
    }
}

static int64_t conn_write(render_dev_t *dev, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len > 0) {
        if (dev->sock < 0)
            return -LINUX_EIO;
        ssize_t n = send(dev->sock, p, len, 0);
        if (n >= 0) {
            p += n;
            len -= (size_t) n;
        } else if (errno == EAGAIN) {
            int64_t err = conn_wait(dev, POLLOUT);
            if (err < 0)
                return err;
        } else if (errno != EINTR) {
            return conn_fail(dev, "send failed");
        }
    }
    return 0;
}

/* Keep the descriptor stored at @p in *@fd_out, or close it when that is NULL
 * or taken.
 */
static void conn_keep_or_close(const uint8_t *p, int *fd_out)
{
    int fd;
    memcpy(&fd, p, sizeof(fd));
    if (fd_out && *fd_out < 0)
        *fd_out = fd;
    else
        close(fd);
}

/* Keep the first descriptor @msg carries in *@fd_out, when that is given, and
 * close the others, which no reply has. macOS installs them all, asked for or
 * not.
 */
static void conn_take_fd(struct msghdr *msg, int *fd_out)
{
    const uint8_t *end = (uint8_t *) msg->msg_control + msg->msg_controllen;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg); cmsg;
         cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS)
            continue;
        const uint8_t *p = CMSG_DATA(cmsg);
        const uint8_t *stop = (uint8_t *) cmsg + cmsg->cmsg_len;
        for (; p + sizeof(int) <= stop && p + sizeof(int) <= end;
             p += sizeof(int))
            conn_keep_or_close(p, fd_out);
    }
}

/* Read exactly @len bytes, and the descriptor that rides on them when @fd_out
 * is given.
 */
static int64_t conn_read(render_dev_t *dev, void *buf, size_t len, int *fd_out)
{
    uint8_t *p = buf;
    if (fd_out)
        *fd_out = -1;
    while (len > 0) {
        if (dev->sock < 0)
            return -LINUX_EIO;
        union {
            struct cmsghdr align;
            char buf[CMSG_SPACE(SOCKET_MAX_FDS * sizeof(int))];
        } control;
        struct iovec iov = {.iov_base = p, .iov_len = len};
        struct msghdr msg = {.msg_iov = &iov,
                             .msg_iovlen = 1,
                             .msg_control = control.buf,
                             .msg_controllen = sizeof(control.buf)};
        ssize_t n = recvmsg(dev->sock, &msg, 0);
        if (n >= 0) /* macOS delivers descriptors without a byte too */
            conn_take_fd(&msg, n > 0 ? fd_out : NULL);
        if (n > 0) {
            p += n;
            len -= (size_t) n;
        } else if (n == 0) {
            return conn_fail(dev, "the server hung up");
        } else if (errno == EAGAIN) {
            int64_t err = conn_wait(dev, POLLIN);
            if (err < 0)
                return err;
        } else if (errno != EINTR) {
            return conn_fail(dev, "recvmsg failed");
        }
    }
    return 0;
}

static int64_t conn_read_fd(render_dev_t *dev, int *fd_out)
{
    char byte;
    int64_t err = conn_read(dev, &byte, 1, fd_out);
    if (err < 0)
        return err;
    if (*fd_out < 0)
        return conn_fail(dev, "a reply came without its descriptor");
    fd_set_cloexec(*fd_out);
    return 0;
}

static int64_t conn_send(render_dev_t *dev,
                         uint32_t cmd,
                         const uint32_t *words,
                         uint32_t nwords)
{
    uint32_t hdr[2] = {nwords, cmd};
    int64_t err = conn_write(dev, hdr, sizeof(hdr));
    return err < 0 ? err : conn_write(dev, words, nwords * sizeof(*words));
}

/* Read a reply's header, whose length must lie in [min, max] words. */
static int64_t conn_reply(render_dev_t *dev,
                          uint32_t cmd,
                          uint32_t min,
                          uint32_t max,
                          uint32_t *nwords)
{
    uint32_t hdr[2];
    int64_t err = conn_read(dev, hdr, sizeof(hdr), NULL);
    if (err < 0)
        return err;
    if (hdr[1] != cmd || hdr[0] < min || hdr[0] > max)
        return conn_fail(dev, "unexpected reply");
    if (nwords)
        *nwords = hdr[0];
    return 0;
}

/* Mark @dev's connection as the caller's. Caller holds conn_lock. */
static void conn_claim(render_dev_t *dev)
{
    dev->conn_busy = true;
    dev->stop_ms = 0;
    conn_start_clock(dev);
}

/* Take @dev's connection for a request.
 *
 * Returns 0, or EINTR without the connection when the process ends or an execve
 * wants this thread: the thread that has it can be one that blocks the signal.
 */
static int64_t conn_begin(render_dev_t *dev)
{
    const struct timespec slice = {.tv_nsec = 100000000};
    pthread_mutex_lock(&dev->conn_lock);
    while (dev->conn_busy) {
        (void) pthread_cond_timedwait_relative_np(&dev->conn_idle,
                                                  &dev->conn_lock, &slice);
        pthread_mutex_unlock(&dev->conn_lock);
        if (conn_dying() || thread_stop_requested()) {
            /* The wake-up this thread got can be the only one. */
            pthread_cond_signal(&dev->conn_idle);
            return -LINUX_EINTR;
        }
        pthread_mutex_lock(&dev->conn_lock);
    }
    conn_claim(dev);
    pthread_mutex_unlock(&dev->conn_lock);
    return 0;
}

/* Tell the server that the blobs on the list @blob are gone, and free them. It
 * sends no reply. A failed send shows in the next request.
 */
static void conn_send_unrefs(render_dev_t *dev, render_blob_t *blob)
{
    uint32_t words[RENDER_UNREF_BYTES / sizeof(uint32_t)];
    size_t n = 0;
    while (blob) {
        render_blob_t *next = blob->next;
        words[n++] = 1;
        words[n++] = VCMD_RESOURCE_UNREF;
        words[n++] = blob->res_id;
        free(blob);
        blob = next;
        if (!blob || n == ARRAY_SIZE(words)) {
            (void) conn_write(dev, words, n * sizeof(words[0]));
            n = 0;
        }
    }
}

/* Whether the socket takes RENDER_UNREF_BYTES at once, which its SO_SNDLOWAT
 * makes POLLOUT mean. A failed connection takes anything: the send is skipped.
 */
static bool conn_has_room(render_dev_t *dev)
{
    struct pollfd pfd = {.fd = dev->sock, .events = POLLOUT};
    return dev->sock < 0 || poll(&pfd, 1, 0) > 0;
}

/* Unlink up to @most blobs from @dev's queue. Caller holds render_lock. */
static render_blob_t *render_take_unrefs(render_dev_t *dev, size_t most)
{
    render_blob_t *first = dev->unref, **link = &first;
    while (*link && most-- > 0)
        link = &(*link)->next;
    dev->unref = *link;
    *link = NULL;
    return first;
}

/* Give the connection back, after the blobs that went meanwhile are sent. With
 * @wait that takes as long as a request may; otherwise only what the socket
 * takes at once goes out, and the rest stays queued for the next request. The
 * last look at the queue is under conn_lock: a close that queues after it finds
 * the connection idle and sends the blob itself.
 */
static void conn_release(render_dev_t *dev, bool wait)
{
    const size_t batch = RENDER_UNREF_BYTES / (3 * sizeof(uint32_t));
    for (;;) {
        size_t most = wait ? SIZE_MAX : conn_has_room(dev) ? batch : 0;
        pthread_mutex_lock(&dev->conn_lock);
        pthread_mutex_lock(&render_lock);
        render_blob_t *gone = render_take_unrefs(dev, most);
        pthread_mutex_unlock(&render_lock);
        if (!gone) {
            dev->conn_busy = false;
            pthread_cond_signal(&dev->conn_idle);
        }
        pthread_mutex_unlock(&dev->conn_lock);
        if (!gone)
            return;
        conn_start_clock(dev); /* the request can have used up its time */
        conn_send_unrefs(dev, gone);
    }
}

static void conn_end(render_dev_t *dev)
{
    conn_release(dev, true);
}

/* Send the queued blobs now, unless a request has the connection: its conn_end
 * does it then. A close comes here, so nothing waits, neither for another
 * thread's request nor for a server that does not read.
 */
static void conn_flush(render_dev_t *dev)
{
    pthread_mutex_lock(&dev->conn_lock);
    bool idle = !dev->conn_busy;
    if (idle)
        conn_claim(dev);
    pthread_mutex_unlock(&dev->conn_lock);
    if (idle)
        conn_release(dev, false);
}

static bool render_has_context(render_dev_t *dev)
{
    return atomic_load_explicit(&dev->has_context, memory_order_acquire);
}

/* A request whose reply has a fixed length. */
static int64_t conn_call(render_dev_t *dev,
                         uint32_t cmd,
                         const uint32_t *words,
                         uint32_t nwords,
                         uint32_t *reply,
                         uint32_t nreply)
{
    int64_t err = conn_send(dev, cmd, words, nwords);
    if (err == 0)
        err = conn_reply(dev, cmd, nreply, nreply, NULL);
    return err < 0 ? err : conn_read(dev, reply, nreply * sizeof(*reply), NULL);
}

/* The server's timeline count, 0 when it names none. */
static int64_t conn_max_timelines(render_dev_t *dev, uint32_t *count)
{
    uint32_t param = VCMD_PARAM_MAX_TIMELINE_COUNT, reply[2];
    int64_t err = conn_call(dev, VCMD_GET_PARAM, &param, 1, reply, 2);
    *count = err == 0 && reply[0] ? reply[1] : 0;
    return err;
}

/* Fetch a capset. *data is NULL when the server has none under @id at @version;
 * otherwise the caller frees it.
 */
static int64_t conn_capset(render_dev_t *dev,
                           uint32_t id,
                           uint32_t version,
                           void **data,
                           size_t *len)
{
    uint32_t words[2] = {id, version}, nwords = 1, valid = 0;
    *data = NULL;
    *len = 0;
    int64_t err = conn_send(dev, VCMD_GET_CAPSET, words, 2);
    if (err == 0)
        err = conn_reply(dev, VCMD_GET_CAPSET, 1, 1 + RENDER_MAX_CAPSET / 4,
                         &nwords);
    if (err == 0)
        err = conn_read(dev, &valid, sizeof(valid), NULL);
    if (err < 0 || nwords == 1)
        return err;

    *len = (nwords - 1) * 4;
    *data = malloc(*len);
    if (!*data)
        return conn_fail(dev, "out of memory for a capset");
    err = conn_read(dev, *data, *len, NULL);
    if (err < 0 || !valid) {
        free(*data);
        *data = NULL;
    }
    return err;
}

/* Whether the server can make a context for capset @id. It has to be asked:
 * told to make one it cannot, vtest_server.c carries on without a context, and
 * the next request that uses it crashes the server under every guest.
 */
static int64_t conn_check_capset(render_dev_t *dev, uint32_t id)
{
    void *data;
    size_t len;
    int64_t err = conn_capset(dev, id, 0, &data, &len);
    if (err == 0 && !data)
        err = -LINUX_EINVAL;
    free(data);
    return err;
}

/* Linux and the server both give an open that uses its context before
 * CONTEXT_INIT a virgl one.
 */
static int64_t conn_need_context(render_dev_t *dev)
{
    if (render_has_context(dev))
        return 0;
    int64_t err = conn_check_capset(dev, VIRTGPU_CAPSET_VIRGL);
    if (err == 0)
        atomic_store_explicit(&dev->has_context, true, memory_order_release);
    return err;
}

/* Submit @nbytes of commands. With @fence_fd, also ask for a descriptor that
 * turns readable once the ring has finished them, or without a ring as soon as
 * the server has taken them.
 */
static int64_t conn_submit(render_dev_t *dev,
                           bool on_ring,
                           uint32_t ring,
                           const void *cmds,
                           uint32_t nbytes,
                           int *fence_fd)
{
    /* The host counts commands in words and drops an odd tail, as it does for a
     * Linux guest.
     */
    uint32_t nwords = nbytes / 4;
    uint32_t slot = on_ring ? ring : RENDER_MAX_RINGS;
    uint32_t sync[3] = {0};
    int64_t err;

    if (fence_fd) {
        if (dev->syncs[slot].id == 0) {
            uint32_t zero[2] = {0};
            err = conn_call(dev, VCMD_SYNC_CREATE, zero, 2,
                            &dev->syncs[slot].id, 1);
            if (err < 0)
                return err;
        }
        uint64_t value = ++dev->syncs[slot].value;
        sync[0] = dev->syncs[slot].id;
        sync[1] = (uint32_t) value;
        sync[2] = (uint32_t) (value >> 32);
    } else if (nwords == 0) {
        return 0;
    }

    uint32_t nsync = fence_fd ? 1 : 0;
    uint32_t hdr[2 + SUBMIT_HEADER_WORDS] = {
        SUBMIT_HEADER_WORDS + nwords + 3 * nsync,
        VCMD_SUBMIT_CMD2,
        1,
        on_ring ? VCMD_SUBMIT_CMD2_FLAG_RING_IDX : 0,
        SUBMIT_HEADER_WORDS,
        nwords,
        SUBMIT_HEADER_WORDS + nwords,
        nsync,
        on_ring ? ring : 0,
    };
    err = conn_write(dev, hdr, sizeof(hdr));
    if (err == 0)
        err = conn_write(dev, cmds, (size_t) nwords * 4);
    if (err < 0 || !fence_fd)
        return err;
    err = conn_write(dev, sync, sizeof(sync));
    if (err < 0)
        return err;

    uint32_t wait[5] = {0, UINT32_MAX, sync[0], sync[1], sync[2]};
    err = conn_send(dev, VCMD_SYNC_WAIT, wait, 5);
    if (err == 0)
        err = conn_reply(dev, VCMD_SYNC_WAIT, 0, 0, NULL);
    return err < 0 ? err : conn_read_fd(dev, fence_fd);
}

/* Whether this process has not said yet why the node cannot be opened. A guest
 * tries every Vulkan driver it has, and each of them opens the node.
 */
static bool conn_first_refusal(void)
{
    static _Atomic bool warned;
    return !atomic_exchange_explicit(&warned, true, memory_order_relaxed);
}

/* A connection that an open gave up on before the server answered, or -1. The
 * server still answers it once its turn comes, and a server that writes to a
 * closed socket dies of SIGPIPE. It can also be the only place in the server's
 * queue. So it stays open, and the next open waits on it instead of a new one.
 */
static _Atomic int conn_parked = -1;

static void conn_park(render_dev_t *dev)
{
    int none = -1;
    if (!atomic_compare_exchange_strong_explicit(&conn_parked, &none, dev->sock,
                                                 memory_order_acq_rel,
                                                 memory_order_relaxed))
        close(dev->sock);
    dev->sock = -1;
}

/* Take over the parked connection. false when there is none, or when its server
 * has gone since.
 */
static bool conn_unpark(render_dev_t *dev)
{
    int fd = atomic_exchange_explicit(&conn_parked, -1, memory_order_acq_rel);
    if (fd < 0)
        return false;
    char byte;
    ssize_t n = recv(fd, &byte, 1, MSG_PEEK);
    if (n == 0 || (n < 0 && errno != EAGAIN)) {
        close(fd);
        return false;
    }
    dev->sock = fd;
    return true;
}

/* Wait for a new connection's first reply, which a server that serves one
 * client at a time does not send while it is busy. Linux's open of the node has
 * no EINTR and Mesa does not try again, so a signal that the guest survives
 * does not end the wait, and the deadline has to. An execve that needs this
 * thread ends it at once: when that fails, the open starts over, on the same
 * connection.
 */
static int64_t conn_wait_turn(render_dev_t *dev)
{
    struct pollfd pfd = {.fd = dev->sock, .events = POLLIN};
    for (;;) {
        if (conn_dying() || thread_stop_requested()) {
            conn_park(dev);
            return -LINUX_EINTR;
        }
        if (conn_look(dev) >= dev->deadline_ms) {
            log_warn("render: the server is busy or hangs");
            conn_park(dev);
            return -LINUX_EBUSY;
        }
        int n = poll(&pfd, 1, 100);
        if (n > 0)
            return 0;
        if (n < 0 && errno != EINTR)
            return linux_errno();
    }
}

/* Connect and ask for the protocol version. */
static int64_t conn_connect(render_dev_t *dev)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    const char *path = render_socket;
    if (!path || str_copy_trunc(addr.sun_path, path, sizeof(addr.sun_path)) >=
                     sizeof(addr.sun_path))
        return -LINUX_ENODEV;

    int one = 1, room = RENDER_UNREF_BYTES;
    dev->sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (dev->sock < 0)
        return linux_errno();
    if (fd_set_cloexec(dev->sock) < 0 ||
        setsockopt(dev->sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) <
            0 ||
        setsockopt(dev->sock, SOL_SOCKET, SO_SNDLOWAT, &room, sizeof(room)) < 0)
        return linux_errno();
    if (connect(dev->sock, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
        if (conn_first_refusal())
            log_warn("render: cannot connect to %s: %s", path, strerror(errno));
        return -LINUX_ENODEV;
    }
    if (fcntl(dev->sock, F_SETFL, O_NONBLOCK) < 0)
        return linux_errno();

    static const char name[] = "elfuse";
    uint32_t hdr[2] = {sizeof(name), VCMD_CREATE_RENDERER};
    uint32_t version = VTEST_PROTOCOL_VERSION;
    conn_start_clock(dev);
    int64_t err = conn_write(dev, hdr, sizeof(hdr));
    if (err == 0)
        err = conn_write(dev, name, sizeof(name));
    if (err == 0)
        err = conn_send(dev, VCMD_PROTOCOL_VERSION, &version, 1);
    return err;
}

/* Connect and agree on a protocol version. */
static int64_t conn_open(render_dev_t *dev)
{
    int64_t err = conn_unpark(dev) ? 0 : conn_connect(dev);
    conn_start_clock(dev);
    if (err == 0)
        err = conn_wait_turn(dev);

    /* What follows is one request like any other. */
    uint32_t version = 0;
    conn_start_clock(dev);
    if (err == 0)
        err = conn_reply(dev, VCMD_PROTOCOL_VERSION, 1, 1, NULL);
    if (err == 0)
        err = conn_read(dev, &version, sizeof(version), NULL);
    if (err < 0)
        return err;
    if (version < VTEST_PROTOCOL_VERSION_MIN) {
        if (conn_first_refusal())
            log_warn("render: the server speaks vtest protocol %u, need %u",
                     version, VTEST_PROTOCOL_VERSION_MIN);
        return -LINUX_ENODEV;
    }
    return 0;
}

/* The side table. */

/* Count @blob, of @size bytes, against the bounds before the server is asked
 * for it, and give it the first free place in the node. There are as many
 * places as blobs, each with room for the largest. ENOSPC for the size is
 * Linux's.
 */
static int64_t render_count_blob(render_dev_t *dev,
                                 render_blob_t *blob,
                                 uint64_t size)
{
    int64_t err = 0;
    pthread_mutex_lock(&render_lock);
    if (size >= RENDER_MAX_BLOB_SIZE) {
        err = -LINUX_ENOSPC;
    } else if (dev->nblobs >= RENDER_MAX_OPEN_BLOBS ||
               render_nblobs >= render_max_blobs) {
        err = -LINUX_ENOMEM;
    } else {
        uint32_t word = 0;
        while (render_places[word] == UINT64_MAX)
            word++;
        uint32_t bit = (uint32_t) bit_ctz64(~render_places[word]);
        render_places[word] |= 1ull << bit;
        blob->map_offset =
            RENDER_MAP_BASE + (word * 64ull + bit) * RENDER_MAX_BLOB_SIZE;
        dev->nblobs++;
        render_nblobs++;
    }
    pthread_mutex_unlock(&render_lock);
    return err;
}

/* Caller holds render_lock, and has closed @blob's descriptor. A mapping of it
 * does not need the place any more.
 */
static void render_uncount_blob(render_dev_t *dev, const render_blob_t *blob)
{
    uint64_t place =
        (blob->map_offset - RENDER_MAP_BASE) / RENDER_MAX_BLOB_SIZE;
    render_places[place / 64] &= ~(1ull << (place % 64));
    dev->nblobs--;
    render_nblobs--;
}

static void render_put(render_dev_t *dev)
{
    pthread_mutex_lock(&render_lock);
    bool last = --dev->refs == 0;
    pthread_mutex_unlock(&render_lock);
    if (!last)
        return;

    /* The server drops the context and every resource with the connection. */
    if (dev->sock >= 0)
        close(dev->sock);
    while (dev->blobs) {
        render_blob_t *blob = dev->blobs;
        dev->blobs = blob->next;
        close(blob->shm_fd);
        pthread_mutex_lock(&render_lock);
        render_uncount_blob(dev, blob);
        pthread_mutex_unlock(&render_lock);
        free(blob);
    }
    while (dev->unref) {
        render_blob_t *blob = dev->unref;
        dev->unref = blob->next;
        free(blob);
    }
    free(dev->by_handle);
    pthread_cond_destroy(&dev->conn_idle);
    pthread_mutex_destroy(&dev->conn_lock);
    free(dev);
}

/* Caller holds render_lock. */
static render_dev_t *render_find_dev(uint64_t ofd_id)
{
    render_dev_t *dev = render_devs;
    while (dev && dev->ofd_id != ofd_id)
        dev = dev->next;
    return dev;
}

/* Caller holds render_lock. */
static render_blob_t *render_find_blob(render_dev_t *dev, uint32_t handle)
{
    return handle && handle <= dev->handle_cap ? dev->by_handle[handle - 1]
                                               : NULL;
}

/* Caller holds render_lock. */
static render_blob_t *render_find_dmabuf(uint64_t ofd_id)
{
    for (render_dev_t *dev = render_devs; dev; dev = dev->next) {
        for (render_blob_t *blob = dev->blobs; blob; blob = blob->next) {
            if (blob->dmabuf_open && blob->dmabuf_ofd == ofd_id)
                return blob;
        }
    }
    return NULL;
}

/* Caller holds render_lock. Give @blob the lowest number no blob of @dev uses,
 * as drm_gem_handle_create's idr_alloc picks it.
 */
static int64_t render_name_blob(render_dev_t *dev, render_blob_t *blob)
{
    uint32_t slot = 0;
    while (slot < dev->handle_cap && dev->by_handle[slot])
        slot++;
    if (slot == dev->handle_cap) {
        uint32_t cap = slot ? slot * 2 : 64;
        render_blob_t **grown =
            realloc(dev->by_handle, cap * sizeof(*dev->by_handle));
        if (!grown)
            return -LINUX_ENOMEM;
        memset(grown + slot, 0, (cap - slot) * sizeof(*grown));
        dev->by_handle = grown;
        dev->handle_cap = cap;
    }
    dev->by_handle[slot] = blob;
    blob->handle = slot + 1;
    return 0;
}

/* Store the open that @fd names in *@out, with a reference for the caller to
 * drop.
 *
 * Returns 0, EBADF when @fd is not a node, or ENODEV when it came from the
 * parent process: a connection has one user, so a fork child keeps the number
 * and nothing behind it. Linux says ENODEV once a device is unplugged.
 */
static int64_t render_get(int fd, render_dev_t **out)
{
    int64_t err = -LINUX_EBADF;
    if (!RANGE_CHECK(fd, 0, FD_TABLE_SIZE))
        return err;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[fd].type == FD_RENDER) {
        pthread_mutex_lock(&render_lock);
        *out = render_find_dev(fd_table[fd].ofd_id);
        if (*out)
            (*out)->refs++;
        err = *out ? 0 : -LINUX_ENODEV;
        pthread_mutex_unlock(&render_lock);
    }
    pthread_mutex_unlock(&fd_lock);
    return err;
}

/* Whether nothing names @blob any more. Caller holds render_lock. */
static bool render_blob_unnamed(const render_blob_t *blob)
{
    return !blob->handle && !blob->submits && !blob->dmabuf_open;
}

/* Unlink every blob that nothing names from @dev onto @orphans, each with a
 * reference on @dev. Caller holds render_lock.
 */
static void render_collect_orphans(render_dev_t *dev, render_blob_t **orphans)
{
    for (render_blob_t **link = &dev->blobs; *link;) {
        render_blob_t *blob = *link;
        if (!render_blob_unnamed(blob)) {
            link = &blob->next;
            continue;
        }
        *link = blob->next;
        blob->next = *orphans;
        *orphans = blob;
        dev->refs++;
    }
}

/* Free what @orphans hold, here and at the server. Caller holds no lock. */
static void render_release_orphans(render_blob_t *orphans)
{
    while (orphans) {
        render_blob_t *blob = orphans;
        render_dev_t *dev = blob->dev;
        orphans = blob->next;
        close(blob->shm_fd);
        pthread_mutex_lock(&render_lock);
        render_uncount_blob(dev, blob);
        blob->next = dev->unref;
        dev->unref = blob;
        pthread_mutex_unlock(&render_lock);
        conn_flush(dev);
        render_put(dev);
    }
}

static int compare_ofd(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;
    return (x > y) - (x < y);
}

/* Retire every open and every dma-buf no fd_table slot names any more. A close
 * hook learns only the number it closed, so the table is what tells whether
 * that was the last name.
 *
 * fd_lock is held throughout, so the slots and the blobs are walked once each,
 * not one for each of the other.
 */
static void render_sweep(void)
{
    static uint64_t named[FD_TABLE_SIZE]; /* render_lock guards it */
    size_t count = 0;
    render_dev_t *dead = NULL;
    render_blob_t *orphans = NULL;

    pthread_mutex_lock(&fd_lock);
    pthread_mutex_lock(&render_lock);
    if (render_publishing > 0 || !render_devs)
        goto out;

    for (int fd = 0; fd < FD_TABLE_SIZE; fd++) {
        int type = fd_table[fd].type;
        if (type == FD_RENDER || type == FD_DMABUF)
            named[count++] = fd_table[fd].ofd_id;
    }
    qsort(named, count, sizeof(named[0]), compare_ofd);

    for (render_dev_t **link = &render_devs; *link;) {
        render_dev_t *dev = *link;
        if (!bsearch(&dev->ofd_id, named, count, sizeof(named[0]),
                     compare_ofd)) {
            *link = dev->next;
            dev->next = dead;
            dead = dev;
            continue;
        }
        for (render_blob_t *blob = dev->blobs; blob; blob = blob->next) {
            if (blob->dmabuf_open && !bsearch(&blob->dmabuf_ofd, named, count,
                                              sizeof(named[0]), compare_ofd))
                blob->dmabuf_open = false;
        }
        render_collect_orphans(dev, &orphans);
        link = &dev->next;
    }

out:
    pthread_mutex_unlock(&render_lock);
    pthread_mutex_unlock(&fd_lock);

    render_release_orphans(orphans);
    while (dead) {
        render_dev_t *dev = dead;
        dead = dev->next;
        render_put(dev);
    }
}

static void render_cleanup(int guest_fd, uint64_t generation)
{
    (void) guest_fd;
    (void) generation;
    render_sweep();
}

bool render_dup_begin(int fd, int type, uint64_t ofd_id)
{
    pthread_mutex_lock(&fd_lock);
    pthread_mutex_lock(&render_lock);

    /* What @fd still names is live, listed or not: a dma-buf outlives its
     * blob's entry when the node is closed first. The walk over the blobs is
     * left for a source that a sibling closed.
     */
    bool live = (fd_table[fd].type == type && fd_table[fd].ofd_id == ofd_id) ||
                (type == FD_RENDER ? render_find_dev(ofd_id) != NULL
                                   : render_find_dmabuf(ofd_id) != NULL);
    if (live)
        render_publishing++;
    pthread_mutex_unlock(&render_lock);
    pthread_mutex_unlock(&fd_lock);
    return live;
}

void render_dup_end(void)
{
    pthread_mutex_lock(&render_lock);
    render_publishing--;
    pthread_mutex_unlock(&render_lock);
    render_sweep();
}

/* How many blobs the host descriptor limit has room for, two descriptors each,
 * above what the rest of elfuse needs. main.c raises the limit only that far,
 * so raise it here for a full RENDER_MAX_BLOBS.
 */
static uint32_t render_blob_budget(void)
{
    const rlim_t want = HOST_NOFILE_MIN + 2 * (rlim_t) RENDER_MAX_BLOBS;
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) < 0)
        return 0;
    if (limit.rlim_cur < want) {
        struct rlimit raised = limit;
        raised.rlim_cur = raised.rlim_max < want ? raised.rlim_max : want;
        if (setrlimit(RLIMIT_NOFILE, &raised) == 0)
            limit = raised;
    }

    /* The limit can say more than the kernel gives one process. */
    int most = 0;
    size_t len = sizeof(most);
    if (sysctlbyname("kern.maxfilesperproc", &most, &len, NULL, 0) == 0 &&
        most > 0 && limit.rlim_cur > (rlim_t) most)
        limit.rlim_cur = (rlim_t) most;
    if (limit.rlim_cur >= want)
        return RENDER_MAX_BLOBS;
    return limit.rlim_cur > HOST_NOFILE_MIN
               ? (uint32_t) (limit.rlim_cur - HOST_NOFILE_MIN) / 2
               : 0;
}

/* A relative name counts from where elfuse was started, but a guest chdir moves
 * the host's working directory too, and a fork child starts in that one. So
 * store the absolute name, in the environment as well, which the child reads. A
 * name that does not resolve yet, or no longer fits, stays as given.
 */
static const char *render_socket_path(void)
{
    const char *path = getenv("ELFUSE_RENDER_SOCKET");
    if (!path || !*path)
        return NULL;
    char real[PATH_MAX];
    struct sockaddr_un addr;
    if (path[0] == '/' || !realpath(path, real) ||
        strlen(real) >= sizeof(addr.sun_path) ||
        setenv("ELFUSE_RENDER_SOCKET", real, 1) < 0)
        return path;
    return getenv("ELFUSE_RENDER_SOCKET");
}

void render_init(void)
{
    render_socket = render_socket_path();
    if (render_socket)
        render_max_blobs = render_blob_budget();
    fd_register_cleanup(FD_RENDER, render_cleanup);
    fd_register_cleanup(FD_DMABUF, render_cleanup);
}

/* A new descriptor of the pipe behind every node, or -1. Its write end stays
 * open for good: a thread that waits on a node sees no event when a sibling
 * closes it, as on Linux, where the wait holds the file.
 */
static int render_silent_fd(void)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static int silent = -1;
    int pfd[2];
    pthread_mutex_lock(&lock);
    if (silent < 0 && pipe(pfd) == 0) {
        if (fd_set_cloexec(pfd[0]) < 0 || fd_set_cloexec(pfd[1]) < 0 ||
            fd_set_nonblock(pfd[0]) < 0) {
            int saved = errno;
            close(pfd[0]);
            close(pfd[1]);
            errno = saved;
        } else {
            silent = pfd[0];
        }
    }
    int fd = silent < 0 ? -1 : fcntl(silent, F_DUPFD_CLOEXEC, 0);
    pthread_mutex_unlock(&lock);
    return fd;
}

static int64_t render_open(int linux_flags)
{
    int host_fd = render_silent_fd();
    if (host_fd < 0)
        return linux_errno();
    render_dev_t *dev = calloc(1, sizeof(*dev));
    if (!dev) {
        close(host_fd);
        return -LINUX_ENOMEM;
    }
    pthread_mutex_init(&dev->conn_lock, NULL);
    pthread_cond_init(&dev->conn_idle, NULL);
    dev->refs = 1;
    dev->sock = -1;

    int64_t err = conn_open(dev);
    if (err < 0) {
        close(host_fd);
        render_put(dev);
        return err;
    }

    dev->ofd_id = fd_reserve_ofd_id();
    pthread_mutex_lock(&render_lock);
    render_publishing++;
    dev->next = render_devs;
    render_devs = dev;
    pthread_mutex_unlock(&render_lock);

    fd_alias_spec_t spec = fd_alias_identity(
        dev->ofd_id, linux_flags & (LINUX_O_ACCMODE | LINUX_O_NONBLOCK |
                                    LINUX_O_LARGEFILE | LINUX_O_CLOEXEC));

    /* The pipe is nonblocking for elfuse's sake; the guest's flag decides
     * whether a read waits.
     */
    spec.nonblock_owned = true;
    int fd = fd_alloc_alias(&spec, FD_RENDER, host_fd, render_cleanup);
    if (fd < 0)
        close(host_fd);
    render_dup_end();
    return fd < 0 ? -LINUX_EMFILE : fd;
}

void render_fork_restore(int host_fd)
{
    int fd = render_silent_fd();
    if (fd < 0 || dup2(fd, host_fd) < 0 || fd_set_cloexec(host_fd) < 0)
        log_warn("render: a fork child's node can look readable: %s",
                 strerror(errno));
    if (fd >= 0)
        close(fd);
}

int render_fd_type(const fd_entry_t *snap)
{
    static const int types[] = {FD_RENDER, FD_DMABUF, FD_SYNC_FILE};
    for (size_t i = 0; i < ARRAY_SIZE(types); i++) {
        if (snap->type == types[i] ||
            (snap->type == FD_PATH &&
             !strcmp(snap->proc_path, render_fd_link(types[i]))))
            return types[i];
    }
    return FD_CLOSED;
}

bool render_names_node(const char *path)
{
    if (!render_available())
        return false;
    if (!strcmp(path, RENDER_DEV_NODE))
        return true;
    fd_entry_t snap;
    int fd = path_fd_magiclink_guest_fd(path);
    return fd >= 0 && fd_snapshot(fd, &snap) &&
           render_fd_type(&snap) == FD_RENDER;
}

int64_t render_open_path(const char *path, int linux_flags)
{
    if ((linux_flags & LINUX_O_PATH) || !render_names_node(path))
        return INT64_MIN;
    if ((linux_flags & LINUX_O_CREAT) && (linux_flags & LINUX_O_EXCL))
        return -LINUX_EEXIST;
    if (linux_flags & LINUX_O_DIRECTORY)
        return -LINUX_ENOTDIR;
    return render_open(linux_flags);
}

/* The ioctls. Each takes the argument the dispatcher copied in, and fills what
 * the dispatcher copies out on success.
 */

/* Copy @text out as drm_copy_field does: at most *len bytes with no terminator,
 * and the full length reported.
 */
static int64_t render_copy_field(guest_t *g,
                                 uint64_t *len,
                                 uint64_t gva,
                                 const char *text)
{
    size_t full = strlen(text);
    size_t n = *len < full ? (size_t) *len : full;
    *len = full;
    return n && gva && guest_write(g, gva, text, n) < 0 ? -LINUX_EFAULT : 0;
}

static int64_t render_version(guest_t *g, drm_version_t *arg)
{
    arg->major = 0;
    arg->minor = 1;
    arg->patchlevel = 0;
    int64_t err = render_copy_field(g, &arg->name_len, arg->name, "virtio_gpu");
    if (err == 0)
        err = render_copy_field(g, &arg->date_len, arg->date, "0");
    if (err == 0)
        err = render_copy_field(g, &arg->desc_len, arg->desc, "virtio GPU");
    return err;
}

static int64_t render_get_cap(drm_get_cap_t *arg)
{
    switch (arg->capability) {
    case DRM_CAP_PRIME:
        arg->value = 3; /* import and export */
        return 0;
    case DRM_CAP_TIMESTAMP_MONOTONIC:
        arg->value = 1;
        return 0;
    case DRM_CAP_SYNCOBJ:
    case DRM_CAP_SYNCOBJ_TIMELINE:
        /* The answer of a driver without DRIVER_SYNCOBJ. Mesa then builds its
         * syncobjs from the fence descriptors of EXECBUFFER.
         */
        arg->value = 0;
        return 0;
    default:
        arg->value = 0;
        return -LINUX_EOPNOTSUPP;
    }
}

static int64_t render_getparam(guest_t *g,
                               render_dev_t *dev,
                               const virtgpu_param_t *arg)
{
    uint32_t value = 1;
    switch (arg->param) {
    case VIRTGPU_PARAM_3D_FEATURES:
    case VIRTGPU_PARAM_CAPSET_QUERY_FIX:
    case VIRTGPU_PARAM_RESOURCE_BLOB:
    case VIRTGPU_PARAM_HOST_VISIBLE:
    case VIRTGPU_PARAM_CROSS_DEVICE:
    case VIRTGPU_PARAM_CONTEXT_INIT:
    case VIRTGPU_PARAM_DEBUG_NAME:
        break;
    case VIRTGPU_PARAM_BLOB_ALIGNMENT:
        value = RENDER_BLOB_ALIGN;
        break;
    case VIRTGPU_PARAM_CAPSET_IDS:
        /* Ids 1 to 6 are every capset the virtio specification defines. */
        value = 0;
        int64_t err = conn_begin(dev);
        if (err < 0)
            return err;
        for (uint32_t id = 1; id <= 6; id++) {
            void *data;
            size_t len;
            err = conn_capset(dev, id, 0, &data, &len);
            if (err < 0) {
                conn_end(dev);
                return err;
            }
            if (data)
                value |= 1u << id;
            free(data);
        }
        conn_end(dev);
        break;
    default:
        return -LINUX_EINVAL;
    }

    /* The kernel copies an int, whatever the field's declared width. */
    return guest_write_small(g, arg->value, &value, sizeof(value)) < 0
               ? -LINUX_EFAULT
               : 0;
}

static int64_t render_get_caps(guest_t *g,
                               render_dev_t *dev,
                               const virtgpu_caps_t *arg)
{
    void *data;
    size_t len;
    if (arg->size == 0)
        return -LINUX_EINVAL;
    int64_t err = conn_begin(dev);
    if (err < 0)
        return err;
    err = conn_capset(dev, arg->cap_set_id, arg->cap_set_ver, &data, &len);
    conn_end(dev);
    if (err < 0)
        return err;
    if (!data)
        return -LINUX_EINVAL;
    if (len > arg->size)
        len = arg->size;
    if (guest_write(g, arg->addr, data, len) < 0)
        err = -LINUX_EFAULT;
    free(data);
    return err;
}

static int64_t render_context_init(guest_t *g,
                                   render_dev_t *dev,
                                   const virtgpu_context_t *arg)
{
    struct {
        uint64_t param, value;
    } params[4];
    uint64_t capset = 0, rings = 0, polled = 0;
    bool has_capset = false, has_rings = false;
    bool has_name = false;

    if (arg->num_params > ARRAY_SIZE(params))
        return -LINUX_EINVAL;
    if (arg->num_params && guest_read(g, arg->params, params,
                                      arg->num_params * sizeof(params[0])) < 0)
        return -LINUX_EFAULT;

    /* A context that exists outranks a bad parameter, as on Linux. */
    int64_t err = render_has_context(dev) ? -LINUX_EEXIST : 0;

    for (uint32_t i = 0; err == 0 && i < arg->num_params; i++) {
        uint64_t value = params[i].value;
        switch (params[i].param) {
        case VIRTGPU_CTX_CAPSET_ID:
            if (has_capset || value == 0 || value > 63)
                err = -LINUX_EINVAL;
            capset = value;
            has_capset = true;
            break;
        case VIRTGPU_CTX_NUM_RINGS:
            if (has_rings || value > RENDER_MAX_RINGS)
                err = -LINUX_EINVAL;
            rings = value;
            has_rings = true;
            break;
        case VIRTGPU_CTX_POLL_RINGS_MASK:
            /* A set bit asks for a DRM event on the node when a fence of that
             * ring signals. None comes: render_read has nothing to return.
             * Linux takes an empty mask as if it were not there.
             */
            if (polled)
                err = -LINUX_EINVAL;
            polled = value;
            break;
        case VIRTGPU_CTX_DEBUG_NAME: {
            /* Linux cuts a longer name, so only a fault fails. The terminator
             * is extra: a name that fills the limit is read to its end.
             */
            char name[VIRTGPU_CTX_DEBUG_NAME_MAX + 1];
            if (has_name)
                err = -LINUX_EINVAL;
            else if (guest_read_str(g, value, name, sizeof(name)) < 0 &&
                     strlen(name) < VIRTGPU_CTX_DEBUG_NAME_MAX)
                err = -LINUX_EFAULT;
            has_name = true;
            break;
        }
        default:
            err = -LINUX_EINVAL;
        }
    }
    if (err == 0 && rings < 64 && polled >> rings)
        err = -LINUX_EINVAL;
    if (err < 0)
        return err;

    err = conn_begin(dev);
    if (err < 0)
        return err;
    if (render_has_context(dev)) {
        err = -LINUX_EEXIST;
    } else {
        uint32_t id = has_capset ? (uint32_t) capset : VIRTGPU_CAPSET_VIRGL;
        uint32_t max_rings = 0;
        err = conn_check_capset(dev, id);
        if (err == 0)
            err = conn_max_timelines(dev, &max_rings);
        if (err == 0 && rings > max_rings)
            err = -LINUX_EINVAL;
        if (err == 0 && has_capset)
            err = conn_send(dev, VCMD_CONTEXT_INIT, &id, 1);
        if (err == 0) {
            atomic_store_explicit(&dev->num_rings, (uint32_t) rings,
                                  memory_order_release);
            atomic_store_explicit(&dev->has_context, true,
                                  memory_order_release);
        }
    }
    conn_end(dev);
    return err;
}

/* Copy @len bytes of guest commands or handles into a buffer the caller frees.
 */
static int64_t render_copy_in(guest_t *g,
                              uint64_t gva,
                              uint64_t len,
                              void **out)
{
    *out = NULL;
    if (len == 0)
        return 0;
    if (len > RENDER_MAX_COMMAND)
        return -LINUX_ENOMEM;
    *out = malloc(len);
    if (!*out)
        return -LINUX_ENOMEM;
    if (guest_read(g, gva, *out, len) < 0) {
        free(*out);
        *out = NULL;
        return -LINUX_EFAULT;
    }
    return 0;
}

static int64_t render_create_blob(guest_t *g,
                                  render_dev_t *dev,
                                  virtgpu_blob_t *arg)
{
    if ((arg->blob_flags & ~VIRTGPU_BLOB_FLAGS) ||
        (arg->size & (RENDER_BLOB_ALIGN - 1)))
        return -LINUX_EINVAL;
    switch (arg->blob_mem) {
    case VIRTGPU_BLOB_MEM_GUEST:
        if (arg->blob_id || arg->cmd_size)
            return -LINUX_EINVAL;
        break;
    case VIRTGPU_BLOB_MEM_HOST3D:
    case VIRTGPU_BLOB_MEM_HOST3D_GUEST:
        if (arg->cmd_size % 4)
            return -LINUX_EINVAL;
        break;
    default:
        return -LINUX_EINVAL;
    }
    if (arg->size == 0)
        return -LINUX_ENOSPC;

    void *cmds;
    int64_t err = render_copy_in(g, arg->cmd, arg->cmd_size, &cmds);
    if (err < 0)
        return err;
    render_blob_t *blob = calloc(1, sizeof(*blob));
    err = blob ? render_count_blob(dev, blob, arg->size) : -LINUX_ENOMEM;
    if (err < 0) {
        free(blob);
        free(cmds);
        return err;
    }
    blob->shm_fd = -1;

    uint32_t words[6] = {
        arg->blob_mem,           arg->blob_flags,
        (uint32_t) arg->size,    (uint32_t) (arg->size >> 32),
        (uint32_t) arg->blob_id, (uint32_t) (arg->blob_id >> 32),
    };
    err = conn_begin(dev);
    if (err == 0) {
        err = conn_need_context(dev);
        if (err == 0)
            err = conn_submit(dev, false, 0, cmds, arg->cmd_size, NULL);
        if (err == 0)
            err = conn_call(dev, VCMD_RESOURCE_CREATE_BLOB, words, 6,
                            &blob->res_id, 1);
        if (err == 0)
            err = conn_read_fd(dev, &blob->shm_fd);
        struct stat st;
        if (err == 0 &&
            (fstat(blob->shm_fd, &st) < 0 || (uint64_t) st.st_size < arg->size))
            err = conn_fail(dev, "a blob is smaller than the request");
        if (err == 0 && !fd_is_shm(blob->shm_fd))
            err = conn_fail(dev, "a blob is no shared memory object");
        conn_end(dev);
    }
    free(cmds);
    if (err < 0) {
        if (blob->shm_fd >= 0)
            close(blob->shm_fd);
        pthread_mutex_lock(&render_lock);
        render_uncount_blob(dev, blob);
        pthread_mutex_unlock(&render_lock);
        free(blob);
        return err;
    }

    blob->dev = dev;
    blob->blob_mem = arg->blob_mem;

    /* virtgpu_vram.c asks for the flag; the memory of the other two types is
     * the guest's own.
     */
    blob->mappable = arg->blob_mem != VIRTGPU_BLOB_MEM_HOST3D ||
                     (arg->blob_flags & VIRTGPU_BLOB_FLAG_USE_MAPPABLE);
    blob->size = arg->size;
    render_blob_t *orphans = NULL;
    pthread_mutex_lock(&render_lock);
    blob->next = dev->blobs;
    dev->blobs = blob;
    err = render_name_blob(dev, blob);
    if (err == 0) {
        arg->bo_handle = blob->handle;
        arg->res_handle = blob->res_id;
    } else {
        render_collect_orphans(dev, &orphans);
    }
    pthread_mutex_unlock(&render_lock);
    render_release_orphans(orphans);
    return err;
}

static int64_t render_resource_info(render_dev_t *dev, virtgpu_info_t *arg)
{
    pthread_mutex_lock(&render_lock);
    render_blob_t *blob = render_find_blob(dev, arg->bo_handle);
    if (blob) {
        arg->res_handle = blob->res_id;
        arg->size = (uint32_t) blob->size;
        arg->blob_mem = blob->blob_mem;
    }
    pthread_mutex_unlock(&render_lock);
    return blob ? 0 : -LINUX_ENOENT;
}

static int64_t render_map(render_dev_t *dev, virtgpu_map_t *arg)
{
    pthread_mutex_lock(&render_lock);
    render_blob_t *blob = render_find_blob(dev, arg->handle);
    if (blob)
        arg->offset = blob->map_offset;
    pthread_mutex_unlock(&render_lock);
    return blob ? 0 : -LINUX_ENOENT;
}

static int64_t render_gem_close(render_dev_t *dev, const drm_gem_close_t *arg)
{
    render_blob_t *orphans = NULL;
    pthread_mutex_lock(&render_lock);
    render_blob_t *blob = render_find_blob(dev, arg->handle);
    if (blob) {
        dev->by_handle[blob->handle - 1] = NULL;
        blob->handle = 0;
        render_collect_orphans(dev, &orphans);
    }
    pthread_mutex_unlock(&render_lock);
    render_release_orphans(orphans);
    return blob ? 0 : -LINUX_EINVAL;
}

/* Every export of one blob is one description, as on Linux, where a GEM object
 * has one dma_buf and each export installs its file again. The import below
 * relies on it: macOS gives a shared memory descriptor no identity to compare
 * (st_ino is 0), so the description is what names the blob.
 *
 * The GEM object holds its dma_buf until the handle goes, so the first export
 * sets the access mode and the description for good, even once every descriptor
 * of it is closed. drm_prime.c takes the descriptor's number before it looks
 * the handle up, so an export that finds no number sets nothing.
 */
static int64_t render_handle_to_fd(render_dev_t *dev, drm_prime_t *arg)
{
    if (arg->flags & ~(LINUX_O_CLOEXEC | LINUX_O_RDWR))
        return -LINUX_EINVAL;
    int slot = fd_reserve_slot();
    if (slot < 0)
        return -LINUX_EMFILE;

    uint64_t fresh_ofd = fd_reserve_ofd_id(), ofd = 0;
    int host_fd = -1, accmode = 0;
    uint64_t size = 0;
    bool mappable = false;
    pthread_mutex_lock(&render_lock);
    render_publishing++;
    render_blob_t *blob = render_find_blob(dev, arg->handle);
    if (blob)
        host_fd = dup(blob->shm_fd);
    if (host_fd >= 0) {
        if (!blob->dmabuf_ofd) {
            blob->dmabuf_ofd = fresh_ofd;
            blob->dmabuf_accmode = arg->flags & LINUX_O_ACCMODE;
        }
        blob->dmabuf_open = true;
        ofd = blob->dmabuf_ofd;
        accmode = blob->dmabuf_accmode;
        mappable = blob->mappable;
        size = blob->size;
    }
    pthread_mutex_unlock(&render_lock);

    int64_t ret = 0;
    if (host_fd < 0) {
        fd_release_slot(slot);
        ret = blob ? -LINUX_EMFILE : -LINUX_ENOENT;
    } else {
        fd_set_cloexec(host_fd);
        fd_alias_spec_t spec =
            fd_alias_identity(ofd, accmode | (arg->flags & LINUX_O_CLOEXEC));
        spec.nonblock_owned = true; /* shared memory has no such flag */
        spec.path_poll_capable = true;
        spec.unmappable = !mappable;
        spec.dmabuf_size = size;
        fd_fill_slot(slot, &spec, FD_DMABUF, host_fd, render_cleanup);
        arg->fd = slot;
    }
    render_dup_end();
    return ret;
}

/* vtest has no message that brings a resource into another context, so a
 * dma-buf imports only into the open that made it.
 */
static int64_t render_fd_to_handle(render_dev_t *dev, drm_prime_t *arg)
{
    fd_entry_t snap;
    if (!fd_snapshot(arg->fd, &snap))
        return -LINUX_EBADF;
    if (snap.type != FD_DMABUF)
        return -LINUX_EINVAL;

    pthread_mutex_lock(&render_lock);
    render_blob_t *blob = dev->blobs;
    while (blob && blob->dmabuf_ofd != snap.ofd_id)
        blob = blob->next;
    int64_t err = blob ? 0 : -LINUX_EINVAL;
    if (blob && !blob->handle)
        err = render_name_blob(dev, blob);
    if (err == 0)
        arg->handle = blob->handle;
    pthread_mutex_unlock(&render_lock);
    return err;
}

/* Wait for the fence a submit names, before anything is sent. One of @ctx, the
 * submit's own open and ring, needs no wait: the renderer runs a ring's submits
 * in order.
 */
static int64_t render_wait_fence(int fence_fd, uint64_t ctx)
{
    host_fd_ref_t ref;
    fd_entry_t snap;
    int64_t err = host_fd_ref_open_entry(fence_fd, &ref, &snap);
    if (err < 0)
        return -LINUX_EINVAL;
    err = 0;
    if (snap.type != FD_SYNC_FILE)
        err = -LINUX_EINVAL;
    else if (snap.fence_ctx != ctx)
        err = io_wait_fd_or_interrupted(ref.fd, POLLIN);
    host_fd_ref_close(&ref);
    return err;
}

/* Hold the blobs a submit names until render_drop_blobs, so that the server is
 * told to free one only after it got the submit, as virtio_gpu_execbuffer_ioctl
 * holds the objects. The caller frees *@out, NULL when the submit names none or
 * the call fails.
 *
 * The walk is under render_lock, which render_get waits for with fd_lock held,
 * so its length is bounded. A list longer than an open has blobs repeats a
 * handle or names a wrong one, and Linux refuses both.
 */
static int64_t render_hold_blobs(guest_t *g,
                                 render_dev_t *dev,
                                 const virtgpu_execbuffer_t *arg,
                                 render_blob_t ***out)
{
    uint32_t count = arg->num_bo_handles, held = 0;
    void *handles;
    *out = NULL;
    if (count > RENDER_MAX_OPEN_BLOBS)
        return -LINUX_ENOMEM;
    int64_t err =
        render_copy_in(g, arg->bo_handles, (uint64_t) count * 4, &handles);
    if (err < 0 || !handles)
        return err;
    render_blob_t **blobs = malloc(count * sizeof(*blobs));
    if (!blobs) {
        free(handles);
        return -LINUX_ENOMEM;
    }

    pthread_mutex_lock(&render_lock);
    for (; held < count; held++) {
        blobs[held] = render_find_blob(dev, ((uint32_t *) handles)[held]);
        if (!blobs[held])
            break;
        blobs[held]->submits++;
    }
    if (held < count) {
        while (held > 0)
            blobs[--held]->submits--;
        err = -LINUX_ENOENT;
    }
    pthread_mutex_unlock(&render_lock);
    free(handles);
    if (err < 0)
        free(blobs);
    else
        *out = blobs;
    return err;
}

/* Let go of what render_hold_blobs took, and free what is left without a name.
 */
static void render_drop_blobs(render_dev_t *dev,
                              render_blob_t **blobs,
                              uint32_t count)
{
    render_blob_t *orphans = NULL;
    bool unnamed = false;
    pthread_mutex_lock(&render_lock);
    for (uint32_t i = 0; i < count; i++) {
        blobs[i]->submits--;
        unnamed |= render_blob_unnamed(blobs[i]);
    }
    if (unnamed)
        render_collect_orphans(dev, &orphans);
    pthread_mutex_unlock(&render_lock);
    render_release_orphans(orphans);
}

/* The part of a submit that comes after its handles are found. */
static int64_t render_submit(guest_t *g,
                             render_dev_t *dev,
                             virtgpu_execbuffer_t *arg)
{
    bool on_ring = (arg->flags & VIRTGPU_EXECBUF_RING_IDX) != 0;
    bool want_fence = (arg->flags & VIRTGPU_EXECBUF_FENCE_FD_OUT) != 0;
    void *cmds;
    int64_t err = render_copy_in(g, arg->command, arg->size, &cmds);
    if (err < 0)
        return err;

    /* Take the fence's number before anything is sent, as Linux does: a submit
     * that failed for want of one after the renderer has run it would be run
     * again by the retry.
     */
    uint64_t ctx = dev->ofd_id * (RENDER_MAX_RINGS + 1) +
                   (on_ring ? arg->ring_idx : RENDER_MAX_RINGS);
    int slot = want_fence ? fd_reserve_slot() : -1, fence = -1;
    if (want_fence && slot < 0)
        err = -LINUX_EMFILE;
    else if (arg->flags & VIRTGPU_EXECBUF_FENCE_FD_IN)
        err = render_wait_fence(arg->fence_fd, ctx);

    if (err == 0)
        err = conn_begin(dev);
    if (err == 0) {
        err = conn_need_context(dev);
        if (err == 0)
            err = conn_submit(dev, on_ring, arg->ring_idx, cmds, arg->size,
                              want_fence ? &fence : NULL);
        conn_end(dev);
    }
    free(cmds);
    if (slot < 0)
        return err;
    if (err < 0) {
        fd_release_slot(slot);
        return err;
    }
    fd_alias_spec_t spec =
        fd_alias_identity(fd_reserve_ofd_id(), LINUX_O_CLOEXEC);
    spec.nonblock_owned = true; /* the flag on it is the server's */
    spec.fence_ctx = ctx;
    fd_fill_slot(slot, &spec, FD_SYNC_FILE, fence, NULL);
    arg->fence_fd = slot;
    return 0;
}

/* The checks are in the order of virtio_gpu_execbuffer_ioctl. */
static int64_t render_execbuffer(guest_t *g,
                                 render_dev_t *dev,
                                 virtgpu_execbuffer_t *arg)
{
    if (arg->flags & ~(VIRTGPU_EXECBUF_FENCE_FD_IN |
                       VIRTGPU_EXECBUF_FENCE_FD_OUT | VIRTGPU_EXECBUF_RING_IDX))
        return -LINUX_EINVAL;
    if (arg->num_in_syncobjs || arg->num_out_syncobjs)
        return -LINUX_EINVAL; /* no syncobj can exist; see render_get_cap */
    if ((arg->flags & VIRTGPU_EXECBUF_RING_IDX) &&
        arg->ring_idx >=
            atomic_load_explicit(&dev->num_rings, memory_order_acquire))
        return -LINUX_EINVAL;

    render_blob_t **blobs;
    int64_t err = render_hold_blobs(g, dev, arg, &blobs);
    if (err < 0)
        return err;
    err = render_submit(g, dev, arg);
    if (blobs) {
        render_drop_blobs(dev, blobs, arg->num_bo_handles);
        free(blobs);
    }
    return err;
}

/* Whether drm_ioctl.c has a command @nr that it keeps from a render node, which
 * is where master, lease and mode setting live. Measured on Linux 7.3.
 */
static bool render_nr_forbidden(uint32_t nr)
{
    static const struct {
        uint8_t first, last;
    } ranges[] = {
        {0x01, 0x02}, {0x05, 0x07}, {0x0a, 0x0b}, {0x0d, 0x0d}, {0x10, 0x13},
        {0x1e, 0x1f}, {0x27, 0x28}, {0x2c, 0x2c}, {0x3a, 0x3c}, {0x3f, 0x3f},
        {0xa0, 0xbe}, {0xc6, 0xc9}, {0xce, 0xce}, {0xd0, 0xd0},
    };
    for (size_t i = 0; i < ARRAY_SIZE(ranges); i++) {
        if (nr >= ranges[i].first && nr <= ranges[i].last)
            return true;
    }
    return false;
}

static int64_t render_dispatch(guest_t *g,
                               render_dev_t *dev,
                               uint32_t nr,
                               render_arg_t *arg)
{
    switch (nr) {
    case DRM_NR_VERSION:
        return render_version(g, &arg->version);
    case DRM_NR_GET_CAP:
        return render_get_cap(&arg->cap);
    case DRM_NR_GEM_CLOSE:
        return render_gem_close(dev, &arg->gem_close);
    case DRM_NR_PRIME_HANDLE_TO_FD:
        return render_handle_to_fd(dev, &arg->prime);
    case DRM_NR_PRIME_FD_TO_HANDLE:
        return render_fd_to_handle(dev, &arg->prime);
    case DRM_NR_VIRTGPU_MAP:
        return render_map(dev, &arg->map);
    case DRM_NR_VIRTGPU_EXECBUFFER:
        return render_execbuffer(g, dev, &arg->exec);
    case DRM_NR_VIRTGPU_GETPARAM:
        return render_getparam(g, dev, &arg->param);
    case DRM_NR_VIRTGPU_RESOURCE_INFO:
        return render_resource_info(dev, &arg->info);
    case DRM_NR_VIRTGPU_GET_CAPS:
        return render_get_caps(g, dev, &arg->caps);
    case DRM_NR_VIRTGPU_CREATE_BLOB:
        return render_create_blob(g, dev, &arg->blob);
    case DRM_NR_VIRTGPU_CONTEXT_INIT:
        return render_context_init(g, dev, &arg->context);
    default:
        if (render_nr_forbidden(nr))
            return -LINUX_EACCES;

        /* drm_syncobj.c refuses every call on a driver without the feature. */
        if (nr >= DRM_NR_SYNCOBJ_CREATE && nr <= DRM_NR_SYNCOBJ_LAST)
            return -LINUX_EOPNOTSUPP;
        return -LINUX_EINVAL;
    }
}

/* The size of the argument the kernel knows for @nr, 0 for one it does not. */
static size_t render_arg_size(uint32_t nr)
{
    switch (nr) {
    case DRM_NR_VERSION:
        return sizeof(drm_version_t);
    case DRM_NR_GET_CAP:
        return sizeof(drm_get_cap_t);
    case DRM_NR_GEM_CLOSE:
        return sizeof(drm_gem_close_t);
    case DRM_NR_PRIME_HANDLE_TO_FD:
    case DRM_NR_PRIME_FD_TO_HANDLE:
        return sizeof(drm_prime_t);
    case DRM_NR_VIRTGPU_MAP:
        return sizeof(virtgpu_map_t);
    case DRM_NR_VIRTGPU_EXECBUFFER:
        return sizeof(virtgpu_execbuffer_t);
    case DRM_NR_VIRTGPU_GETPARAM:
        return sizeof(virtgpu_param_t);
    case DRM_NR_VIRTGPU_RESOURCE_INFO:
        return sizeof(virtgpu_info_t);
    case DRM_NR_VIRTGPU_GET_CAPS:
        return sizeof(virtgpu_caps_t);
    case DRM_NR_VIRTGPU_CREATE_BLOB:
        return sizeof(virtgpu_blob_t);
    case DRM_NR_VIRTGPU_CONTEXT_INIT:
        return sizeof(virtgpu_context_t);
    default:
        return 0;
    }
}

int64_t render_ioctl(guest_t *g, int fd, uint64_t request, uint64_t arg)
{
    uint32_t cmd = (uint32_t) request;
    uint32_t nr = cmd & 0xff, dir = cmd >> 30;
    if (((cmd >> 8) & 0xff) != DRM_IOCTL_BASE)
        return -LINUX_ENOTTY;

    render_dev_t *dev;
    int64_t ret = render_get(fd, &dev);
    if (ret < 0)
        return ret;

    /* drm_ioctl takes the argument's size from the guest's own request number,
     * so an older or newer layout of the struct works: what the guest did not
     * pass reads as zero, and it gets back no more than it passed. It copies
     * only in the directions that both that number and the kernel's own name:
     * both ways for every command here but GEM_CLOSE, which is a _IOW.
     */
    if (nr == DRM_NR_GEM_CLOSE)
        dir &= 1;
    render_arg_t data = {0};
    size_t size = (cmd >> 16) & 0x3fff;
    size_t known = render_arg_size(nr);
    if (size > known)
        size = known;
    ret = -LINUX_EFAULT;
    if (!size || !(dir & 1) || guest_read_small(g, arg, &data, size) == 0) {
        ret = render_dispatch(g, dev, nr, &data);

        /* The kernel copies the argument out after a failed call too. */
        if (size && (dir & 2) && guest_write_small(g, arg, &data, size) < 0)
            ret = -LINUX_EFAULT;
    }
    render_put(dev);
    return ret;
}

/* The name is a label for debugging and is not kept: the descriptor's link
 * stays without it.
 */
static int64_t render_dmabuf_set_name(guest_t *g, uint64_t name)
{
    char buf[DMA_BUF_NAME_LEN + 1]; /* guest_read_str looks at one byte less */
    if (guest_read_str(g, name, buf, sizeof(buf)) >= 0)
        return 0;
    return guest_read_small(g, name, buf, DMA_BUF_NAME_LEN) < 0 ? -LINUX_EFAULT
                                                                : -LINUX_EINVAL;
}

int64_t render_dmabuf_ioctl(guest_t *g, uint64_t request, uint64_t arg)
{
    uint32_t cmd = (uint32_t) request;
    if (cmd == DMA_BUF_SET_NAME_A || cmd == DMA_BUF_SET_NAME_B)
        return render_dmabuf_set_name(g, arg);

    /* IMPORT_SYNC_FILE and EXPORT_SYNC_FILE attach a fence to the buffer for
     * the next process that uses it. That process is on the host and cannot see
     * one, so the guest is told to wait by itself.
     */
    if (cmd != DMA_BUF_IOCTL_SYNC)
        return -LINUX_ENOTTY;
    uint64_t flags;
    if (guest_read_small(g, arg, &flags, sizeof(flags)) < 0)
        return -LINUX_EFAULT;

    /* Guest, renderer and GPU share coherent pages: no cache to maintain. */
    if ((flags & ~(uint64_t) DMA_BUF_SYNC_VALID_FLAGS) ||
        !(flags & DMA_BUF_SYNC_RW))
        return -LINUX_EINVAL;
    return 0;
}

/* The other file operations. */

/* Whether the file was opened without @mode, LINUX_O_RDONLY for reading or
 * LINUX_O_WRONLY for writing. The host descriptor behind it does not know.
 */
static bool render_entry_lacks_mode(const fd_entry_t *entry, int mode)
{
    int accmode = entry->linux_flags & LINUX_O_ACCMODE;
    return accmode != mode && accmode != LINUX_O_RDWR;
}

static bool render_lacks_mode(int fd, int mode)
{
    fd_entry_t snap;
    return fd_snapshot(fd, &snap) && render_entry_lacks_mode(&snap, mode);
}

/* drm_read looks for an event before it looks at the buffer, so neither its
 * address nor a length of 0 matters. No event ever comes.
 */
int64_t render_read(int fd)
{
    render_dev_t *dev;
    int64_t err = render_get(fd, &dev);
    if (err < 0)
        return err;
    render_put(dev);

    host_fd_ref_t ref;
    fd_entry_t snap;
    err = host_fd_ref_open_entry(fd, &ref, &snap);
    if (err < 0)
        return err;

    /* The caller chose this path from an earlier look at the number, which a
     * sibling can have closed and used for another file since.
     */
    if (snap.type != FD_RENDER ||
        render_entry_lacks_mode(&snap, LINUX_O_RDONLY))
        err = -LINUX_EBADF;
    else if (fd_block_state_of(&snap).guest_nonblock)
        err = -LINUX_EAGAIN;
    else
        err = io_wait_fd_or_interrupted(ref.fd, POLLIN);
    host_fd_ref_close(&ref);
    return err;
}

int64_t render_read_refused(int fd, int type)
{
    if (type == FD_RENDER && render_lacks_mode(fd, LINUX_O_RDONLY))
        return -LINUX_EBADF;
    return type == FD_DMABUF || type == FD_SYNC_FILE ? -LINUX_EINVAL : 0;
}

int64_t render_write_refused(int fd, int type)
{
    if (type == FD_SYNC_FILE)
        return -LINUX_EBADF; /* anon_inode_getfile(..., flags 0): read-only */
    if (type != FD_RENDER && type != FD_DMABUF)
        return 0;
    return render_lacks_mode(fd, LINUX_O_WRONLY) ? -LINUX_EBADF : -LINUX_EINVAL;
}

int64_t render_positional_refused(int type, int64_t offset)
{
    if (type != FD_RENDER && type != FD_DMABUF && type != FD_SYNC_FILE)
        return 0;
    if (offset < 0)
        return -LINUX_EINVAL;
    return type == FD_RENDER ? 0 : -LINUX_ESPIPE;
}

bool render_owns_type(int type)
{
    return type == FD_RENDER || type == FD_DMABUF || type == FD_SYNC_FILE;
}

int64_t render_splice_refused(int in_fd, int in_type, int out_fd, int out_type)
{
    bool in = render_owns_type(in_type), out = render_owns_type(out_type);
    if ((in && render_lacks_mode(in_fd, LINUX_O_RDONLY)) ||
        (out && render_lacks_mode(out_fd, LINUX_O_WRONLY)))
        return -LINUX_EBADF;
    return in || out ? -LINUX_EINVAL : 0;
}

int64_t render_fallocate_refused(int fd, int type)
{
    if (!render_owns_type(type))
        return 0;
    return render_lacks_mode(fd, LINUX_O_WRONLY) ? -LINUX_EBADF : -LINUX_ENODEV;
}

int64_t render_ftruncate_refused(int type)
{
    return render_owns_type(type) ? -LINUX_EINVAL : 0;
}

short render_poll_events(int type)
{
    switch (type) {
    case FD_RENDER: /* drm_poll */
        return POLLIN | POLLRDNORM;
    case FD_SYNC_FILE: /* sync_file_poll */
        return POLLIN;
    case FD_DMABUF: /* dma_buf_poll */
        return POLLIN | POLLOUT;
    default:
        return 0;
    }
}

uint32_t render_statfs_magic(int type)
{
    switch (type) {
    case FD_RENDER:
        return 0x01021994; /* TMPFS_MAGIC, what devtmpfs reports */
    case FD_DMABUF:
        return 0x444d4142; /* DMA_BUF_MAGIC */
    case FD_SYNC_FILE:
        return 0x09041934; /* ANON_INODE_FS_MAGIC */
    default:
        return 0;
    }
}

int64_t render_lseek_fd(int fd, int64_t offset, int whence)
{
    /* One look: another thread can put another file at this number. */
    fd_entry_t snap;
    if (!fd_snapshot(fd, &snap) ||
        (snap.type != FD_RENDER && snap.type != FD_DMABUF &&
         snap.type != FD_SYNC_FILE))
        return INT64_MIN;
    if (whence < 0 || whence > 4) /* Linux's SEEK_MAX, checked for any file */
        return -LINUX_EINVAL;
    if (snap.type == FD_SYNC_FILE)
        return -LINUX_ESPIPE;
    if (snap.type == FD_RENDER)
        return 0; /* noop_llseek */

    /* dma_buf_llseek: only the two ends, to learn the size. */
    if (offset != 0 || (whence != SEEK_SET && whence != SEEK_END))
        return -LINUX_EINVAL;
    return whence == SEEK_SET ? 0 : (int64_t) snap.dmabuf_size;
}

#define RENDER_DIR_INO 1
#define RENDER_NODE_INO 2

/* A /dev/dri name, which root owns, as it owns the node's names in /sys. */
static void render_fill_stat(struct stat *st, mode_t mode, ino_t ino)
{
    memset(st, 0, sizeof(*st));
    st->st_mode = mode;
    st->st_nlink = 1;
    st->st_dev = RENDER_SYNTH_DEV;
    st->st_ino = ino;
    st->st_uid = 0;
    st->st_gid = 0;
    st->st_blksize = 4096;
}

bool render_fstat(const fd_entry_t *snap, struct stat *st)
{
    int type = render_fd_type(snap);
    if (type == FD_RENDER)
        return render_intercept_stat(RENDER_DEV_NODE, st) == 0;
    if (type != FD_DMABUF && type != FD_SYNC_FILE)
        return false;

    /* The inode is the description: every export of a blob shares one. */
    render_fill_stat(st, 0600, (ino_t) snap->ofd_id);
    st->st_dev = RENDER_ANON_DEV;
    st->st_uid = proc_get_uid();
    st->st_gid = proc_get_gid();
    st->st_size = (off_t) snap->dmabuf_size;
    return true;
}

const char *render_fd_link(int type)
{
    switch (type) {
    case FD_RENDER:
        return RENDER_DEV_NODE;
    case FD_DMABUF:
        return "/dmabuf:";
    case FD_SYNC_FILE:
        return "anon_inode:sync_file";
    default:
        return NULL;
    }
}

/* The blob of @dev that starts at @start in the node and has @length bytes.
 * Caller holds render_lock.
 */
static render_blob_t *render_find_place(render_dev_t *dev,
                                        uint64_t start,
                                        uint64_t length)
{
    render_blob_t *blob = dev->blobs;
    while (blob && blob->map_offset != start)
        blob = blob->next;
    return blob && length <= blob->size ? blob : NULL;
}

int64_t render_mmap_backing(uint64_t ofd_id, uint64_t length, int64_t offset)
{
    /* drm_gem_mmap looks up the exact start and an object that spans the
     * length, then asks whether this open holds a handle to it.
     */
    uint64_t start = (uint64_t) offset;
    pthread_mutex_lock(&render_lock);
    render_dev_t *dev = render_find_dev(ofd_id);
    render_blob_t *blob = dev ? render_find_place(dev, start, length) : NULL;
    int64_t ret = -LINUX_EINVAL;
    if (!dev) {
        ret = -LINUX_ENODEV; /* the parent's open; see render_get */
    } else if (blob && blob->handle) {
        if (blob->mappable) {
            ret = dup(blob->shm_fd);
            if (ret < 0)
                ret = linux_errno();
        }
    } else {
        for (dev = render_devs; dev && !blob; dev = dev->next)
            blob = render_find_place(dev, start, length);
        if (blob)
            ret = -LINUX_EACCES;
    }
    pthread_mutex_unlock(&render_lock);
    if (ret >= 0)
        fd_set_cloexec((int) ret);
    return ret;
}

/* The /dev/dri names. */

typedef enum {
    RENDER_PATH_NONE,
    RENDER_PATH_DIR,
    RENDER_PATH_NODE,
    RENDER_PATH_BELOW_NODE,
    RENDER_PATH_ABSENT,
} render_path_t;

static render_path_t render_classify(const char *path)
{
    const size_t dir_len = sizeof(RENDER_DEV_DIR) - 1;
    const size_t node_len = sizeof(RENDER_DEV_NODE) - 1;
    if (!render_available() ||
        !path_prefix_match(path, RENDER_DEV_DIR, dir_len))
        return RENDER_PATH_NONE;
    if (path[dir_len + strspn(path + dir_len, "/")] == '\0')
        return RENDER_PATH_DIR;
    if (!path_prefix_match(path, RENDER_DEV_NODE, node_len))
        return RENDER_PATH_ABSENT;
    return path[node_len] ? RENDER_PATH_BELOW_NODE : RENDER_PATH_NODE;
}

bool render_dirent_is_node(const char *dir, const char *name)
{
    return render_classify(dir) == RENDER_PATH_DIR &&
           !strcmp(name, "renderD128");
}

int render_intercept_open(const char *path, int linux_flags)
{
    render_path_t kind = render_classify(path);

    switch (kind) {
    case RENDER_PATH_NONE:
        return PROC_NOT_INTERCEPTED;
    case RENDER_PATH_ABSENT:
        errno = ENOENT;
        return -1;
    case RENDER_PATH_BELOW_NODE:
        errno = ENOTDIR;
        return -1;
    case RENDER_PATH_DIR:
    case RENDER_PATH_NODE:
        break;
    }

    /* getdents reads a real directory, so /dev/dri is a scratch one that holds
     * the node's name. An O_PATH open of the node is a descriptor on that name;
     * its stat comes from render_intercept_stat.
     */
    char node[80];
    bool created = false;
    pthread_mutex_lock(&render_dir_lock);
    if (!render_dir[0]) {
        char fresh[sizeof(render_dir)] = "/tmp/elfuse-dri-XXXXXX";
        if (!mkdtemp(fresh)) {
            pthread_mutex_unlock(&render_dir_lock);
            return -1;
        }
        snprintf(node, sizeof(node), "%s/renderD128", fresh);
        int fd = open(node, O_WRONLY | O_CREAT | O_CLOEXEC, 0444);
        if (fd < 0) {
            int saved = errno;
            rmdir(fresh);
            pthread_mutex_unlock(&render_dir_lock);
            errno = saved;
            return -1;
        }
        close(fd);
        created = true;
        str_copy_trunc(render_dir, fresh, sizeof(render_dir));
    }
    snprintf(node, sizeof(node), "%s/renderD128", render_dir);
    pthread_mutex_unlock(&render_dir_lock);
    if (created)
        proc_scratch_register(render_dir);
    return kind == RENDER_PATH_DIR ? proc_open_dir_fd(render_dir, linux_flags)
                                   : open(node, O_RDONLY | O_CLOEXEC);
}

int render_intercept_stat(const char *path, struct stat *st)
{
    switch (render_classify(path)) {
    case RENDER_PATH_NONE:
        return PROC_NOT_INTERCEPTED;
    case RENDER_PATH_ABSENT:
        errno = ENOENT;
        return -1;
    case RENDER_PATH_BELOW_NODE:
        errno = ENOTDIR;
        return -1;
    case RENDER_PATH_DIR:
        render_fill_stat(st, S_IFDIR | 0755, RENDER_DIR_INO);
        st->st_nlink = 2;
        return 0;
    case RENDER_PATH_NODE:
        break;
    }

    /* 0666, the default of udev's rule for render nodes. */
    render_fill_stat(st, S_IFCHR | 0666, RENDER_NODE_INO);

    /* macOS dev_t: major << 24 | minor, composed unsigned because the major
     * reaches the sign bit. translate_stat converts it.
     */
    st->st_rdev = (dev_t) (((uint32_t) RENDER_MAJOR << 24) | RENDER_MINOR);
    return 0;
}
