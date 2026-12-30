/*
 * ALSA sound card (/dev/snd) over the host's sound output
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A PCM keeps the guest's frames in a ring. The host's output thread takes them
 * out at the sample rate, which is what moves hw_ptr; a guest write moves
 * appl_ptr. tests/test-sound.c holds the answers that were checked against
 * Linux 6.18 with a virtio sound card.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <os/lock.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "utils.h"

#include "debug/log.h"
#include "runtime/procemu-internal.h"
#include "runtime/procemu.h"
#include "runtime/sound-output.h"
#include "runtime/thread.h"
#include "syscall/internal.h"
#include "syscall/io.h"
#include "syscall/path.h"
#include "syscall/proc.h"
#include "syscall/sound.h"
#include "syscall/synth-dev.h"

/* include/uapi/asm-generic/ioctl.h. */
#define SND_IO(type, nr) ((uint32_t) (type) << 8 | (nr))
#define SND_IOW(type, nr, size) \
    (1u << 30 | (uint32_t) (size) << 16 | SND_IO(type, nr))
#define SND_IOR(type, nr, size) \
    (2u << 30 | (uint32_t) (size) << 16 | SND_IO(type, nr))
#define SND_IOWR(type, nr, size) \
    (3u << 30 | (uint32_t) (size) << 16 | SND_IO(type, nr))

/* include/uapi/sound/asound.h, 64-bit layout. */
typedef struct {
    int32_t card, pad;
    char id[16], driver[16], name[32], longname[80], reserved[16];
    char mixername[80], components[128];
} snd_card_info_t;

typedef struct {
    uint32_t offset, space, used, count;
    uint64_t pids;
    uint8_t reserved[56];
} snd_elem_list_t;

typedef struct {
    uint32_t device, subdevice;
    int32_t stream, card;
    char id[64], name[80], subname[32];
    int32_t dev_class, dev_subclass;
    uint32_t subdevices_count, subdevices_avail;
    uint8_t reserved[80];
} snd_pcm_info_t;

typedef struct {
    uint32_t bits[8];
} snd_mask_t;

#define IVAL_OPENMIN 1u
#define IVAL_OPENMAX 2u
#define IVAL_INTEGER 4u
#define IVAL_EMPTY 8u

typedef struct {
    uint32_t min, max, flags;
} snd_interval_t;

enum { MASK_ACCESS, MASK_FORMAT, MASK_SUBFORMAT, NUM_MASKS };
enum {
    SAMPLE_BITS,
    FRAME_BITS,
    CHANNELS,
    RATE,
    PERIOD_TIME,
    PERIOD_SIZE,
    PERIOD_BYTES,
    PERIODS,
    BUFFER_TIME,
    BUFFER_SIZE,
    BUFFER_BYTES,
    TICK_TIME,
    NUM_INTERVALS,
};
#define FIRST_INTERVAL 8 /* the parameter number of SAMPLE_BITS */

typedef struct {
    uint32_t flags;
    snd_mask_t masks[NUM_MASKS], mres[5];
    snd_interval_t intervals[NUM_INTERVALS], ires[9];
    uint32_t rmask, cmask, info, msbits, rate_num, rate_den;
    uint64_t fifo_size;
    uint8_t sync[16], reserved[48];
} snd_hw_params_t;

typedef struct {
    int32_t tstamp_mode;
    uint32_t period_step, sleep_min, pad;
    uint64_t avail_min, xfer_align, start_threshold, stop_threshold;
    uint64_t silence_threshold, silence_size, boundary;
    uint32_t proto, tstamp_type;
    uint8_t reserved[56];
} snd_sw_params_t;

typedef struct {
    int64_t sec, nsec;
} snd_time_t;

typedef struct {
    int32_t state, pad;
    snd_time_t trigger_tstamp, tstamp;
    uint64_t appl_ptr, hw_ptr;
    int64_t delay;
    uint64_t avail, avail_max, overrange;
    int32_t suspended_state;
    uint32_t audio_tstamp_data;
    snd_time_t audio_tstamp, driver_tstamp;
    uint32_t audio_tstamp_accuracy;
    uint8_t reserved[20];
} snd_status_t;

typedef struct {
    uint32_t flags, pad;
    union {
        struct {
            int32_t state, pad;
            uint64_t hw_ptr;
            snd_time_t tstamp;
            int32_t suspended_state, pad2;
            snd_time_t audio_tstamp;
        } status;
        uint8_t reserved_status[64];
    };
    union {
        struct {
            uint64_t appl_ptr, avail_min;
        } control;
        uint8_t reserved_control[64];
    };
} snd_sync_ptr_t;

typedef struct {
    uint32_t channel, pad;
    int64_t offset;
    uint32_t first, step;
} snd_channel_info_t;

typedef struct {
    int64_t result;
    uint64_t buf, frames;
} snd_xferi_t;

_Static_assert(sizeof(snd_card_info_t) == 376, "snd_ctl_card_info");
_Static_assert(sizeof(snd_elem_list_t) == 80, "snd_ctl_elem_list");
_Static_assert(sizeof(snd_pcm_info_t) == 288, "snd_pcm_info");
_Static_assert(sizeof(snd_hw_params_t) == 608, "snd_pcm_hw_params");
_Static_assert(sizeof(snd_sw_params_t) == 136, "snd_pcm_sw_params");
_Static_assert(sizeof(snd_status_t) == 152, "snd_pcm_status");
_Static_assert(sizeof(snd_sync_ptr_t) == 136, "snd_pcm_sync_ptr");
_Static_assert(sizeof(snd_channel_info_t) == 24, "snd_pcm_channel_info");

#define CTL_PVERSION SND_IOR('U', 0x00, 4)
#define CTL_CARD_INFO SND_IOR('U', 0x01, sizeof(snd_card_info_t))
#define CTL_ELEM_LIST SND_IOWR('U', 0x10, sizeof(snd_elem_list_t))
#define CTL_ELEM_INFO SND_IOWR('U', 0x11, 272)
#define CTL_ELEM_READ SND_IOWR('U', 0x12, 1224)
#define CTL_ELEM_WRITE SND_IOWR('U', 0x13, 1224)
#define CTL_ELEM_LOCK SND_IOW('U', 0x14, 64)
#define CTL_ELEM_UNLOCK SND_IOW('U', 0x15, 64)
#define CTL_SUBSCRIBE_EVENTS SND_IOWR('U', 0x16, 4)
#define CTL_ELEM_REMOVE SND_IOWR('U', 0x19, 64)
#define CTL_TLV_READ SND_IOWR('U', 0x1a, 8)
#define CTL_TLV_WRITE SND_IOWR('U', 0x1b, 8)
#define CTL_TLV_COMMAND SND_IOWR('U', 0x1c, 8)
#define CTL_PCM_NEXT_DEVICE SND_IOR('U', 0x30, 4)
#define CTL_PCM_INFO SND_IOWR('U', 0x31, sizeof(snd_pcm_info_t))
#define CTL_PCM_PREFER_SUBDEVICE SND_IOW('U', 0x32, 4)
#define CTL_POWER SND_IOWR('U', 0xd0, 4)
#define CTL_POWER_STATE SND_IOR('U', 0xd1, 4)

#define PCM_PVERSION SND_IOR('A', 0x00, 4)
#define PCM_INFO SND_IOR('A', 0x01, sizeof(snd_pcm_info_t))
#define PCM_TSTAMP SND_IOW('A', 0x02, 4)
#define PCM_TTSTAMP SND_IOW('A', 0x03, 4)
#define PCM_USER_PVERSION SND_IOW('A', 0x04, 4)
#define PCM_HW_REFINE SND_IOWR('A', 0x10, sizeof(snd_hw_params_t))
#define PCM_HW_PARAMS SND_IOWR('A', 0x11, sizeof(snd_hw_params_t))
#define PCM_HW_FREE SND_IO('A', 0x12)
#define PCM_SW_PARAMS SND_IOWR('A', 0x13, sizeof(snd_sw_params_t))
#define PCM_STATUS SND_IOR('A', 0x20, sizeof(snd_status_t))
#define PCM_DELAY SND_IOR('A', 0x21, 8)
#define PCM_HWSYNC SND_IO('A', 0x22)
#define PCM_SYNC_PTR SND_IOWR('A', 0x23, sizeof(snd_sync_ptr_t))
#define PCM_STATUS_EXT SND_IOWR('A', 0x24, sizeof(snd_status_t))
#define PCM_CHANNEL_INFO SND_IOR('A', 0x32, sizeof(snd_channel_info_t))
#define PCM_PREPARE SND_IO('A', 0x40)
#define PCM_RESET SND_IO('A', 0x41)
#define PCM_START SND_IO('A', 0x42)
#define PCM_DROP SND_IO('A', 0x43)
#define PCM_DRAIN SND_IO('A', 0x44)
#define PCM_PAUSE SND_IOW('A', 0x45, 4)
#define PCM_REWIND SND_IOW('A', 0x46, 8)
#define PCM_RESUME SND_IO('A', 0x47)
#define PCM_XRUN SND_IO('A', 0x48)
#define PCM_FORWARD SND_IOW('A', 0x49, 8)
#define PCM_WRITEI SND_IOW('A', 0x50, sizeof(snd_xferi_t))
#define PCM_READI SND_IOR('A', 0x51, sizeof(snd_xferi_t))
#define PCM_WRITEN SND_IOW('A', 0x52, sizeof(snd_xferi_t))
#define PCM_READN SND_IOR('A', 0x53, sizeof(snd_xferi_t))
#define PCM_LINK SND_IOW('A', 0x60, 4)
#define PCM_UNLINK SND_IO('A', 0x61)

#define CTL_EVENT_BYTES 72 /* struct snd_ctl_event */

#define SND_CTL_VERSION 0x020009
#define SND_PCM_VERSION 0x020012

#define ACCESS_RW_INTERLEAVED 3
#define FORMAT_S16_LE 2
#define FORMAT_S32_LE 10
#define FORMAT_FLOAT_LE 14

/* INTERLEAVED | BATCH | BLOCK_TRANSFER | PAUSE | NO_REWINDS */
#define SOUND_INFO (0x100u | 0x10u | 0x10000u | 0x80000u | 0x20000000u)

#define SYNC_HWSYNC 1u
#define SYNC_APPL 2u
#define SYNC_AVAIL_MIN 4u

#define MMAP_OFFSET_STATUS 0x82000000
#define MMAP_OFFSET_STATUS_OLD 0x80000000
#define MMAP_OFFSET_CONTROL 0x83000000
#define MMAP_OFFSET_CONTROL_OLD 0x81000000

enum {
    STATE_OPEN,
    STATE_SETUP,
    STATE_PREPARED,
    STATE_RUNNING,
    STATE_XRUN,
    STATE_DRAINING,
    STATE_PAUSED,
};

#define SOUND_MAJOR 116
#define SOUND_CONTROL_MINOR 0
#define SOUND_PCM_MINOR 16

/* Streams that can be open at once in one process. The host mixes them. */
#define SOUND_SUBDEVICES 8

/* The times a stream turned from silence to sound, on one side of the ring. For
 * ELFUSE_SOUND_LOG only.
 */
#define SOUND_LOG_MAX 1024
typedef struct {
    uint64_t quiet;
    uint32_t count;
    int64_t ns[SOUND_LOG_MAX];
} sound_onsets_t;

typedef struct sound_file {
    struct sound_file *next;
    uint64_t ofd_id;
    int refs; /* the list's, plus one for each call in flight; sound_lock */
    bool is_pcm;
    int subdevice;

    /* Control node only: the stream that opens by the thread @opener get, or
     * -1. Under sound_lock.
     */
    int preferred;
    int64_t opener;
    _Atomic int subscribed;

    _Atomic bool want_edge; /* PCM only: see pos_edge */

    /* The guest's descriptor is one end of a socketpair with room for one byte.
     * It polls writable while the byte is absent, which is how poll, select and
     * epoll see a PCM that takes frames. A byte the other way makes it
     * readable, which stands for POLLERR. The control node's holds the byte for
     * good, because it is never writable and no event ever comes.
     */
    int peer_fd;
    int wait_fd; /* the guest's end again, for a blocked call */

    /* Setup, the ring's contents and every move of appl_ptr. Held while guest
     * frames are copied in, never while a call waits.
     */
    pthread_mutex_t lock;
    sound_output_t *output;
    uint8_t *ring;
    sound_onsets_t *written, *rendered; /* NULL without ELFUSE_SOUND_LOG */

    /* Everything below. Taken by the output's real-time thread, so a holder
     * does no more than arithmetic, one ring copy and a few reads and writes of
     * one byte.
     */
    os_unfair_lock pos;
    int state;
    bool marked;   /* the byte that says "full" is in the socketpair */
    bool failed;   /* and so is the one that says POLLERR */
    bool nonblock; /* O_NONBLOCK at open, or at the last PREPARE */
    uint32_t drains;
    uint32_t rate, channels, frame_bytes;
    uint64_t buffer, period, boundary;
    uint64_t appl_ptr, hw_ptr, avail_max;
    uint64_t wake_at; /* the room a blocked write waits for, else 0 */
    snd_sw_params_t sw;
    int64_t hw_ns, trigger_ns;
} sound_file_t;

/* The list of opens. Taken under fd_lock; pos and lock are never held with it.
 */
static pthread_mutex_t sound_lock = PTHREAD_MUTEX_INITIALIZER;
static sound_file_t *sound_files;
static int sound_publishing;

/* The scratch directory behind /dev/snd. */
static pthread_mutex_t sound_dir_lock = PTHREAD_MUTEX_INITIALIZER;
static char sound_dir[64];

static const char *sound_log_path;

static int64_t now_ns(clockid_t clock)
{
    struct timespec ts;
    clock_gettime(clock, &ts);
    return (int64_t) ts.tv_sec * 1000000000 + ts.tv_nsec;
}

/* The latency log. */

static bool frame_is_quiet(const uint8_t *frame, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) {
        if (frame[i])
            return false;
    }
    return true;
}

/* Record @ns when @frames holds the first sound after 0.1 s of silence. */
static void onsets_scan(sound_onsets_t *log,
                        const uint8_t *data,
                        uint64_t frames,
                        uint32_t frame_bytes,
                        uint32_t rate,
                        int64_t ns)
{
    if (!log)
        return;
    for (uint64_t i = 0; i < frames; i++) {
        if (frame_is_quiet(data + i * frame_bytes, frame_bytes)) {
            log->quiet++;
            continue;
        }
        if (log->quiet >= rate / 10 && log->count < SOUND_LOG_MAX)
            log->ns[log->count++] = ns;
        log->quiet = 0;
    }
}

static void onsets_save(const sound_file_t *f)
{
    if (!f->written || !f->rendered || f->written->count == 0)
        return;
    FILE *out = fopen(sound_log_path, "w");
    if (!out) {
        log_warn("sound: cannot write %s: %s", sound_log_path, strerror(errno));
        return;
    }
    fputs("onset,host_write_ns,host_render_ns\n", out);
    for (uint32_t i = 0; i < f->written->count; i++)
        fprintf(out, "%u,%lld,%lld\n", i + 1, (long long) f->written->ns[i],
                i < f->rendered->count ? (long long) f->rendered->ns[i] : -1ll);
    fclose(out);
}

/* The stream's position. The caller holds pos for all of these. */

static uint64_t pos_add(const sound_file_t *f, uint64_t ptr, uint64_t n)
{
    ptr += n;
    return ptr >= f->boundary ? ptr - f->boundary : ptr;
}

/* Frames the guest can write. More than the buffer once a stream without a stop
 * threshold has played past the end of the guest's data.
 */
static uint64_t pos_avail(const sound_file_t *f)
{
    int64_t avail = (int64_t) (f->hw_ptr + f->buffer - f->appl_ptr);
    if (avail < 0)
        avail += (int64_t) f->boundary;
    else if ((uint64_t) avail >= f->boundary)
        avail -= (int64_t) f->boundary;
    return (uint64_t) avail;
}

static int64_t pos_queued(const sound_file_t *f)
{
    return (int64_t) f->buffer - (int64_t) pos_avail(f);
}

/* Bring the bytes in the socketpair in line with what poll owes the guest. The
 * error goes first: a stream that has one is writable too, and a waiter must
 * not see that alone. The output's real-time thread comes here, so nothing may
 * block: marked and failed keep it to one byte each way, and both ends have
 * O_NONBLOCK. macOS ignores MSG_DONTWAIT in a send to a full socket without it.
 */
static void pos_settle(sound_file_t *f)
{
    bool ready = true;
    bool failed = f->state == STATE_OPEN || f->state == STATE_SETUP ||
                  f->state == STATE_XRUN;
    char byte = 0;
    if (failed && !f->failed)
        f->failed = write(f->peer_fd, &byte, 1) == 1;
    else if (!failed && f->failed)
        f->failed = recv(f->wait_fd, &byte, 1, MSG_DONTWAIT) != 1;
    if (f->state == STATE_DRAINING)
        ready = false;
    else if (f->state == STATE_PREPARED || f->state == STATE_RUNNING ||
             f->state == STATE_PAUSED)
        ready = pos_avail(f) >= (f->wake_at ? f->wake_at : f->sw.avail_min);
    if (ready && f->marked)
        f->marked = read(f->peer_fd, &byte, 1) != 1;
    else if (!ready && !f->marked)
        f->marked = send(f->wait_fd, &byte, 1, MSG_DONTWAIT) == 1;
}

/* Give an edge-triggered epoll a new edge while the buffer has room. Linux
 * wakes the waiters for each period and each write, but kqueue reports only a
 * change, so fill the socketpair and empty it again. For that moment the stream
 * looks full, hence only for a stream that has such a waiter. One edge is
 * enough until the waiter has collected it.
 */
static void pos_edge(sound_file_t *f)
{
    char byte = 0;
    if (!f->marked && !f->failed &&
        atomic_exchange_explicit(&f->want_edge, false, memory_order_relaxed) &&
        send(f->wait_fd, &byte, 1, MSG_DONTWAIT) == 1)
        f->marked = read(f->peer_fd, &byte, 1) != 1;
}

static void pos_enter(sound_file_t *f, int state)
{
    f->drains += state == STATE_DRAINING;
    f->state = state;
    f->trigger_ns = now_ns(CLOCK_MONOTONIC);
}

/* Look at the free room again after a call changed it or its limit: Linux
 * raises avail_max then, and stops a stream with stop_threshold frames free,
 * started or not. The end of a drain is left to pcm_render.
 *
 * Returns 0, or -LINUX_EPIPE for a stream that it stopped.
 */
static int64_t pos_update(sound_file_t *f)
{
    uint64_t avail = pos_avail(f);
    if (avail > f->avail_max)
        f->avail_max = avail;
    if (f->state == STATE_DRAINING || avail < f->sw.stop_threshold)
        return 0;
    pos_enter(f, STATE_XRUN);
    pos_settle(f);
    return -LINUX_EPIPE;
}

/* The output's thread asks for @frames. */
static void pcm_render(void *ctx, void *dst, uint32_t frames)
{
    sound_file_t *f = ctx;
    int64_t ns = now_ns(CLOCK_MONOTONIC);
    uint64_t n = 0;

    os_unfair_lock_lock(&f->pos);
    const uint32_t frame_bytes = f->frame_bytes;
    if (f->state == STATE_RUNNING || f->state == STATE_DRAINING) {
        int64_t queued = pos_queued(f);
        if (queued > 0)
            n = (uint64_t) queued < frames ? (uint64_t) queued : frames;
        uint64_t at = f->hw_ptr % f->buffer;
        uint64_t first = n < f->buffer - at ? n : f->buffer - at;
        memcpy(dst, f->ring + at * frame_bytes, first * frame_bytes);
        memcpy((uint8_t *) dst + first * frame_bytes, f->ring,
               (n - first) * frame_bytes);

        uint64_t step = n;
        if (f->state == STATE_DRAINING) {
            /* Done one call late, when the host has taken the last frames. */
            if (queued <= 0)
                pos_enter(f, STATE_SETUP);
        } else if (n < frames && f->sw.stop_threshold > f->buffer &&
                   pos_avail(f) + frames < f->sw.stop_threshold) {
            step = frames;
        } else if (n < frames || (f->sw.stop_threshold < f->buffer &&
                                  pos_avail(f) + n >= f->sw.stop_threshold)) {
            pos_enter(f, STATE_XRUN);
        }
        uint64_t period = f->hw_ptr / f->period;
        f->hw_ptr = pos_add(f, f->hw_ptr, step);
        f->hw_ns = ns;
        if (pos_avail(f) > f->avail_max)
            f->avail_max = pos_avail(f);
        pos_settle(f);
        if (f->hw_ptr / f->period != period)
            pos_edge(f);
    }
    os_unfair_lock_unlock(&f->pos);

    memset((uint8_t *) dst + n * frame_bytes, 0, (frames - n) * frame_bytes);
    if (n > 0)
        onsets_scan(f->rendered, dst, n, frame_bytes, f->rate, ns);
}

/* The table of opens. */

static void pcm_release_hw(sound_file_t *f)
{
    sound_output_close(f->output);
    f->output = NULL;
    free(f->ring);
    f->ring = NULL;
}

static void sound_put(sound_file_t *f)
{
    pthread_mutex_lock(&sound_lock);
    bool last = --f->refs == 0;
    pthread_mutex_unlock(&sound_lock);
    if (!last)
        return;
    pcm_release_hw(f);
    onsets_save(f);
    free(f->written);
    free(f->rendered);
    if (f->peer_fd >= 0)
        close(f->peer_fd);
    if (f->wait_fd >= 0)
        close(f->wait_fd);
    pthread_mutex_destroy(&f->lock);
    free(f);
}

/* Caller holds sound_lock. */
static sound_file_t *sound_find(uint64_t ofd_id)
{
    sound_file_t *f = sound_files;
    while (f && f->ofd_id != ofd_id)
        f = f->next;
    return f;
}

/* The open that @fd names, with a reference for the caller to drop, and the
 * flags of the descriptor.
 */
static sound_file_t *sound_get(int fd, int *flags)
{
    sound_file_t *f = NULL;
    if (!RANGE_CHECK(fd, 0, FD_TABLE_SIZE))
        return NULL;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[fd].type == FD_SOUND) {
        pthread_mutex_lock(&sound_lock);
        f = sound_find(fd_table[fd].ofd_id);
        if (f)
            f->refs++;
        pthread_mutex_unlock(&sound_lock);
        if (flags)
            *flags = fd_table[fd].linux_flags;
    }
    pthread_mutex_unlock(&fd_lock);
    return f;
}

static int compare_ofd(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;
    return (x > y) - (x < y);
}

/* Retire every open no fd_table slot names any more. A close hook learns only
 * the number it closed, so the table is what tells whether that was the last
 * name. Both locks are held, so the table and the list are walked once each,
 * not one for each of the other.
 */
static void sound_sweep(void)
{
    static uint64_t named[FD_TABLE_SIZE]; /* sound_lock guards it */
    size_t count = 0;
    sound_file_t *dead = NULL;

    pthread_mutex_lock(&fd_lock);
    pthread_mutex_lock(&sound_lock);
    if (sound_publishing == 0 && sound_files) {
        for (int fd = 0; fd < FD_TABLE_SIZE; fd++) {
            if (fd_table[fd].type == FD_SOUND)
                named[count++] = fd_table[fd].ofd_id;
        }
        qsort(named, count, sizeof(named[0]), compare_ofd);
        for (sound_file_t **link = &sound_files; *link;) {
            sound_file_t *f = *link;
            if (bsearch(&f->ofd_id, named, count, sizeof(named[0]),
                        compare_ofd)) {
                link = &f->next;
                continue;
            }
            *link = f->next;
            f->next = dead;
            dead = f;
        }
    }
    pthread_mutex_unlock(&sound_lock);
    pthread_mutex_unlock(&fd_lock);

    while (dead) {
        sound_file_t *f = dead;
        dead = f->next;
        sound_put(f);
    }
}

static void sound_cleanup(int guest_fd)
{
    (void) guest_fd;
    sound_sweep();
}

bool sound_dup_begin(uint64_t ofd_id)
{
    pthread_mutex_lock(&sound_lock);
    bool live = sound_find(ofd_id) != NULL;
    if (live)
        sound_publishing++;
    pthread_mutex_unlock(&sound_lock);
    return live;
}

void sound_dup_end(void)
{
    pthread_mutex_lock(&sound_lock);
    sound_publishing--;
    pthread_mutex_unlock(&sound_lock);
    sound_sweep();
}

void sound_want_edge(uint64_t ofd_id)
{
    pthread_mutex_lock(&sound_lock);
    sound_file_t *f = sound_find(ofd_id);
    if (f && f->is_pcm)
        atomic_store_explicit(&f->want_edge, true, memory_order_relaxed);
    pthread_mutex_unlock(&sound_lock);
}

void sound_init(void)
{
    const char *path = getenv("ELFUSE_SOUND_LOG");
    sound_log_path = path && *path ? path : NULL;
    sound_output_init();
    fd_register_cleanup(FD_SOUND, sound_cleanup);
}

/* The host descriptor for the guest, with the file's own ends filled in, or -1
 * with errno set.
 */
static int sound_make_fds(sound_file_t *f)
{
    int ends[2], one = 1;
    char byte = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ends) < 0)
        return -1;
    f->peer_fd = ends[1];
    f->wait_fd = fcntl(ends[0], F_DUPFD_CLOEXEC, 0);
    if (f->wait_fd < 0 ||
        setsockopt(ends[0], SOL_SOCKET, SO_SNDBUF, &one, sizeof(one)) < 0 ||
        setsockopt(ends[1], SOL_SOCKET, SO_RCVBUF, &one, sizeof(one)) < 0 ||
        fd_set_cloexec(ends[0]) < 0 || fd_set_cloexec(ends[1]) < 0 ||
        fd_set_nonblock(ends[0]) < 0 || fd_set_nonblock(ends[1]) < 0 ||
        (!f->is_pcm && write(ends[0], &byte, 1) != 1)) {
        close_keep_errno(ends[0]);
        return -1;
    }
    return ends[0];
}

/* Caller holds sound_lock. The stream that an open by the thread @opener gets:
 * the one it asked for on a control node it opened, else the lowest free one.
 * -1 when that is taken or does not exist.
 */
static int sound_free_subdevice(int64_t opener)
{
    uint32_t used = 0;
    int want = -1;
    for (sound_file_t *f = sound_files; f; f = f->next) {
        if (f->is_pcm)
            used |= 1u << f->subdevice;
        else if (f->opener == opener && f->preferred != -1)
            want = f->preferred; /* the oldest open is last, and wins */
    }
    if (want == -1)
        want = __builtin_ctz(~used);
    return want >= 0 && want < SOUND_SUBDEVICES && !(used & 1u << want) ? want
                                                                        : -1;
}

static const struct {
    const char *name;
    int minor;
} sound_nodes[] = {
    {"controlC0", SOUND_CONTROL_MINOR},
    {"pcmC0D0p", SOUND_PCM_MINOR},
};

/* Take a free stream for @f and enter it in the list. Linux makes an open wait
 * for one unless it is nonblocking. Nothing signals a stream that was freed, so
 * the wait looks again every 10 ms.
 */
static int64_t sound_enlist(sound_file_t *f)
{
    for (;;) {
        pthread_mutex_lock(&sound_lock);
        f->subdevice = f->is_pcm ? sound_free_subdevice(f->opener) : 0;
        if (f->subdevice >= 0) {
            sound_publishing++;
            f->next = sound_files;
            sound_files = f;
        }
        pthread_mutex_unlock(&sound_lock);
        if (f->subdevice >= 0)
            return 0;
        if (f->nonblock)
            return -LINUX_EBUSY;
        int64_t err = io_wait_fd_timed_or_interrupted(-1, 0, 10);
        if (err < 0)
            return err;
    }
}

static int64_t sound_open(size_t node, int linux_flags)
{
    bool is_pcm = sound_nodes[node].minor == SOUND_PCM_MINOR;
    sound_file_t *f = calloc(1, sizeof(*f));
    if (!f)
        return -LINUX_ENOMEM;
    pthread_mutex_init(&f->lock, NULL);
    f->pos = OS_UNFAIR_LOCK_INIT;
    f->refs = 1;
    f->is_pcm = is_pcm;
    f->nonblock = linux_flags & LINUX_O_NONBLOCK;
    f->preferred = -1;
    f->opener = thread_tid(current_thread);
    f->peer_fd = f->wait_fd = -1;
    if (is_pcm && sound_log_path) {
        f->written = calloc(1, sizeof(*f->written));
        f->rendered = calloc(1, sizeof(*f->rendered));
    }
    int host_fd = sound_make_fds(f);
    if (host_fd < 0) {
        int64_t err = linux_errno();
        sound_put(f);
        return err;
    }
    if (is_pcm)
        pos_settle(f);

    f->ofd_id = fd_reserve_ofd_id();
    int64_t err = sound_enlist(f);
    if (err < 0) {
        close(host_fd);
        sound_put(f);
        return err;
    }

    fd_alias_spec_t spec = fd_alias_identity(
        f->ofd_id, linux_flags & (LINUX_O_ACCMODE | LINUX_O_NONBLOCK |
                                  LINUX_O_LARGEFILE | LINUX_O_CLOEXEC));
    int fd = fd_alloc_alias(&spec, FD_SOUND, host_fd, sound_cleanup);
    if (fd < 0) {
        close(host_fd);
    } else {
        /* The name that /proc/self/fd shows. */
        pthread_mutex_lock(&fd_lock);
        if (fd_table[fd].type == FD_SOUND && fd_table[fd].ofd_id == f->ofd_id)
            snprintf(fd_table[fd].proc_path, sizeof(fd_table[fd].proc_path),
                     SOUND_DEV_DIR "/%s", sound_nodes[node].name);
        pthread_mutex_unlock(&fd_lock);
    }
    sound_dup_end();
    return fd < 0 ? -LINUX_EMFILE : fd;
}

/* The parameter space. A parameter is a range, and three relations of the form
 * a * b = k * c tie the ranges together; refining narrows every range until
 * nothing changes.
 */

typedef struct {
    int a, b, c;
    uint32_t k;
} hw_relation_t;

static const hw_relation_t hw_relations[] = {
    {SAMPLE_BITS, CHANNELS, FRAME_BITS, 1},
    {PERIOD_SIZE, FRAME_BITS, PERIOD_BYTES, 8},
    {BUFFER_SIZE, FRAME_BITS, BUFFER_BYTES, 8},
    {PERIOD_SIZE, PERIODS, BUFFER_SIZE, 1},
    {PERIOD_TIME, RATE, PERIOD_SIZE, 1000000},
    {BUFFER_TIME, RATE, BUFFER_SIZE, 1000000},
};

/* What the device takes, except that hw_refine may ask for a longer buffer. */
static const snd_interval_t hw_limits[NUM_INTERVALS] = {
    [SAMPLE_BITS] = {16, 32, IVAL_INTEGER},
    [FRAME_BITS] = {16, 64, IVAL_INTEGER},
    [CHANNELS] = {1, 2, IVAL_INTEGER},
    [RATE] = {8000, 192000, 0},
    [PERIOD_TIME] = {1000, UINT32_MAX, 0},
    [PERIOD_SIZE] = {1, UINT32_MAX, IVAL_INTEGER},
    [PERIOD_BYTES] = {1, 262144, 0},
    [PERIODS] = {2, 1024, IVAL_INTEGER},
    [BUFFER_TIME] = {20000, UINT32_MAX, 0},
    [BUFFER_SIZE] = {1, UINT32_MAX, IVAL_INTEGER},
    [BUFFER_BYTES] = {1, 524288, IVAL_INTEGER},
    [TICK_TIME] = {0, UINT32_MAX, 0},
};

static bool ival_single(const snd_interval_t *i)
{
    return i->min == i->max;
}

/* Narrow @i to what @v allows too. False when nothing is left. */
static bool ival_refine(snd_interval_t *i, const snd_interval_t *v)
{
    if (v->min > i->min) {
        i->min = v->min;
        i->flags = (i->flags & ~IVAL_OPENMIN) | (v->flags & IVAL_OPENMIN);
    } else if (v->min == i->min) {
        i->flags |= v->flags & IVAL_OPENMIN;
    }
    if (v->max < i->max) {
        i->max = v->max;
        i->flags = (i->flags & ~IVAL_OPENMAX) | (v->flags & IVAL_OPENMAX);
    } else if (v->max == i->max) {
        i->flags |= v->flags & IVAL_OPENMAX;
    }
    i->flags |= v->flags & IVAL_INTEGER;
    if (i->flags & IVAL_INTEGER) {
        if ((i->flags & IVAL_OPENMIN) && i->min < UINT32_MAX)
            i->min++;
        if ((i->flags & IVAL_OPENMAX) && i->max > 0)
            i->max--;
        i->flags &= ~(IVAL_OPENMIN | IVAL_OPENMAX);
    }
    bool open = i->flags & (IVAL_OPENMIN | IVAL_OPENMAX);
    if (i->min > i->max || (i->min == i->max && open)) {
        i->flags |= IVAL_EMPTY;
        return false;
    }
    if (i->min == i->max)
        i->flags |= IVAL_INTEGER;
    return true;
}

/* The range of x * y / z. A quotient with a remainder lies strictly between two
 * whole numbers, which an open bound says.
 */
static snd_interval_t ival_ratio(const snd_interval_t *x,
                                 uint64_t y_min,
                                 uint64_t y_max,
                                 uint32_t y_flags,
                                 uint64_t z_min,
                                 uint64_t z_max,
                                 uint32_t z_flags)
{
    snd_interval_t r = {0, UINT32_MAX, 0};
    uint64_t open;
    if (z_max > 0) {
        uint64_t p = (uint64_t) x->min * y_min;
        open = (x->flags | y_flags) & IVAL_OPENMIN;
        open |= z_flags & IVAL_OPENMAX;
        r.min = p / z_max > UINT32_MAX ? UINT32_MAX : (uint32_t) (p / z_max);
        if (p % z_max || open)
            r.flags |= IVAL_OPENMIN;
    }
    if (z_min > 0) {
        uint64_t p = (uint64_t) x->max * y_max;
        open = (x->flags | y_flags) & IVAL_OPENMAX;
        open |= z_flags & IVAL_OPENMIN;
        uint64_t q = p / z_min + (p % z_min ? 1 : 0);
        if (q < UINT32_MAX) {
            r.max = (uint32_t) q;
            if (p % z_min || open)
                r.flags |= IVAL_OPENMAX;
        }
    }
    return r;
}

static bool hw_relate(snd_interval_t *v, const hw_relation_t *rel)
{
    snd_interval_t *a = &v[rel->a], *b = &v[rel->b], *c = &v[rel->c];
    uint32_t k = rel->k;
    snd_interval_t r = ival_ratio(a, b->min, b->max, b->flags, k, k, 0);
    if (!ival_refine(c, &r))
        return false;
    r = ival_ratio(c, k, k, 0, b->min, b->max, b->flags);
    if (!ival_refine(a, &r))
        return false;
    r = ival_ratio(c, k, k, 0, a->min, a->max, a->flags);
    return ival_refine(b, &r);
}

static uint32_t format_bits(int format)
{
    return format == FORMAT_S16_LE ? 16 : 32;
}

/* A mask and the sample size: keep the formats the size allows, and the range
 * the formats leave.
 */
static bool hw_relate_format(snd_hw_params_t *p)
{
    static const int formats[] = {FORMAT_S16_LE, FORMAT_S32_LE,
                                  FORMAT_FLOAT_LE};
    snd_interval_t *bits = &p->intervals[SAMPLE_BITS];
    snd_interval_t r = {UINT32_MAX, 0, IVAL_INTEGER};
    for (size_t i = 0; i < ARRAY_SIZE(formats); i++) {
        uint32_t bit = 1u << formats[i], size = format_bits(formats[i]);
        if (size < bits->min || size > bits->max)
            p->masks[MASK_FORMAT].bits[0] &= ~bit;
        if (!(p->masks[MASK_FORMAT].bits[0] & bit))
            continue;
        if (size < r.min)
            r.min = size;
        if (size > r.max)
            r.max = size;
    }
    return p->masks[MASK_FORMAT].bits[0] && ival_refine(bits, &r);
}

/* Narrow @p to what the device and the relations allow, and add what changed to
 * cmask. The host takes @slice_us of sound at a time, and a buffer holds two of
 * those, or it would run empty before the guest can refill it.
 */
static int64_t hw_refine(snd_hw_params_t *p, uint32_t slice_us)
{
    static const uint32_t mask_limits[NUM_MASKS] = {
        [MASK_ACCESS] = 1u << ACCESS_RW_INTERLEAVED,
        [MASK_FORMAT] =
            1u << FORMAT_S16_LE | 1u << FORMAT_S32_LE | 1u << FORMAT_FLOAT_LE,
        [MASK_SUBFORMAT] = 1u, /* STD */
    };
    const snd_interval_t slices = {slice_us * 2, UINT32_MAX, 0};
    const snd_hw_params_t asked = *p;
    snd_interval_t before[NUM_INTERVALS];

    p->info = 0;
    p->fifo_size = 0;
    if (p->rmask & (1u << (FIRST_INTERVAL + SAMPLE_BITS)))
        p->msbits = 0;
    if (p->rmask & (1u << (FIRST_INTERVAL + RATE)))
        p->rate_num = p->rate_den = 0;

    for (int i = 0; i < NUM_MASKS; i++) {
        p->masks[i].bits[0] &= mask_limits[i];
        memset(&p->masks[i].bits[1], 0, sizeof(p->masks[i].bits) - 4);
        if (!p->masks[i].bits[0])
            return -LINUX_EINVAL;
    }
    for (int i = 0; i < NUM_INTERVALS; i++) {
        if ((p->intervals[i].flags & IVAL_EMPTY) ||
            !ival_refine(&p->intervals[i], &hw_limits[i]))
            return -LINUX_EINVAL;
    }
    if (!ival_refine(&p->intervals[BUFFER_TIME], &slices))
        return -LINUX_EINVAL;

    /* Every round narrows a range by at least one step or ends the loop. The
     * kernel has no other bound either. What programs ask for takes a few
     * rounds; the worst ranges found by search took 230,000, about 60 ms.
     */
    do {
        memcpy(before, p->intervals, sizeof(before));
        if (!hw_relate_format(p))
            return -LINUX_EINVAL;
        for (size_t i = 0; i < ARRAY_SIZE(hw_relations); i++) {
            if (!hw_relate(p->intervals, &hw_relations[i]))
                return -LINUX_EINVAL;
        }
    } while (memcmp(before, p->intervals, sizeof(before)));

    for (int i = 0; i < NUM_MASKS; i++) {
        if (memcmp(&asked.masks[i], &p->masks[i], sizeof(snd_mask_t)))
            p->cmask |= 1u << i;
    }
    for (int i = 0; i < NUM_INTERVALS; i++) {
        if (memcmp(&asked.intervals[i], &p->intervals[i],
                   sizeof(snd_interval_t)))
            p->cmask |= 1u << (FIRST_INTERVAL + i);
    }
    p->rmask = 0;
    p->info = SOUND_INFO;
    if (!p->msbits && ival_single(&p->intervals[SAMPLE_BITS]))
        p->msbits = p->intervals[SAMPLE_BITS].min;
    if (!p->rate_den && ival_single(&p->intervals[RATE])) {
        p->rate_num = p->intervals[RATE].min;
        p->rate_den = 1;
    }
    return 0;
}

/* Fix interval @var at one end of its range. Next to an open end that leaves
 * the unit range beside it, which still names one frame count. @p has been
 * refined with the host's slice before.
 */
static int64_t hw_choose(snd_hw_params_t *p, int var, bool highest)
{
    snd_interval_t *i = &p->intervals[var];
    if (highest) {
        uint32_t min = i->max - (i->flags & IVAL_OPENMAX ? 1 : 0);
        if (min > i->min)
            i->flags &= ~IVAL_OPENMIN;
        i->min = min;
    } else {
        uint32_t max = i->min + (i->flags & IVAL_OPENMIN ? 1 : 0);
        if (max < i->max)
            i->flags &= ~IVAL_OPENMAX;
        i->max = max;
    }
    return hw_refine(p, 0);
}

/* Leave one configuration, by Linux's rule: the first of each mask, the fewest
 * channels, the lowest rate, the shortest period, the largest buffer.
 */
static int64_t hw_choose_all(snd_hw_params_t *p)
{
    static const struct {
        int var;
        bool highest;
    } order[] = {
        {CHANNELS, false},   {RATE, false},      {PERIOD_TIME, false},
        {BUFFER_SIZE, true}, {TICK_TIME, false},
    };
    for (int i = 0; i < NUM_MASKS; i++) {
        uint32_t bits = p->masks[i].bits[0];
        p->masks[i].bits[0] = bits & -bits;
    }
    int64_t err = 0;
    for (size_t i = 0; err == 0 && i < ARRAY_SIZE(order); i++)
        err = hw_choose(p, order[i].var, order[i].highest);
    return err;
}

/* The PCM calls. Each takes the locks it needs. */

static int64_t pcm_hw_free(sound_file_t *f)
{
    pthread_mutex_lock(&f->lock);
    os_unfair_lock_lock(&f->pos);
    bool ok = f->state == STATE_SETUP || f->state == STATE_PREPARED;
    if (ok) {
        pos_enter(f, STATE_OPEN);
        pos_settle(f);
    }
    os_unfair_lock_unlock(&f->pos);
    if (ok)
        pcm_release_hw(f);
    pthread_mutex_unlock(&f->lock);
    return ok ? 0 : -LINUX_EBADFD;
}

static int64_t pcm_hw_params(sound_file_t *f, snd_hw_params_t *p)
{
    pthread_mutex_lock(&f->lock);
    os_unfair_lock_lock(&f->pos);
    int state = f->state;
    os_unfair_lock_unlock(&f->pos);
    int64_t err = 0;
    if (state != STATE_OPEN && state != STATE_SETUP &&
        state != STATE_PREPARED) {
        err = -LINUX_EBADFD;
        goto out;
    }
    p->rmask = UINT32_MAX;
    p->cmask = 0;
    err = hw_refine(p, sound_output_slice_us());
    if (err == 0)
        err = hw_choose_all(p);

    /* The render function reads the ring and the sizes, so the old output goes
     * before any of them changes. A refused setup loses it too.
     */
    os_unfair_lock_lock(&f->pos);
    pos_enter(f, STATE_OPEN);
    pos_settle(f);
    os_unfair_lock_unlock(&f->pos);
    pcm_release_hw(f);
    if (err < 0)
        goto out;

    const snd_interval_t *v = p->intervals;
    sound_format_t format = {
        .rate = v[RATE].min,
        .channels = v[CHANNELS].min,
        .bits = v[SAMPLE_BITS].min,
        .is_float = p->masks[MASK_FORMAT].bits[0] == 1u << FORMAT_FLOAT_LE,
    };
    f->ring = calloc(v[BUFFER_SIZE].min, v[FRAME_BITS].min / 8);
    if (!f->ring) {
        err = -LINUX_ENOMEM;
        goto out;
    }
    f->output = sound_output_open(&format, pcm_render, f);
    if (!f->output) {
        pcm_release_hw(f);
        err = -LINUX_EIO;
        goto out;
    }

    os_unfair_lock_lock(&f->pos);
    f->rate = format.rate;
    f->channels = format.channels;
    f->frame_bytes = v[FRAME_BITS].min / 8;
    f->buffer = v[BUFFER_SIZE].min;
    f->period = v[PERIOD_SIZE].min;
    f->boundary = f->buffer;
    while (f->boundary * 2 <= INT64_MAX - f->buffer)
        f->boundary *= 2;
    f->sw = (snd_sw_params_t) {
        .period_step = 1,
        .avail_min = f->period,
        .start_threshold = 1,
        .stop_threshold = f->buffer,
        .boundary = f->boundary,
        .tstamp_type = f->sw.tstamp_type,
    };
    f->appl_ptr = f->hw_ptr = f->avail_max = 0;
    pos_enter(f, STATE_SETUP);
    pos_settle(f);
    os_unfair_lock_unlock(&f->pos);

out:
    pthread_mutex_unlock(&f->lock);
    return err;
}

static int64_t pcm_sw_params(sound_file_t *f, snd_sw_params_t *sw)
{
    int64_t err = 0;
    os_unfair_lock_lock(&f->pos);
    if (f->state == STATE_OPEN)
        err = -LINUX_EBADFD;
    else if (sw->tstamp_mode < 0 || sw->tstamp_mode > 1 ||
             (sw->proto >= 0x02000c && sw->tstamp_type > 2) ||
             sw->avail_min == 0 ||
             (sw->silence_size >= f->boundary
                  ? sw->silence_threshold != 0
                  : sw->silence_size > sw->silence_threshold ||
                        sw->silence_threshold > f->buffer))
        err = -LINUX_EINVAL;
    if (err == 0) {
        uint32_t type =
            sw->proto >= 0x02000c ? sw->tstamp_type : f->sw.tstamp_type;
        sw->boundary = f->boundary;
        f->sw = *sw;
        f->sw.tstamp_type = type;
        pos_settle(f);
        if (f->state == STATE_RUNNING || f->state == STATE_DRAINING)
            err = pos_update(f);
    }
    os_unfair_lock_unlock(&f->pos);
    return err;
}

static int64_t pcm_prepare(sound_file_t *f, bool nonblock)
{
    int64_t err = 0;
    pthread_mutex_lock(&f->lock);
    os_unfair_lock_lock(&f->pos);
    if (f->state == STATE_OPEN)
        err = -LINUX_EBADFD;
    else if (f->state == STATE_RUNNING || f->state == STATE_DRAINING)
        err = -LINUX_EBUSY;
    os_unfair_lock_unlock(&f->pos);

    /* The output starts here and plays silence until the stream does. Starting
     * it takes Core Audio tens of milliseconds, which START would add to the
     * latency of the first sound.
     */
    if (err == 0 && !sound_output_start(f->output))
        err = -LINUX_EIO;
    if (err == 0) {
        os_unfair_lock_lock(&f->pos);
        f->nonblock = nonblock;
        f->appl_ptr = f->hw_ptr = 0;
        f->hw_ns = now_ns(CLOCK_MONOTONIC);
        pos_enter(f, STATE_PREPARED);
        pos_settle(f);
        os_unfair_lock_unlock(&f->pos);
    }
    pthread_mutex_unlock(&f->lock);
    return err;
}

static int64_t pcm_start(sound_file_t *f)
{
    int64_t err = 0;
    os_unfair_lock_lock(&f->pos);
    if (f->state != STATE_PREPARED)
        err = -LINUX_EBADFD;
    else if (pos_queued(f) <= 0 && f->sw.stop_threshold < f->boundary)
        err = -LINUX_EPIPE;
    else
        pos_enter(f, STATE_RUNNING);
    os_unfair_lock_unlock(&f->pos);
    return err;
}

static int64_t pcm_drop(sound_file_t *f)
{
    int64_t err = 0;
    os_unfair_lock_lock(&f->pos);
    if (f->state == STATE_OPEN) {
        err = -LINUX_EBADFD;
    } else {
        pos_enter(f, STATE_SETUP);
        pos_settle(f);
    }
    os_unfair_lock_unlock(&f->pos);
    return err;
}

static int64_t pcm_pause(sound_file_t *f, bool on)
{
    int64_t err = 0;
    os_unfair_lock_lock(&f->pos);
    if (f->state != (on ? STATE_RUNNING : STATE_PAUSED))
        err = -LINUX_EBADFD;
    else
        pos_enter(f, on ? STATE_PAUSED : STATE_RUNNING);
    os_unfair_lock_unlock(&f->pos);
    return err;
}

/* Block until the buffer has @room frames free, or with @room 0 until the
 * stream has drained. The caller looks at the state again after a 0.
 *
 * Linux gives up on a stream that has not moved for 1.1 times the buffer, or
 * 100 ms when that is longer, unless it is paused. A stream that plays gets 5 s
 * here, because a host device that sleeps can take seconds to ask for its first
 * frames.
 *
 * Returns 0, 1 for giving up, or -LINUX_*.
 */
static int64_t pcm_wait(sound_file_t *f, uint64_t room)
{
    os_unfair_lock_lock(&f->pos);
    const uint64_t hw_ptr = f->hw_ptr;
    const uint32_t drains = f->drains;
    const int state = f->state;
    const int least_ms =
        state == STATE_RUNNING || state == STATE_DRAINING ? 5000 : 100;
    int limit_ms = f->rate ? (int) (f->buffer * 1100 / f->rate) : 0;
    if (limit_ms < least_ms)
        limit_ms = least_ms;
    if (room && state == STATE_DRAINING) {
        os_unfair_lock_unlock(&f->pos);
        return -LINUX_EPIPE;
    }
    if (room) {
        /* An avail_min of 0 counts as 1 here, or a full buffer has room. */
        uint64_t least = f->sw.avail_min ? f->sw.avail_min : 1;
        f->wake_at = room < least ? room : least;
        pos_settle(f);
    }
    os_unfair_lock_unlock(&f->pos);

    int64_t ret =
        io_wait_fd_timed_or_interrupted(f->wait_fd, POLLOUT, limit_ms);
    if (ret == 1) /* an alarm that expired meanwhile shows only on a new look */
        ret = io_wait_fd_timed_or_interrupted(f->wait_fd, POLLOUT, 0);

    os_unfair_lock_lock(&f->pos);
    if (ret == 1 &&
        (f->state == STATE_PAUSED || f->state != state || f->hw_ptr != hw_ptr))
        ret = 0;
    if (ret == 0 && room && f->drains != drains)
        ret = -LINUX_EPIPE;
    f->wake_at = 0;
    pos_settle(f);
    os_unfair_lock_unlock(&f->pos);
    return ret;
}

static int64_t pcm_drain(sound_file_t *f, bool nonblock)
{
    os_unfair_lock_lock(&f->pos);
    int state = f->state;
    if (state == STATE_RUNNING || state == STATE_PAUSED ||
        (state == STATE_PREPARED && pos_queued(f) > 0))
        pos_enter(f, STATE_DRAINING);
    else if (state == STATE_PREPARED || state == STATE_XRUN)
        pos_enter(f, STATE_SETUP);
    if (state != STATE_OPEN)
        pos_settle(f);
    bool draining = f->state == STATE_DRAINING;
    os_unfair_lock_unlock(&f->pos);
    if (state == STATE_OPEN)
        return -LINUX_EBADFD;
    if (nonblock)
        return -LINUX_EAGAIN;

    int64_t err = 0;
    while (draining && err == 0) {
        err = pcm_wait(f, 0);
        os_unfair_lock_lock(&f->pos);
        draining = f->state == STATE_DRAINING;
        if (draining && err == 1) {
            pos_enter(f, STATE_SETUP);
            pos_settle(f);
        }
        os_unfair_lock_unlock(&f->pos);
    }
    return err == 1 ? (draining ? -LINUX_EIO : 0) : err;
}

/* Caller holds pos. Whether the position means anything in this state. */
static int64_t pos_check(const sound_file_t *f)
{
    switch (f->state) {
    case STATE_PREPARED:
    case STATE_RUNNING:
    case STATE_DRAINING:
    case STATE_PAUSED:
        return 0;
    case STATE_XRUN:
        return -LINUX_EPIPE;
    default:
        return -LINUX_EBADFD;
    }
}

/* Caller holds pos. Whether the stream takes frames in this state. */
static int64_t pos_check_write(const sound_file_t *f)
{
    return f->state == STATE_DRAINING ? -LINUX_EBADFD : pos_check(f);
}

/* Copy one stretch of guest frames into the ring, or silence when @gva is 0,
 * and start a stream that reaches its threshold. The stretch that ends the
 * write also looks at the limits, before another thread can stop the stream.
 *
 * Returns the frames taken, 0 when the buffer is full, or -LINUX_*.
 */
static int64_t pcm_put(sound_file_t *f,
                       guest_t *g,
                       uint64_t gva,
                       uint64_t frames,
                       int64_t ns)
{
    pthread_mutex_lock(&f->lock);
    os_unfair_lock_lock(&f->pos);
    int64_t ret = pos_check_write(f);
    uint64_t at = ret == 0 ? f->appl_ptr % f->buffer : 0, n = 0;
    if (ret == 0) {
        n = pos_avail(f);
        if (n > frames)
            n = frames;
        if (n > f->buffer - at)
            n = f->buffer - at;
    }
    os_unfair_lock_unlock(&f->pos);
    if (ret < 0 || n == 0)
        goto out;

    /* The render thread reads no frame past appl_ptr, so the copy needs only
     * the lock that keeps the ring in place.
     */
    uint8_t *dst = f->ring + at * f->frame_bytes;
    if (!gva) {
        memset(dst, 0, n * f->frame_bytes);
    } else if (guest_read(g, gva, dst, n * f->frame_bytes) < 0) {
        ret = -LINUX_EFAULT;
        goto out;
    }
    onsets_scan(f->written, dst, n, f->frame_bytes, f->rate, ns);

    os_unfair_lock_lock(&f->pos);
    ret = pos_check_write(f);
    if (ret == 0) {
        f->appl_ptr = pos_add(f, f->appl_ptr, n);
        if (f->state == STATE_PREPARED &&
            pos_queued(f) >= (int64_t) f->sw.start_threshold)
            pos_enter(f, STATE_RUNNING);
        ret = (int64_t) n;
    }
    pos_settle(f);
    if (ret == (int64_t) frames) {
        pos_update(f);
        pos_edge(f);
    }
    os_unfair_lock_unlock(&f->pos);

out:
    pthread_mutex_unlock(&f->lock);
    return ret;
}

/* Returns the frames written, or -LINUX_* when there are none. */
static int64_t pcm_write(sound_file_t *f,
                         guest_t *g,
                         uint64_t gva,
                         uint64_t frames)
{
    int64_t ns = f->written ? now_ns(CLOCK_MONOTONIC) : 0;
    uint64_t done = 0;
    int64_t ret = 0;

    os_unfair_lock_lock(&f->pos);
    bool set_up = f->state != STATE_OPEN, nonblock = f->nonblock;
    uint32_t frame_bytes = f->frame_bytes;
    uint64_t buffer = f->buffer;
    os_unfair_lock_unlock(&f->pos);
    if (!set_up)
        return -LINUX_EBADFD;

    while (done < frames) {
        ret = pcm_put(f, g, gva ? gva + done * frame_bytes : 0, frames - done,
                      ns);
        if (ret > 0) {
            done += (uint64_t) ret;

            /* A guest can move its position so far that there is always room.
             * Past one buffer, look for a signal or an exit here too.
             */
            if (done >= buffer && done < frames &&
                io_wait_fd_timed_or_interrupted(-1, 0, 0) < 0)
                break;
            continue;
        }
        if (ret == 0)
            ret = nonblock ? -LINUX_EAGAIN : pcm_wait(f, frames - done);
        if (ret == 1)
            ret = -LINUX_EIO;
        if (ret < 0)
            break;
    }
    return done > 0 ? (int64_t) done : ret;
}

static snd_time_t snd_time(int64_t ns)
{
    return (snd_time_t) {ns / 1000000000, ns % 1000000000};
}

/* Caller holds pos. @ns is on CLOCK_MONOTONIC; the guest may have asked for
 * another clock.
 */
static snd_time_t pos_time(const sound_file_t *f, int64_t ns)
{
    static const clockid_t clocks[] = {CLOCK_REALTIME, CLOCK_MONOTONIC,
                                       CLOCK_MONOTONIC_RAW};
    clockid_t clock = clocks[f->sw.tstamp_type];
    if (clock != CLOCK_MONOTONIC)
        ns += now_ns(clock) - now_ns(CLOCK_MONOTONIC);
    return snd_time(ns);
}

static snd_time_t pos_audio_time(const sound_file_t *f)
{
    uint64_t rate = f->rate;
    return (snd_time_t) {(int64_t) (f->hw_ptr / rate),
                         (int64_t) (f->hw_ptr % rate * 1000000000 / rate)};
}

static int64_t pcm_status(sound_file_t *f, snd_status_t *st)
{
    uint32_t data = st->audio_tstamp_data;
    memset(st, 0, sizeof(*st));
    os_unfair_lock_lock(&f->pos);
    bool running = f->state == STATE_RUNNING || f->state == STATE_DRAINING;
    st->state = f->state;
    st->audio_tstamp_data = data;
    if (f->state != STATE_OPEN) {
        st->trigger_tstamp = pos_time(f, f->trigger_ns);
        if (f->sw.tstamp_mode)
            st->tstamp =
                pos_time(f, running ? f->hw_ns : now_ns(CLOCK_MONOTONIC));
        if (f->sw.tstamp_mode && running) {
            st->audio_tstamp = pos_audio_time(f);
            st->driver_tstamp = st->tstamp;
        }
        st->appl_ptr = f->appl_ptr;
        st->hw_ptr = f->hw_ptr;
        st->avail = pos_avail(f);
        st->delay = running ? pos_queued(f) : 0;
        st->avail_max = f->avail_max;
        f->avail_max = 0;
    }
    os_unfair_lock_unlock(&f->pos);
    return 0;
}

static int64_t pcm_sync_ptr(sound_file_t *f, snd_sync_ptr_t *s)
{
    int64_t err = 0;
    uint64_t appl = s->control.appl_ptr, avail_min = s->control.avail_min;
    bool moves = !(s->flags & SYNC_APPL);
    if (moves)
        pthread_mutex_lock(&f->lock);
    os_unfair_lock_lock(&f->pos);
    if (s->flags & SYNC_HWSYNC)
        err = pos_check(f);
    if (err < 0)
        goto out;

    /* The device rewinds nothing, so a pointer that goes back is refused, and
     * so is one further on than the buffer. The move starts no stream.
     */
    if (moves && appl != f->appl_ptr) {
        uint64_t step = appl > f->appl_ptr ? appl - f->appl_ptr
                                           : appl + f->boundary - f->appl_ptr;
        if (appl >= f->boundary || step > f->buffer) {
            err = -LINUX_EINVAL;
            goto out;
        }
        f->appl_ptr = appl;
    }
    if (!(s->flags & SYNC_AVAIL_MIN))
        f->sw.avail_min = avail_min;
    if (f->state != STATE_OPEN)
        pos_settle(f);

    memset(s->reserved_status, 0, sizeof(s->reserved_status));
    memset(s->reserved_control, 0, sizeof(s->reserved_control));
    s->status.state = f->state;
    s->status.hw_ptr = f->hw_ptr;
    if (f->sw.tstamp_mode) {
        s->status.tstamp = pos_time(f, f->hw_ns);
        s->status.audio_tstamp = pos_audio_time(f);
    }
    s->control.appl_ptr = f->appl_ptr;
    s->control.avail_min = f->sw.avail_min;
out:
    os_unfair_lock_unlock(&f->pos);
    if (moves)
        pthread_mutex_unlock(&f->lock);
    return err;
}

/* RESET, DELAY, HWSYNC, FORWARD, REWIND and XRUN: one look at the position
 * each. The two moves leave their result in @value, the error too.
 */
static int64_t pcm_position(sound_file_t *f, uint32_t request, int64_t *value)
{
    bool moves = request == PCM_RESET || request == PCM_FORWARD;
    if (moves)
        pthread_mutex_lock(&f->lock);
    os_unfair_lock_lock(&f->pos);
    int64_t err = pos_check(f);
    if (request == PCM_XRUN) {
        err = f->state == STATE_RUNNING || f->state == STATE_XRUN
                  ? 0
                  : -LINUX_EBADFD;
        if (f->state == STATE_RUNNING)
            pos_enter(f, STATE_XRUN);
    } else if (request == PCM_RESET) {
        if (err < 0 || f->state == STATE_DRAINING) {
            err = -LINUX_EBADFD;
        } else {
            f->hw_ptr = f->state == STATE_RUNNING ? f->hw_ptr % f->buffer : 0;
            f->appl_ptr = f->hw_ptr;
        }
    } else if (err == 0 && request == PCM_DELAY) {
        *value = pos_queued(f);
    } else if (request == PCM_FORWARD || request == PCM_REWIND) {
        if (*value == 0)
            err = 0;
        else if (err < 0)
            *value = err;
        else if (request == PCM_REWIND) /* SNDRV_PCM_INFO_NO_REWINDS */
            *value = 0;
    }
    if (err == 0 && request == PCM_FORWARD) {
        uint64_t n = (uint64_t) *value, avail = pos_avail(f);
        if (n > avail)
            n = avail;
        if (n > f->buffer)
            err = -LINUX_EINVAL;
        else
            f->appl_ptr = pos_add(f, f->appl_ptr, n);
        *value = err < 0 ? err : (int64_t) n;
    }
    if (f->state != STATE_OPEN)
        pos_settle(f);
    os_unfair_lock_unlock(&f->pos);
    if (moves)
        pthread_mutex_unlock(&f->lock);
    return err;
}

static void pcm_info(int subdevice, snd_pcm_info_t *info)
{
    pthread_mutex_lock(&sound_lock);
    uint32_t used = 0;
    for (sound_file_t *f = sound_files; f; f = f->next)
        used += f->is_pcm;
    pthread_mutex_unlock(&sound_lock);

    memset(info, 0, sizeof(*info));
    info->subdevice = (uint32_t) subdevice;
    str_copy_trunc(info->id, "Core Audio", sizeof(info->id));
    str_copy_trunc(info->name, "Core Audio", sizeof(info->name));
    snprintf(info->subname, sizeof(info->subname), "subdevice #%d", subdevice);
    info->subdevices_count = SOUND_SUBDEVICES;
    info->subdevices_avail = SOUND_SUBDEVICES - used;
}

/* The ioctls. An argument travels through one of these. */
typedef union {
    int32_t i;
    int64_t l;
    snd_card_info_t card;
    snd_elem_list_t list;
    snd_pcm_info_t info;
    snd_hw_params_t hw;
    snd_sw_params_t sw;
    snd_status_t status;
    snd_sync_ptr_t sync;
    snd_channel_info_t channel;
    snd_xferi_t xfer;
    uint8_t elem[1224]; /* struct snd_ctl_elem_value */
} sound_arg_t;

static int64_t ctl_pcm_info(snd_pcm_info_t *info)
{
    if (info->stream < 0 || info->stream > 1)
        return -LINUX_EINVAL;
    if (info->device != 0)
        return -LINUX_ENXIO;
    if (info->stream == 1) /* no capture */
        return -LINUX_ENOENT;
    if (info->subdevice >= SOUND_SUBDEVICES)
        return -LINUX_ENXIO;
    pcm_info((int) info->subdevice, info);
    return 0;
}

static int64_t ctl_dispatch(sound_file_t *f, uint32_t request, sound_arg_t *a)
{
    switch (request) {
    case CTL_PVERSION:
        a->i = SND_CTL_VERSION;
        return 0;
    case CTL_CARD_INFO:
        memset(&a->card, 0, sizeof(a->card));
        str_copy_trunc(a->card.id, "elfuse", sizeof(a->card.id));
        str_copy_trunc(a->card.driver, "elfuse", sizeof(a->card.driver));
        str_copy_trunc(a->card.name, "Core Audio", sizeof(a->card.name));
        str_copy_trunc(a->card.longname, "Core Audio default output",
                       sizeof(a->card.longname));
        return 0;
    case CTL_ELEM_LIST:
        a->list.used = a->list.count = 0;
        return 0;
    case CTL_ELEM_INFO:
    case CTL_ELEM_READ:
    case CTL_ELEM_WRITE:
    case CTL_ELEM_LOCK:
    case CTL_ELEM_UNLOCK:
    case CTL_ELEM_REMOVE:
    case CTL_TLV_READ:
    case CTL_TLV_WRITE:
    case CTL_TLV_COMMAND: /* the card has no elements */
        return -LINUX_ENOENT;
    case CTL_POWER:
        return -LINUX_ENOPROTOOPT;
    case CTL_SUBSCRIBE_EVENTS:
        if (a->i < 0)
            a->i = atomic_load_explicit(&f->subscribed, memory_order_relaxed);
        else
            atomic_store_explicit(&f->subscribed, a->i != 0,
                                  memory_order_relaxed);
        return 0;
    case CTL_PCM_NEXT_DEVICE:
        a->i = a->i < 0 ? 0 : -1;
        return 0;
    case CTL_PCM_INFO:
        return ctl_pcm_info(&a->info);
    case CTL_PCM_PREFER_SUBDEVICE:
        pthread_mutex_lock(&sound_lock);
        f->preferred = a->i;
        pthread_mutex_unlock(&sound_lock);
        return 0;
    case CTL_POWER_STATE:
        a->i = 0; /* D0 */
        return 0;
    default:
        return -LINUX_ENOTTY;
    }
}

/* Streams cannot be linked. Linux finds these faults in @fd first. */
static int64_t pcm_link(const sound_file_t *f, int fd)
{
    sound_file_t *other = sound_get(fd, NULL);
    if (other)
        sound_put(other);
    return other == f ? -LINUX_EINVAL : -LINUX_EBADFD;
}

static int64_t pcm_dispatch(guest_t *g,
                            sound_file_t *f,
                            uint32_t request,
                            uint64_t arg,
                            bool nonblock,
                            sound_arg_t *a)
{
    switch (request) {
    case PCM_PVERSION:
        a->i = SND_PCM_VERSION;
        return 0;
    case PCM_USER_PVERSION:
    case PCM_TSTAMP:
        return 0;
    case PCM_TTSTAMP:
        if (a->i < 0 || a->i > 2)
            return -LINUX_EINVAL;
        os_unfair_lock_lock(&f->pos);
        f->sw.tstamp_type = (uint32_t) a->i;
        os_unfair_lock_unlock(&f->pos);
        return 0;
    case PCM_INFO:
        pcm_info(f->subdevice, &a->info);
        return 0;
    case PCM_HW_REFINE:
        a->hw.cmask = 0;
        return hw_refine(&a->hw, sound_output_slice_us());
    case PCM_HW_PARAMS:
        return pcm_hw_params(f, &a->hw);
    case PCM_HW_FREE:
        return pcm_hw_free(f);
    case PCM_SW_PARAMS:
        return pcm_sw_params(f, &a->sw);
    case PCM_STATUS:
    case PCM_STATUS_EXT:
        return pcm_status(f, &a->status);
    case PCM_SYNC_PTR:
        return pcm_sync_ptr(f, &a->sync);
    case PCM_CHANNEL_INFO: {
        os_unfair_lock_lock(&f->pos);
        bool open = f->state == STATE_OPEN;
        uint32_t channels = f->channels, frame_bits = f->frame_bytes * 8;
        os_unfair_lock_unlock(&f->pos);
        if (open)
            return -LINUX_EBADFD;
        if (a->channel.channel >= channels)
            return -LINUX_EINVAL;
        a->channel.offset = 0;
        a->channel.first = a->channel.channel * (frame_bits / channels);
        a->channel.step = frame_bits;
        return 0;
    }
    case PCM_PREPARE:
        return pcm_prepare(f, nonblock);
    case PCM_START:
        return pcm_start(f);
    case PCM_DROP:
        return pcm_drop(f);
    case PCM_DRAIN:
        return pcm_drain(f, nonblock);
    case PCM_PAUSE: /* the argument is the value, not a pointer */
        return pcm_pause(f, (int32_t) arg != 0);
    case PCM_RESET:
    case PCM_HWSYNC:
    case PCM_XRUN:
    case PCM_DELAY:
    case PCM_FORWARD:
    case PCM_REWIND:
        return pcm_position(f, request, &a->l);
    case PCM_RESUME: /* never suspended */
        return -LINUX_EBADFD;
    case PCM_LINK: /* the argument is the descriptor */
        return pcm_link(f, (int) arg);
    case PCM_UNLINK:
        return -LINUX_EALREADY;
    case PCM_WRITEI: {
        int64_t n = pcm_write(f, g, a->xfer.buf, a->xfer.frames);
        a->xfer.result = n;
        return n < 0 ? n : 0;
    }
    case PCM_WRITEN:
    case PCM_READI:
    case PCM_READN: {
        os_unfair_lock_lock(&f->pos);
        bool open = f->state == STATE_OPEN;
        os_unfair_lock_unlock(&f->pos);
        return open ? -LINUX_EBADFD : -LINUX_EINVAL;
    }
    default:
        return -LINUX_ENOTTY;
    }
}

/* Whether Linux reads the argument of @request, whatever direction its number
 * names: NEXT_DEVICE and CHANNEL_INFO say read-only and are in the list.
 */
static bool ioctl_reads(uint32_t request)
{
    switch (request) {
    case CTL_ELEM_LIST:
    case CTL_ELEM_INFO:
    case CTL_ELEM_READ:
    case CTL_ELEM_WRITE:
    case CTL_ELEM_LOCK:
    case CTL_ELEM_UNLOCK:
    case CTL_ELEM_REMOVE:
    case CTL_TLV_READ:
    case CTL_TLV_WRITE:
    case CTL_TLV_COMMAND:
    case CTL_SUBSCRIBE_EVENTS:
    case CTL_PCM_NEXT_DEVICE:
    case CTL_PCM_INFO:
    case CTL_PCM_PREFER_SUBDEVICE:
    case PCM_TTSTAMP:
    case PCM_USER_PVERSION:
    case PCM_HW_REFINE:
    case PCM_HW_PARAMS:
    case PCM_SW_PARAMS:
    case PCM_SYNC_PTR:
    case PCM_STATUS_EXT:
    case PCM_CHANNEL_INFO:
    case PCM_REWIND:
    case PCM_FORWARD:
    case PCM_WRITEI:
    case PCM_READI:
    case PCM_WRITEN:
    case PCM_READN:
        return true;
    default:
        return false;
    }
}

int64_t sound_ioctl(guest_t *g, int fd, uint64_t request, uint64_t arg)
{
    uint32_t cmd = (uint32_t) request;
    uint32_t type = (cmd >> 8) & 0xff, size = (cmd >> 16) & 0x3fff;
    int flags = 0;
    sound_file_t *f = sound_get(fd, &flags);
    if (!f)
        return -LINUX_EBADF;
    bool nonblock = flags & LINUX_O_NONBLOCK;

    sound_arg_t data = {0};
    int64_t ret = 0;
    if (type != (f->is_pcm ? 'A' : 'U') || size > sizeof(data)) {
        ret = -LINUX_ENOTTY;
        goto out;
    }

    if (ioctl_reads(cmd) && guest_read_small(g, arg, &data, size) < 0) {
        ret = -LINUX_EFAULT;
        goto out;
    }
    ret = f->is_pcm ? pcm_dispatch(g, f, cmd, arg, nonblock, &data)
                    : ctl_dispatch(f, cmd, &data);

    /* A transfer and a move report through an argument Linux names write-only,
     * and report an error there too. SW_PARAMS fills in the boundary also when
     * it fails.
     */
    bool reports = cmd == PCM_WRITEI || cmd == PCM_FORWARD ||
                   cmd == PCM_REWIND || cmd == PCM_SW_PARAMS;
    if (size && (reports || (cmd >> 31 && ret == 0)) &&
        guest_write_small(g, arg, &data, size) < 0)
        ret = -LINUX_EFAULT;
out:
    sound_put(f);
    return ret;
}

/* The other file operations. */

int64_t sound_write(guest_t *g, int fd, uint64_t buf_gva, uint64_t count)
{
    int flags = 0;
    sound_file_t *f = sound_get(fd, &flags);
    if (!f)
        return -LINUX_EBADF;
    int64_t ret;
    os_unfair_lock_lock(&f->pos);
    uint32_t frame_bytes = f->state == STATE_OPEN ? 0 : f->frame_bytes;
    os_unfair_lock_unlock(&f->pos);
    if ((flags & LINUX_O_ACCMODE) == LINUX_O_RDONLY)
        ret = -LINUX_EBADF;
    else if (!f->is_pcm)
        ret = -LINUX_EINVAL;
    else if (!frame_bytes)
        ret = -LINUX_EBADFD;
    else if (count % frame_bytes)
        ret = -LINUX_EINVAL;
    else
        ret = pcm_write(f, g, buf_gva, count / frame_bytes);
    sound_put(f);
    return ret > 0 ? ret * frame_bytes : ret;
}

/* read(2) of @count bytes on @f, opened with @flags. */
static int64_t sound_file_read(const sound_file_t *f, int flags, uint64_t count)
{
    if ((flags & LINUX_O_ACCMODE) == LINUX_O_WRONLY)
        return -LINUX_EBADF;
    if (f->is_pcm)
        return -LINUX_EINVAL;
    if (!atomic_load_explicit(&f->subscribed, memory_order_relaxed))
        return -LINUX_EBADFD;
    if (count < CTL_EVENT_BYTES)
        return -LINUX_EINVAL;
    if (flags & LINUX_O_NONBLOCK)
        return -LINUX_EAGAIN;

    /* No event ever comes. Closing the last name of the file does not end this
     * wait on Linux either.
     */
    return io_wait_fd_or_interrupted(-1, 0);
}

int64_t sound_read(int fd, uint64_t count)
{
    int flags = 0;
    sound_file_t *f = sound_get(fd, &flags);
    if (!f)
        return -LINUX_EBADF;
    int64_t ret = sound_file_read(f, flags, count);
    sound_put(f);
    return ret;
}

int64_t sound_vec_begin(int fd, bool op_is_write, sound_vec_t *vec)
{
    sound_file_t *f = sound_get(fd, &vec->flags);
    if (!f)
        return -LINUX_EBADF;
    int64_t ret = f->is_pcm == op_is_write ? 0 : -LINUX_EINVAL;
    if ((vec->flags & LINUX_O_ACCMODE) ==
        (op_is_write ? LINUX_O_RDONLY : LINUX_O_WRONLY))
        ret = -LINUX_EBADF;
    if (ret < 0) {
        sound_put(f);
        return ret;
    }
    vec->file = f;
    return 0;
}

int64_t sound_vec_end(const sound_vec_t *vec, int64_t total, uint64_t first)
{
    sound_file_t *f = vec->file;
    int64_t ret = total;
    if (total > 0 && f->is_pcm) {
        os_unfair_lock_lock(&f->pos);
        ret = f->state == STATE_OPEN ? -LINUX_EBADFD : -LINUX_EINVAL;
        os_unfair_lock_unlock(&f->pos);
    } else if (total > 0) {
        ret = sound_file_read(f, vec->flags, first);
    }
    sound_put(f);
    return ret;
}

/* The control node has no mmap. arm64 Linux refuses the PCM's status and
 * control pages, and alsa-lib then uses SYNC_PTR. The sample buffer cannot be
 * mapped with the access this device offers.
 */
int64_t sound_mmap_refused(uint64_t ofd_id, int64_t offset)
{
    pthread_mutex_lock(&sound_lock);
    sound_file_t *f = sound_find(ofd_id);
    if (f)
        f->refs++;
    pthread_mutex_unlock(&sound_lock);
    if (!f)
        return -LINUX_EBADF;
    os_unfair_lock_lock(&f->pos);
    bool open = f->state == STATE_OPEN, is_pcm = f->is_pcm;
    os_unfair_lock_unlock(&f->pos);
    sound_put(f);

    if (!is_pcm)
        return -LINUX_ENODEV;
    switch (offset) {
    case MMAP_OFFSET_STATUS:
    case MMAP_OFFSET_STATUS_OLD:
    case MMAP_OFFSET_CONTROL:
    case MMAP_OFFSET_CONTROL_OLD:
        return -LINUX_ENXIO;
    default:
        return open ? -LINUX_EBADFD : -LINUX_EINVAL;
    }
}

/* The /dev/snd names. */

typedef enum {
    SOUND_PATH_NONE,
    SOUND_PATH_DIR,
    SOUND_PATH_NODE,
    SOUND_PATH_BELOW_NODE,
    SOUND_PATH_ABSENT,
} sound_path_t;

static sound_path_t sound_classify(const char *path, size_t *node)
{
    const size_t dir_len = sizeof(SOUND_DEV_DIR) - 1;
    if (!path_prefix_match(path, SOUND_DEV_DIR, dir_len))
        return SOUND_PATH_NONE;
    path += dir_len;
    path += strspn(path, "/");
    if (!*path)
        return SOUND_PATH_DIR;
    size_t len = strcspn(path, "/");
    for (*node = 0; *node < ARRAY_SIZE(sound_nodes); (*node)++) {
        const char *name = sound_nodes[*node].name;
        if (strlen(name) == len && !memcmp(path, name, len))
            return path[len] ? SOUND_PATH_BELOW_NODE : SOUND_PATH_NODE;
    }
    return SOUND_PATH_ABSENT;
}

bool sound_link_node(const char *path, char *out, size_t outsz)
{
    fd_entry_t snap;
    size_t node;
    int fd = path_fd_magiclink_guest_fd(path);
    if (fd < 0 || !fd_snapshot(fd, &snap) ||
        (snap.type != FD_SOUND && snap.type != FD_PATH) ||
        sound_classify(snap.proc_path, &node) != SOUND_PATH_NODE)
        return false;
    str_copy_trunc(out, snap.proc_path, outsz);
    return true;
}

int64_t sound_open_path(const char *path, int linux_flags)
{
    size_t node;
    if ((linux_flags & LINUX_O_PATH) ||
        sound_classify(path, &node) != SOUND_PATH_NODE)
        return INT64_MIN;
    if ((linux_flags & LINUX_O_CREAT) && (linux_flags & LINUX_O_EXCL))
        return -LINUX_EEXIST;
    if (linux_flags & LINUX_O_DIRECTORY)
        return -LINUX_ENOTDIR;
    return sound_open(node, linux_flags);
}

/* getdents reads a real directory, so /dev/snd is a scratch one that holds the
 * nodes' names.
 */
static bool sound_make_dir(void)
{
    bool ok = true, created = false;
    pthread_mutex_lock(&sound_dir_lock);
    if (!sound_dir[0]) {
        char fresh[sizeof(sound_dir)] = "/tmp/elfuse-snd-XXXXXX", node[96];
        bool made = mkdtemp(fresh) != NULL;
        ok = made;
        for (size_t i = 0; ok && i < ARRAY_SIZE(sound_nodes); i++) {
            snprintf(node, sizeof(node), "%s/%s", fresh, sound_nodes[i].name);
            int fd = open(node, O_WRONLY | O_CREAT | O_CLOEXEC, 0444);
            ok = fd >= 0;
            if (ok)
                close(fd);
        }
        created = ok;
        if (ok) {
            str_copy_trunc(sound_dir, fresh, sizeof(sound_dir));
        } else if (made) {
            int err = errno;
            for (size_t i = 0; i < ARRAY_SIZE(sound_nodes); i++) {
                snprintf(node, sizeof(node), "%s/%s", fresh,
                         sound_nodes[i].name);
                unlink(node);
            }
            rmdir(fresh);
            errno = err;
        }
    }
    pthread_mutex_unlock(&sound_dir_lock);
    if (created)
        proc_scratch_register(sound_dir);
    return ok;
}

int sound_intercept_open(const char *path, int linux_flags)
{
    size_t node;
    char host[96];
    switch (sound_classify(path, &node)) {
    case SOUND_PATH_NONE:
        return PROC_NOT_INTERCEPTED;
    case SOUND_PATH_ABSENT:
        errno = ENOENT;
        return -1;
    case SOUND_PATH_BELOW_NODE:
        errno = ENOTDIR;
        return -1;
    case SOUND_PATH_DIR:
        return sound_make_dir() ? proc_open_dir_fd(sound_dir, linux_flags) : -1;
    case SOUND_PATH_NODE: /* O_PATH; its stat comes from the stat half */
        break;
    }
    if (!sound_make_dir())
        return -1;
    snprintf(host, sizeof(host), "%s/%s", sound_dir, sound_nodes[node].name);
    return open(host, O_RDONLY | O_CLOEXEC);
}

static void sound_fill_stat(struct stat *st, mode_t mode, int minor)
{
    memset(st, 0, sizeof(*st));
    st->st_mode = mode;
    st->st_nlink = S_ISDIR(mode) ? 2 : 1;
    st->st_dev = SOUND_SYNTH_DEV;
    st->st_ino = S_ISDIR(mode) ? 1 : (ino_t) minor + 2;
    st->st_uid = proc_get_uid();
    st->st_gid = proc_get_gid();
    st->st_blksize = 4096;

    /* macOS dev_t: major << 24 | minor. translate_stat converts it. */
    if (S_ISCHR(mode))
        st->st_rdev = (dev_t) (SOUND_MAJOR << 24 | minor);
}

bool sound_dirent_is_node(const char *dir, const char *name)
{
    size_t node;
    char path[64];
    return sound_classify(dir, &node) == SOUND_PATH_DIR &&
           snprintf(path, sizeof(path), SOUND_DEV_DIR "/%s", name) <
               (int) sizeof(path) &&
           sound_classify(path, &node) == SOUND_PATH_NODE;
}

int sound_intercept_stat(const char *path, struct stat *st)
{
    size_t node;
    switch (sound_classify(path, &node)) {
    case SOUND_PATH_NONE:
        return PROC_NOT_INTERCEPTED;
    case SOUND_PATH_ABSENT:
        errno = ENOENT;
        return -1;
    case SOUND_PATH_BELOW_NODE:
        errno = ENOTDIR;
        return -1;
    case SOUND_PATH_DIR:
        sound_fill_stat(st, S_IFDIR | 0755, 0);
        return 0;
    case SOUND_PATH_NODE:
        break;
    }
    sound_fill_stat(st, S_IFCHR | 0660, sound_nodes[node].minor);
    return 0;
}
