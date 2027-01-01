/*
 * ALSA sound card (/dev/snd) over the host's sound output
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * One card with one playback device, spoken to with the ioctls of
 * include/uapi/sound/asound.h. No capture, no mixer elements, no mmap of the
 * sample buffer: the device offers interleaved writes only.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>

#include "core/guest.h"

#define SOUND_DEV_DIR "/dev/snd"

/* Called once from syscall_init(). */
void sound_init(void);

/* The node that @path, a /proc/self/fd link or its like, leads to. False when
 * it leads to anything else.
 */
bool sound_link_node(const char *path, char *out, size_t outsz);

typedef struct sound_file sound_file_t;

/* open() of a node for any access mode except O_PATH.
 *
 * Returns the guest fd or -LINUX_*, and INT64_MIN when @path is not a node or
 * the open is O_PATH, which sound_intercept_open serves.
 */
int64_t sound_open_path(const char *path, int linux_flags);

/* The open and stat halves of the /dev/snd path intercept, with the return
 * values of proc_intercept_open and proc_intercept_stat.
 */
int sound_intercept_open(const char *path, int linux_flags);
int sound_intercept_stat(const char *path, struct stat *st);

/* Whether the entry @name of the directory @dir is one of the nodes, which a
 * regular file stands for on the host.
 */
bool sound_dirent_is_node(const char *dir, const char *name);

/* The file operations of an FD_SOUND fd. A PCM read or a vectored PCM transfer
 * has no meaning on this device, and answers what Linux answers.
 */
int64_t sound_ioctl(guest_t *g, int fd, uint64_t request, uint64_t arg);
int64_t sound_write(guest_t *g, int fd, uint64_t buf_gva, uint64_t count);
int64_t sound_read(int fd, uint64_t count);

/* One readv or writev, which looks its fd up once: a sibling thread can close
 * the fd and open the other node under the same number during the call.
 */
typedef struct {
    sound_file_t *file;
    int flags;
} sound_vec_t;

/* What readv or writev answers before it looks at the vector: EBADF for the
 * open's mode, EINVAL for a node without the operation. Else 0, and the caller
 * owes a sound_vec_end.
 */
int64_t sound_vec_begin(int fd, bool op_is_write, sound_vec_t *vec);

/* What the call answers for a vector of @total bytes whose first buffer has
 * @first, or @total itself when that is 0 or an error.
 */
int64_t sound_vec_end(const sound_vec_t *vec, int64_t total, uint64_t first);

/* An edge-triggered epoll starts to watch the open @ofd_id, or has collected an
 * event of it and waits for the next.
 */
void sound_want_edge(uint64_t ofd_id);

/* What the node of the open @ofd_id answers to mmap, once the address and the
 * open's mode have been checked.
 */
int64_t sound_mmap_refused(uint64_t ofd_id, int64_t offset);

/* Bracket a dup of an FD_SOUND fd. The side table is keyed by description, and
 * a sibling can close the source before the alias is published; no description
 * is retired in between. False when @ofd_id has been retired already: there is
 * nothing to publish then, and no sound_dup_end to call.
 */
bool sound_dup_begin(uint64_t ofd_id);
void sound_dup_end(void);
