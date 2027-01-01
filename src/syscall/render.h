/*
 * DRM render node (/dev/dri/renderD128) over a virglrenderer vtest server
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The node speaks the virtio-gpu ioctls (include/uapi/drm/virtgpu_drm.h) to the
 * guest. It answers some itself and forwards what needs the renderer over the
 * Unix socket that ELFUSE_RENDER_SOCKET names. The renderer stays in its own
 * process. Without the variable the node does not exist.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

#include "core/guest.h"

#include "syscall/internal.h"

#define RENDER_DEV_DIR "/dev/dri"
#define RENDER_DEV_NODE "/dev/dri/renderD128"
#define RENDER_MAJOR 226
#define RENDER_MINOR 128

/* Called once from syscall_init(). */
void render_init(void);

/* Whether a server is configured, so the node and its sysfs entries exist. */
bool render_available(void);

/* open() of the node for any access mode except O_PATH.
 *
 * Returns the guest fd or -LINUX_*, and INT64_MIN when @path is not the node or
 * the open is O_PATH, which render_intercept_open serves.
 */
int64_t render_open_path(const char *path, int linux_flags);

/* Whether opening @path opens the node: its name, or the /proc/self/fd link of
 * a descriptor on it, O_PATH ones included.
 */
bool render_names_node(const char *path);

/* FD_RENDER, FD_DMABUF or FD_SYNC_FILE when the file behind @snap is one of
 * those, also when the descriptor is an O_PATH one. FD_CLOSED for any other.
 */
int render_fd_type(const fd_entry_t *snap);

/* The open and stat halves of the /dev/dri path intercept, with the return
 * values of proc_intercept_open and proc_intercept_stat.
 */
int render_intercept_open(const char *path, int linux_flags);
int render_intercept_stat(const char *path, struct stat *st);

/* ioctl() on an FD_RENDER or FD_DMABUF fd. */
int64_t render_ioctl(guest_t *g, int fd, uint64_t request, uint64_t arg);
int64_t render_dmabuf_ioctl(guest_t *g, uint64_t request, uint64_t arg);

/* In a fork child, put a pipe of the child's own behind @host_fd, the node's
 * descriptor from the parent. The parent's pipe would become readable when the
 * parent exits. The child keeps the write end of its own open for good, so it
 * sees no event.
 */
void render_fork_restore(int host_fd);

/* Whether @type is the node, a dma-buf or a fence. */
bool render_owns_type(int type);

/* The poll events that Linux's file of @type can report, or 0 for a type this
 * file does not own. The host descriptor behind it is a pipe or shared memory,
 * which also reports others: writable, urgent data, a hangup.
 */
short render_poll_events(int type);

/* read() of the node with any buffer: it waits for a DRM event. */
int64_t render_read(int fd);

/* The answer a read or a write of @type owes before the host descriptor behind
 * it is touched, or 0 for a type this file does not own. A read of the node
 * itself is 0 too: it waits for DRM events on the descriptor behind it.
 */
int64_t render_read_refused(int fd, int type);
int64_t render_write_refused(int fd, int type);

/* The same for a read or a write at @offset. A dma-buf and a fence have no
 * position; the node has none either, but ignores the offset.
 */
int64_t render_positional_refused(int type, int64_t offset);

/* The same for splice() and sendfile() with one of the three at either end, and
 * for fallocate(): none of them has the operation behind it.
 */
int64_t render_splice_refused(int in_fd, int in_type, int out_fd, int out_type);
int64_t render_fallocate_refused(int fd, int type);

/* The same for ftruncate(). What is behind them here may be a regular file. */
int64_t render_ftruncate_refused(int type);

/* lseek() on the node, a dma-buf or a fence, INT64_MIN for any other fd. */
int64_t render_lseek_fd(int fd, int64_t offset, int whence);

/* fstat() of the node, a dma-buf or a fence; false for any other type. */
bool render_fstat(const fd_entry_t *snap, struct stat *st);

/* What /proc/self/fd/N names for @type, or NULL. */
const char *render_fd_link(int type);

/* The f_type fstatfs() reports for @type, or 0 for one this file does not own.
 */
uint32_t render_statfs_magic(int type);

/* Whether @name in a listing of @dir is the node, whose entry in the scratch
 * directory behind /dev/dri is a plain file.
 */
bool render_dirent_is_node(const char *dir, const char *name);

/* The host descriptor behind an mmap of @length bytes at @offset, which came
 * from DRM_IOCTL_VIRTGPU_MAP, on the open of the node that @ofd_id names. The
 * mapping starts at offset 0 of the returned descriptor, which the caller owns.
 *
 * Returns -LINUX_* on error. Takes render_lock, which nests under mmap_lock.
 */
int64_t render_mmap_backing(uint64_t ofd_id, uint64_t length, int64_t offset);

/* Bracket the publication of a dup of @fd, read as the FD_RENDER or FD_DMABUF
 * description @ofd_id. The side table is keyed by description, and a sibling
 * can close the source before the alias is published; no description is retired
 * in between. False when @ofd_id is already retired: the close came first, and
 * render_dup_end must not follow. Takes fd_lock.
 */
bool render_dup_begin(int fd, int type, uint64_t ofd_id);
void render_dup_end(void);
