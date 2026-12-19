/*
 * Virtual chown overlay (fakeroot-style)
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Decides the owner a guest stat/statx/fstat reports. The host user's ids,
 * which own every file the guest creates, show as the guest's ids at launch. On
 * top of that it records an owner/group for files whose host chown returned
 * EPERM (rootless macOS cannot chown to arbitrary uids/gids), so the guest sees
 * the value the program just "chowned" to, and the ids of a creator whose ids
 * differ from the launch ids.
 *
 * Keyed by host (st_dev, st_ino) so overrides survive rename and apply
 * uniformly to every hard link.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>

/* Record an intended owner/group for the (dev, ino) pair. owner/group of
 * (uint32_t)-1 means "leave that field unchanged" (Linux chown sentinel).
 * cur_uid/cur_gid are the owner the file shows with no entry, from
 * chown_overlay_base_owner. If the resulting virtual owner matches them, the
 * entry is removed.
 * Returns 0 on success, -1 if a fresh entry could not be allocated or the table
 * is at its cap.
 */
int chown_overlay_set(uint64_t dev,
                      uint64_t ino,
                      uint32_t new_owner,
                      uint32_t new_group,
                      uint32_t cur_uid,
                      uint32_t cur_gid);

/* Drop any recorded override for (dev, ino). */
void chown_overlay_clear(uint64_t dev, uint64_t ino);

/* Rewrite st->st_uid and st->st_gid in place to the owner the guest sees. An id
 * that is the host user's becomes the guest's id at launch
 * (chown_overlay_set_owner), since the host user owns every file the guest
 * creates; not when elfuse runs as host root, nor for an inode a FUSE, /proc or
 * USB layer made up. A recorded override for (st->st_dev, st->st_ino) then
 * replaces the fields it names. Cheap atomic-load fast path when the table is
 * empty.
 */
void chown_overlay_apply(struct stat *st);

/* The owner host_st shows with no recorded override, for chown_overlay_set: an
 * id the host user holds is the launch id chown_overlay_apply shows for it.
 */
void chown_overlay_base_owner(const struct stat *host_st,
                              uint32_t *uid,
                              uint32_t *gid);

/* Set the ids the host user's ids are shown as: the guest's ids at launch. Call
 * before any guest code runs; a fork child gets them from chown_overlay_recv.
 */
void chown_overlay_set_owner(uint32_t uid, uint32_t gid);

/* Whether a file the caller creates now needs chown_overlay_record_creator: its
 * euid or egid differs from the launch ids, which the file shows otherwise.
 */
bool chown_overlay_creator_differs(void);

/* Record the caller's euid and egid as the owner of host_st, a file the caller
 * has just created, in place of the launch ids it would show. Drops any entry
 * left on the same (dev, ino).
 */
void chown_overlay_record_creator(const struct stat *host_st);

/* Fork IPC: serialize the table to ipc_sock.
 *
 * Returns 0 on success, -1 on transport failure or when the live table exceeds
 * the in-build cap (refused rather than truncated, so the caller sees the
 * problem instead of inheriting a partial state).
 */
int chown_overlay_send(int ipc_sock);

/* Fork IPC: rebuild the table from ipc_sock.
 *
 * Returns 0 on success, -1 on transport failure, a record count above the
 * in-build cap (malformed wire), or allocation failure during install.
 */
int chown_overlay_recv(int ipc_sock);
