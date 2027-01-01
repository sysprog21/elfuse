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
 * entry is removed, at the latest when no create runs any more.
 * Returns 0 on success, -1 if a fresh entry could not be allocated or chown has
 * used up its share of the table.
 */
int chown_overlay_set(uint64_t dev,
                      uint64_t ino,
                      uint32_t new_owner,
                      uint32_t new_group,
                      uint32_t cur_uid,
                      uint32_t cur_gid);

/* Drop any recorded override for (dev, ino). */
void chown_overlay_clear(uint64_t dev, uint64_t ino);

/* Whether no file has a recorded override. Takes no lock. */
bool chown_overlay_empty(void);

/* Whether (dev, ino) has a recorded override. */
bool chown_overlay_recorded(uint64_t dev, uint64_t ino);

/* Rewrite st->st_uid and st->st_gid in place to the owner the guest sees. On a
 * file the host user owns, the owner becomes the guest's uid at launch
 * (chown_overlay_set_owner), since the host user owns every file the guest
 * creates, and a group that is the host user's, or one the host user is not in,
 * becomes the guest's gid, except on a device; not when elfuse runs as host
 * root, nor for an inode a FUSE, /proc, /dev/pts, USB or render node layer made
 * up. A recorded override for (st->st_dev, st->st_ino) then replaces the fields
 * it names. Cheap atomic-load fast path when the table is empty.
 */
void chown_overlay_apply(struct stat *st);

/* Only the second step of chown_overlay_apply, with the override recorded for
 * (dev, ino): the host file behind a descriptor whose st names another inode.
 */
void chown_overlay_apply_entry(uint64_t dev, uint64_t ino, struct stat *st);

/* The owner host_st shows with no recorded override, for chown_overlay_set: the
 * ids of the default rule chown_overlay_apply starts from.
 */
void chown_overlay_base_owner(const struct stat *host_st,
                              uint32_t *uid,
                              uint32_t *gid);

/* Set the ids the host user's ids are shown as: the guest's ids at launch. Call
 * before any guest code runs; a fork child gets them from chown_overlay_recv.
 */
void chown_overlay_set_owner(uint32_t uid, uint32_t gid);

/* The ids a new file belongs to: the caller's euid and egid, or the group of a
 * set-group-ID directory. Read once, before the create, since another thread
 * can change them while the create runs.
 */
typedef struct {
    uint32_t uid;
    uint32_t gid;

    /* gid is the group the directory shows, which the new file has whatever
     * group macOS gives it.
     */
    bool gid_from_dir;

    /* Whether the new file goes to chown_overlay_record_creator: it would show
     * other ids without a record, or the table has entries, one of which may be
     * left on the inode number the host gives it.
     */
    bool record;

    /* The chowns recorded by then. A later one on the new file is kept. */
    uint64_t chowns;
} chown_overlay_creator_t;

/* Begin the create of a file without a name. Each call needs one
 * chown_overlay_creator_done.
 */
chown_overlay_creator_t chown_overlay_creator(void);

/* Begin the create of the host file dirfd/path, as chown_overlay_creator, but
 * look at the directory it goes in for the set-group-ID bit.
 */
chown_overlay_creator_t chown_overlay_creator_at(int dirfd, const char *path);

/* End the create, after its record or when it failed. Keeps errno. */
void chown_overlay_creator_done(const chown_overlay_creator_t *creator);

/* Record creator as the owner of host_st, a file just created, in place of the
 * launch ids it would show, and drop any entry left on the same (dev, ino). A
 * creator with the launch ids gets no entry, only the drop: a file removed by
 * another process leaves its entry here, and FAT gives its inode number to the
 * next file. An id another thread gave the file with chown since creator was
 * read stays.
 */
void chown_overlay_record_creator(const struct stat *host_st,
                                  const chown_overlay_creator_t *creator);

/* Make to, a file just created in place of a hard link to from, show the owner
 * from shows. A later chown of one does not reach the other. creator is read
 * before the create, for the chowns it counts.
 */
void chown_overlay_copy_owner(const struct stat *from,
                              const struct stat *to,
                              const chown_overlay_creator_t *creator);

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
