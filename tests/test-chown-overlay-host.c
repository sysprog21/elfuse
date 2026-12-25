/*
 * Native-host unit test for the chown overlay's default rule and limits.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A guest can neither make a file another host user owns nor fill the table in
 * a test's time, so both are checked here: the stat is made up, and the entry
 * count is set directly.
 */

#include <pthread.h>
#include <stdbool.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

/* How often the overlay took its lock exclusively. */
static size_t write_locks;

static int counted_wrlock(pthread_rwlock_t *lock)
{
    write_locks++;
    return pthread_rwlock_wrlock(lock);
}

/* The host user is in groups 1000 to 1099 when set, and in its own. */
static bool in_many_groups;
static size_t group_lookups;

static int fake_getgrouplist(const char *name, int gid, int *groups, int *count)
{
    group_lookups++;
    if (!in_many_groups)
        return getgrouplist(name, gid, groups, count);
    int size = *count;
    for (int i = 0; i < size && i <= 100; i++)
        groups[i] = i == 0 ? gid : 1000 + i - 1;
    *count = size < 101 ? size : 101;
    return size < 101 ? -1 : 0;
}

/* Added to the owner fstatat reports: a guest's directory belongs to the host
 * user, another user's is made up.
 */
static uid_t dir_uid_offset;

static int fake_fstatat(int fd, const char *path, struct stat *st, int flags)
{
    int rc = fstatat(fd, path, st, flags);
    if (rc == 0)
        st->st_uid += dir_uid_offset;
    return rc;
}

#define pthread_rwlock_wrlock counted_wrlock
#define getgrouplist fake_getgrouplist
#define fstatat fake_fstatat
#include "syscall/chown-overlay.c"

#define LAUNCH_UID 1000
#define LAUNCH_GID 1001

static int failures;

static void check(bool ok, const char *what)
{
    printf("  %s %s\n", ok ? "OK  " : "FAIL", what);
    if (!ok)
        failures++;
}

/* The guest's current ids. */
static uint32_t euid = 4242;
static uint32_t egid = 4343;

uint32_t proc_get_euid(void)
{
    return euid;
}

uint32_t proc_get_egid(void)
{
    return egid;
}

/* The IPC stream: what chown_overlay_send wrote, for chown_overlay_recv. A
 * write blocks until the child reads, so locked_writes counts those made with
 * the overlay's lock held.
 */
static char *stream;
static size_t stream_len, stream_pos, stream_writes, locked_writes;

int fork_ipc_write_all(int fd, const void *buf, size_t len)
{
    (void) fd;
    if (pthread_rwlock_trywrlock(&overlay_lock) == 0)
        pthread_rwlock_unlock(&overlay_lock);
    else
        locked_writes++;
    char *grown = realloc(stream, stream_len + len);
    if (!grown)
        return -1;
    stream = grown;
    memcpy(stream + stream_len, buf, len);
    stream_len += len;
    stream_writes++;
    return 0;
}

int fork_ipc_read_all(int fd, void *buf, size_t len)
{
    (void) fd;
    if (len > stream_len - stream_pos)
        return -1;
    memcpy(buf, stream + stream_pos, len);
    stream_pos += len;
    return 0;
}

void log_impl(int level, const char *file, int line, const char *fmt, ...)
{
    (void) level;
    (void) file;
    (void) line;
    (void) fmt;
}

static struct stat host_file(ino_t ino, uid_t uid, gid_t gid)
{
    return (struct stat) {
        .st_dev = 1, .st_ino = ino, .st_uid = uid, .st_gid = gid};
}

static bool shows(struct stat st, uint32_t uid, uint32_t gid)
{
    chown_overlay_apply(&st);
    return st.st_uid == uid && st.st_gid == gid;
}

static int chown_group(const struct stat *st, uint32_t gid)
{
    uint32_t base_uid, base_gid;
    chown_overlay_base_owner(st, &base_uid, &base_gid);
    return chown_overlay_set((uint64_t) st->st_dev, (uint64_t) st->st_ino,
                             (uint32_t) -1, gid, base_uid, base_gid);
}

static void test_shared_group(void)
{
    uid_t uid = geteuid();
    gid_t gid = getegid();
    struct stat own = host_file(1, uid, gid);
    struct stat other = host_file(2, uid + 1, gid);

    check(shows(own, LAUNCH_UID, LAUNCH_GID),
          "the host user's file shows the launch ids");
    check(shows(other, uid + 1, gid),
          "another user's file in the same group keeps its ids");
    check(chown_group(&other, LAUNCH_GID) == 0 &&
              shows(other, uid + 1, LAUNCH_GID),
          "a chown of that file to the launch group is kept");
    chown_overlay_clear(1, 2);
}

/* A group the host user is not in came from the directory of the file, one it
 * is in may have been chosen.
 */
static void test_other_group(void)
{
    gid_t outside = 0, member = getegid();
    bool found;
    do {
        outside++;
        found = outside == getegid() || host_user_may_be_in(outside);
    } while (found);
    for (int i = 0; i < host_group_count; i++) {
        if (host_groups[i] != getegid())
            member = host_groups[i];
    }

    struct stat inherited = host_file(3, geteuid(), outside);
    struct stat other = host_file(4, geteuid() + 1, outside);
    check(shows(inherited, LAUNCH_UID, LAUNCH_GID),
          "a group the host user is not in shows as the launch group");
    check(shows(other, geteuid() + 1, outside),
          "but not on another user's file");
    check(chown_group(&inherited, outside) == 0 &&
              shows(inherited, LAUNCH_UID, outside),
          "a chown to that group is kept");
    chown_overlay_clear(1, 3);
    if (member != getegid())
        check(shows(host_file(3, geteuid(), member), LAUNCH_UID, member),
              "a group the host user is in stays");

    int count = host_group_count;
    host_group_count = -1;
    check(shows(inherited, LAUNCH_UID, outside),
          "so does any other when the groups cannot be read");
    host_group_count = count;

    struct stat dev = host_file(3, geteuid(), outside);
    dev.st_mode = S_IFCHR | 0620;
    check(shows(dev, LAUNCH_UID, outside), "so does the group of a terminal");
    dev.st_mode = S_IFBLK | 0640;
    check(shows(dev, LAUNCH_UID, outside), "and of a disk");

    struct stat pty = host_file(3, geteuid(), 5);
    pty.st_dev = 0;
    pty.st_mode = S_IFCHR | 0620;
    check(shows(pty, geteuid(), 5), "the /dev/pts/N stat keeps its ids");
    pty.st_mode = S_IFIFO | 0660;
    pty.st_gid = getegid();
    check(shows(pty, LAUNCH_UID, LAUNCH_GID), "a pipe shows the launch ids");
    pty.st_mode = S_IFSOCK | 0666;
    check(shows(pty, LAUNCH_UID, LAUNCH_GID), "so does an internet socket");
}

/* getgroups lists at most NGROUPS_MAX groups, so past that the full list
 * decides, however long it is.
 */
static void test_many_groups(void)
{
    gid_t groups[NGROUPS_MAX];
    int count = host_group_count;
    memcpy(groups, host_groups, sizeof(groups));
    for (int i = 0; i < NGROUPS_MAX; i++)
        host_groups[i] = 1000 + (gid_t) i;
    in_many_groups = true;
    all_host_groups_once = (pthread_once_t) PTHREAD_ONCE_INIT;
    all_host_group_count = -1;
    group_lookups = 0;

    host_group_count = NGROUPS_MAX - 1;
    check(shows(host_file(3, geteuid(), 1099), LAUNCH_UID, LAUNCH_GID) &&
              group_lookups == 0,
          "a list getgroups did not fill is complete");
    host_group_count = NGROUPS_MAX;
    check(shows(host_file(3, geteuid(), 1001), LAUNCH_UID, 1001) &&
              group_lookups == 0,
          "a group in a full one needs no lookup");
    check(shows(host_file(3, geteuid(), 1099), LAUNCH_UID, 1099),
          "the last of 101 groups the host user is in stays");
    size_t lookups = group_lookups;
    check(shows(host_file(3, geteuid(), 1100), LAUNCH_UID, LAUNCH_GID) &&
              group_lookups == lookups,
          "one past them shows as the launch group, with no new lookup");

    in_many_groups = false;
    all_host_groups_once = (pthread_once_t) PTHREAD_ONCE_INIT;
    all_host_group_count = -1;
    host_group_count = count;
    memcpy(host_groups, groups, sizeof(groups));
}

/* Record the file a create made and end the create. */
static void finish_create(const struct stat *st,
                          const chown_overlay_creator_t *creator)
{
    if (creator->record)
        chown_overlay_record_creator(st, creator);
    chown_overlay_creator_done(creator);
}

/* Entries on the longest list. */
static size_t longest_list(void)
{
    size_t longest = 0;
    for (size_t i = 0; i < bucket_count; i++) {
        size_t len = 0;
        for (overlay_entry_t *e = buckets[i]; e; e = e->next)
            len++;
        if (len > longest)
            longest = len;
    }
    return longest;
}

#define MANY_FILES 100000

static bool many_files_kept(const chown_overlay_creator_t *creator)
{
    bool kept = true;
    for (ino_t i = 0; i < MANY_FILES; i++)
        kept &= shows(host_file(1000 + i, geteuid(), getegid()), creator->uid,
                      creator->gid);
    return kept;
}

static void test_table_grows(void)
{
    chown_overlay_creator_t creator = chown_overlay_creator();
    for (ino_t i = 0; i < MANY_FILES; i++) {
        struct stat st = host_file(1000 + i, geteuid(), getegid());
        chown_overlay_record_creator(&st, &creator);
    }
    chown_overlay_creator_done(&creator);
    check(many_files_kept(&creator), "100000 records are all found");
    check(longest_list() <= 16, "their lists stay short");

    /* recv clears the table first, so what it holds after came by the stream.
     * The launch ids are cleared here, as they are in a new fork child.
     */
    bool sent = chown_overlay_send(-1) == 0;
    chown_overlay_set_owner(0, 0);
    check(sent && chown_overlay_recv(-1) == 0 && stream_pos == stream_len &&
              many_files_kept(&creator),
          "a fork carries them all");
    check(shows(host_file(1, geteuid(), getegid()), LAUNCH_UID, LAUNCH_GID),
          "and the launch ids");
    check(stream_writes <= 2, "in one write, not one for each record");
    check(locked_writes == 0, "without the lock held");
    free(stream);
    stream = NULL;

    pthread_rwlock_wrlock(&overlay_lock);
    clear_all_locked();
    pthread_rwlock_unlock(&overlay_lock);
}

/* A set-group-ID directory passes on the group it shows, also when the host
 * user is in the group macOS gives the file.
 */
static void test_set_group_id_dir(void)
{
    char dir[] = "/tmp/elfuse-sgid-XXXXXX", path[64];
    gid_t member = getegid();
    for (int i = 0; i < host_group_count; i++) {
        if (host_groups[i] != getegid())
            member = host_groups[i];
    }
    struct stat st;
    int dirfd = -1;
    if (!mkdtemp(dir) || chown(dir, (uid_t) -1, member) != 0 ||
        chmod(dir, 02700) != 0 || stat(dir, &st) != 0 ||
        !(st.st_mode & S_ISGID) ||
        (dirfd = open(dir, O_RDONLY | O_DIRECTORY)) < 0) {
        check(false, "set-group-ID directory");
        rmdir(dir);
        return;
    }
    check(chown_group(&st, 50) == 0, "a chown of a set-group-ID directory");

    snprintf(path, sizeof(path), "%s/file", dir);
    chown_overlay_creator_t creator = chown_overlay_creator_at(AT_FDCWD, path);
    struct stat made = host_file(6, geteuid(), member);
    finish_create(&made, &creator);
    check(shows(made, euid, 50), "a file in it takes the group it shows");
    chown_overlay_clear(1, 6);

    creator = chown_overlay_creator_at(dirfd, "file//");
    check(creator.gid == 50, "also by a descriptor of the directory");
    chown_overlay_creator_done(&creator);

    chmod(dir, 0700);
    creator = chown_overlay_creator_at(dirfd, "file");
    check(creator.gid == egid, "without the bit, the creator's group");
    chown_overlay_creator_done(&creator);
    chown_overlay_clear((uint64_t) st.st_dev, (uint64_t) st.st_ino);

    /* With the launch ids and no record in the table, only a directory whose
     * group the file would not show needs one.
     */
    chmod(dir, 02700);
    chown(dir, (uid_t) -1, getegid());
    chmod(dir, 02700);
    uint32_t uid = euid, gid = egid;
    euid = LAUNCH_UID;
    egid = LAUNCH_GID;
    creator = chown_overlay_creator_at(dirfd, "file");
    check(!creator.record, "one of the host user needs no record");
    chown_overlay_creator_done(&creator);
    dir_uid_offset = 1;
    creator = chown_overlay_creator_at(dirfd, "file");
    made = host_file(6, geteuid(), getegid());
    finish_create(&made, &creator);
    check(shows(made, LAUNCH_UID, getegid()),
          "a file in one of another user takes its group");
    chown_overlay_clear(1, 6);
    dir_uid_offset = 0;
    euid = uid;
    egid = gid;
    close(dirfd);
    rmdir(dir);
}

/* A record outlives its file when another process removes it, and a host that
 * reuses inode numbers, as FAT does, puts the next file there.
 */
static void test_reused_inode(void)
{
    struct stat st = host_file(5, geteuid(), getegid());
    chown_overlay_creator_t other = chown_overlay_creator();
    finish_create(&st, &other);
    check(shows(st, euid, egid), "a file shows its creator");

    euid = LAUNCH_UID;
    egid = LAUNCH_GID;
    chown_overlay_creator_t launch = chown_overlay_creator();
    finish_create(&st, &launch);
    check(shows(st, LAUNCH_UID, LAUNCH_GID),
          "a new file of the launch user on its inode does not");

    struct stat chowned = host_file(7, geteuid(), getegid());
    struct stat fresh = host_file(8, geteuid(), getegid());
    chown_group(&chowned, 7);
    launch = chown_overlay_creator();
    size_t before = write_locks;
    finish_create(&fresh, &launch);
    check(launch.record && write_locks == before,
          "one on an inode with no entry does not lock out stat");
    chown_overlay_clear(1, 7);
    check(!chown_overlay_creator().record,
          "with an empty table the launch user takes no such step");
    euid = other.uid;
    egid = other.gid;
}

static int chown_both(const struct stat *st, uint32_t uid, uint32_t gid)
{
    uint32_t base_uid, base_gid;
    chown_overlay_base_owner(st, &base_uid, &base_gid);
    return chown_overlay_set((uint64_t) st->st_dev, (uint64_t) st->st_ino, uid,
                             gid, base_uid, base_gid);
}

/* Another thread can chown a new file before the creating thread records its
 * owner. The chown is the later of the two on Linux, so it stays.
 */
static void test_chown_during_create(void)
{
    struct stat st = host_file(9, geteuid(), getegid());
    chown_overlay_creator_t creator = chown_overlay_creator();
    check(chown_both(&st, 7, 8) == 0, "a chown runs while a create does");
    finish_create(&st, &creator);
    check(shows(st, 7, 8), "and stays when the creator is recorded");

    creator = chown_overlay_creator();
    finish_create(&st, &creator);
    check(shows(st, euid, egid), "a chown before the create does not");

    creator = chown_overlay_creator();
    chown_group(&st, 8);
    finish_create(&st, &creator);
    check(shows(st, euid, 8), "a chown of the group leaves the creator's uid");
    chown_overlay_clear(1, 9);

    creator = chown_overlay_creator();
    chown_both(&st, LAUNCH_UID, LAUNCH_GID);
    finish_create(&st, &creator);
    check(shows(st, LAUNCH_UID, LAUNCH_GID),
          "a chown to the launch ids stays too");
    chown_overlay_clear(1, 9);

    struct stat other = host_file(10, geteuid(), getegid());
    chown_group(&other, 7);
    uint32_t uid = euid, gid = egid;
    euid = LAUNCH_UID;
    egid = LAUNCH_GID;
    creator = chown_overlay_creator();
    chown_both(&st, 7, 8);
    finish_create(&st, &creator);
    check(shows(st, 7, 8), "and one on a file the launch user creates");
    euid = uid;
    egid = gid;
    chown_overlay_clear(1, 9);
    chown_overlay_clear(1, 10);
}

/* A program that dropped root for one create and then installs as root, as apt
 * does with dpkg: a chown to the owner a file shows anyway leaves an entry only
 * while a create runs.
 */
static void test_same_owner_chowns(void)
{
    struct stat created = host_file(11, geteuid(), getegid());
    struct stat again = host_file(100, geteuid(), getegid());
    chown_overlay_creator_t creator = chown_overlay_creator();
    finish_create(&created, &creator);
    size_t before = atomic_load(&entry_count);
    for (ino_t i = 0; i < 1000; i++) {
        struct stat st = host_file(100 + i, geteuid(), getegid());
        chown_both(&st, LAUNCH_UID, LAUNCH_GID);
    }
    check(atomic_load(&entry_count) == before,
          "a chown to the owner shown adds no entry after a create");
    chown_both(&again, 7, 8);
    chown_both(&again, LAUNCH_UID, LAUNCH_GID);
    check(atomic_load(&entry_count) == before,
          "and one back to it removes the entry");

    creator = chown_overlay_creator();
    chown_overlay_creator_t second = chown_overlay_creator();
    for (ino_t i = 0; i < 1000; i++) {
        struct stat st = host_file(100 + i, geteuid(), getegid());
        chown_both(&st, LAUNCH_UID, LAUNCH_GID);
    }
    chown_both(&again, 7, 8);
    chown_overlay_clear(1, 101);
    chown_overlay_creator_done(&creator);
    check(atomic_load(&entry_count) == before + 999,
          "while a create runs each leaves one");
    stream_len = stream_pos = 0;
    bool sent = chown_overlay_send(-1) == 0;
    size_t records = 0, kept = 0;
    for (size_t at = 4 * sizeof(uint32_t); sent && at < stream_len;
         at += sizeof(overlay_wire_t)) {
        overlay_wire_t record;
        memcpy(&record, stream + at, sizeof(record));
        records++;
        kept += record.uid == LAUNCH_UID;
    }
    check(sent && records == before + 1 && kept == 0,
          "which a fork does not carry");
    free(stream);
    stream = NULL;
    chown_overlay_creator_done(&second);
    check(atomic_load(&entry_count) == before + 1 && shows(again, 7, 8),
          "and the last create to end drops them, not a real change");
    chown_overlay_clear(1, 100);
    chown_overlay_clear(1, 11);
}

/* Host root's ids own the system files, so they are not shown as the guest's.
 */
static void test_host_root(void)
{
    uid_t uid = host_uid;
    gid_t gid = host_gid;
    host_uid = 0;
    host_gid = 0;
    check(shows(host_file(6, 0, 0), 0, 0),
          "under host root a root file stays root's");
    check(!chown_overlay_creator().record,
          "and a new file takes no creator record");
    host_uid = uid;
    host_gid = gid;
}

/* New files and chown each fill their own share of the table, also in a fork
 * child, which gets the entries of both.
 */
static void test_limits(void)
{
    struct stat created = host_file(3, geteuid(), getegid());
    struct stat chowned = host_file(4, geteuid(), getegid());
    chown_overlay_creator_t creator = chown_overlay_creator();
    chown_overlay_record_creator(&created, &creator);
    chown_group(&chowned, 7);
    stream_len = stream_pos = 0;
    check(chown_overlay_send(-1) == 0 && chown_overlay_recv(-1) == 0 &&
              atomic_load(&entry_count) == 2 && created_count == 1,
          "a fork child knows which entries new files added");

    /* Made-up counts: neither list is that long. */
    struct stat next = host_file(5, geteuid(), getegid());
    atomic_store(&entry_count, 1 + CHOWN_OVERLAY_MAX_CHOWN_ENTRIES);
    check(chown_group(&next, 7) == -1, "a chown fails when its share is full");
    check(chown_both(&next, LAUNCH_UID, LAUNCH_GID) == -1,
          "also to the owner shown, which a running create could replace");
    chown_overlay_record_creator(&next, &creator);
    check(shows(next, euid, egid), "a new file is still recorded there");

    created_count = CHOWN_OVERLAY_MAX_CREATOR_ENTRIES;
    atomic_store(&entry_count, CHOWN_OVERLAY_MAX_CREATOR_ENTRIES + 1);
    next = host_file(6, geteuid(), getegid());
    chown_overlay_record_creator(&next, &creator);
    check(shows(next, LAUNCH_UID, LAUNCH_GID),
          "past its share a new file gets no creator record");
    check(chown_group(&next, 7) == 0 && shows(next, LAUNCH_UID, 7),
          "a chown is still recorded there");
    chown_overlay_creator_done(&creator);
}

int main(void)
{
    if (geteuid() == 0) {
        printf("test-chown-overlay-host: SKIP (the rule is off for root)\n");
        return 0;
    }
    chown_overlay_set_owner(LAUNCH_UID, LAUNCH_GID);
    test_shared_group();
    test_other_group();
    test_many_groups();
    test_table_grows();
    test_set_group_id_dir();
    test_reused_inode();
    test_chown_during_create();
    test_host_root();
    test_same_owner_chowns();
    test_limits();
    check(atomic_load(&creates_running) == 0, "every create ended");
    printf("test-chown-overlay-host: %s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
