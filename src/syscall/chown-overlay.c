/*
 * Virtual chown overlay (fakeroot-style)
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <pwd.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "debug/log.h"
#include "runtime/fork-state.h"
#include "syscall/chown-overlay.h"
#include "syscall/proc.h"
#include "syscall/synth-dev.h"

/* Open-chained hash table on (dev, ino). The stat fast path has to stay cheap,
 * so an atomic entry counter lets chown_overlay_apply skip the lock entirely
 * when nothing has been recorded yet (the common case before any guest chown).
 * Once the table is non-empty, readers (apply, send) take the lock in shared
 * mode and writers (set, clear, recv) take it exclusively, so stat-heavy
 * workloads scale across vCPU threads instead of serializing on a global mutex.
 * The bucket array starts at this many lists and doubles when the entries
 * outnumber them (insert_locked), so a list stays about one entry long.
 */
#define CHOWN_OVERLAY_MIN_BUCKETS 512u

/* The most entries new files and chown add, each counted apart so that neither
 * takes the other's room: a run that creates more files than that under
 * ELFUSE_FAKEROOT_EXEC, one record each, or a chown-heavy install (dpkg).
 */
#define CHOWN_OVERLAY_MAX_CREATOR_ENTRIES (1u << 20)
#define CHOWN_OVERLAY_MAX_CHOWN_ENTRIES (1u << 20)

/* Wire-format guardrail. 24 bytes per record (dev, ino, uid, gid), so the cap
 * bounds the recv-side allocation regardless of what the IPC stream claims, and
 * is small enough that a corrupted count cannot allocate gigabytes. The table
 * itself stops there too, or every later fork would fail.
 */
#define CHOWN_OVERLAY_MAX_ENTRIES \
    (CHOWN_OVERLAY_MAX_CREATOR_ENTRIES + CHOWN_OVERLAY_MAX_CHOWN_ENTRIES)

typedef struct overlay_entry {
    struct overlay_entry *next;
    uint64_t dev;
    uint64_t ino;
    uint32_t uid;
    uint32_t gid;

    /* chown_count when a chown last set each field, 0 when none did here. */
    uint64_t uid_chowned;
    uint64_t gid_chowned;

    /* Whether a new file added the entry, not a chown. A later change of the
     * ids by the other leaves it in the share it was added to.
     */
    bool created;

    /* Links of the kept list; kept_link is NULL for an entry not on it. */
    struct overlay_entry *kept_next;
    struct overlay_entry **kept_link;
} overlay_entry_t;

static overlay_entry_t *min_buckets[CHOWN_OVERLAY_MIN_BUCKETS];

/* min_buckets, or a larger array from calloc. The count is a power of two. Both
 * change only under overlay_lock held exclusively.
 */
static overlay_entry_t **buckets = min_buckets;
static size_t bucket_count = CHOWN_OVERLAY_MIN_BUCKETS;
static pthread_rwlock_t overlay_lock = PTHREAD_RWLOCK_INITIALIZER;
static _Atomic size_t entry_count = 0;

/* How many of them have created set. Only under overlay_lock. */
static size_t created_count = 0;

/* The chowns recorded so far. A create reads it first and records the new
 * file's owner after, so a field with a later count was set by another thread
 * in between, and an earlier one belongs to an old file on the same inode.
 * Changes only under overlay_lock held exclusively.
 */
static _Atomic uint64_t chown_count = 0;

/* Creates running now that may record an owner: chown_overlay_creator adds one,
 * chown_overlay_creator_done takes it away.
 */
static _Atomic size_t creates_running = 0;

/* The entries that show what their file shows without one. A chown leaves such
 * an entry while a create runs, whose record would replace the chown otherwise.
 * The list changes only under overlay_lock held exclusively.
 *
 * A chown adds to kept_count and then reads creates_running, the end of a
 * create does the two in the other order, both seq_cst: one of them sees the
 * other and drops the list.
 */
static overlay_entry_t *kept_entries = NULL;
static _Atomic size_t kept_count = 0;

/* fnv-1a-style mix; (dev, ino) is unique per host file but ino values cluster
 * low so spread before masking.
 */
static size_t bucket_index(uint64_t dev, uint64_t ino)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    h = (h ^ dev) * 0x100000001b3ULL;
    h = (h ^ ino) * 0x100000001b3ULL;
    return (size_t) (h ^ (h >> 32)) & (bucket_count - 1);
}

static overlay_entry_t *find_locked(uint64_t dev, uint64_t ino)
{
    size_t idx = bucket_index(dev, ino);
    for (overlay_entry_t *e = buckets[idx]; e; e = e->next) {
        if (e->dev == dev && e->ino == ino)
            return e;
    }
    return NULL;
}

static void keep_locked(overlay_entry_t *e)
{
    if (e->kept_link)
        return;
    e->kept_next = kept_entries;
    e->kept_link = &kept_entries;
    if (kept_entries)
        kept_entries->kept_link = &e->kept_next;
    kept_entries = e;
    atomic_fetch_add_explicit(&kept_count, 1, memory_order_seq_cst);
}

static void unkeep_locked(overlay_entry_t *e)
{
    if (!e->kept_link)
        return;
    *e->kept_link = e->kept_next;
    if (e->kept_next)
        e->kept_next->kept_link = e->kept_link;
    e->kept_link = NULL;
    atomic_fetch_sub_explicit(&kept_count, 1, memory_order_relaxed);
}

static void remove_locked(uint64_t dev, uint64_t ino)
{
    size_t idx = bucket_index(dev, ino);
    overlay_entry_t **prev = &buckets[idx];
    for (overlay_entry_t *e = *prev; e; prev = &e->next, e = e->next) {
        if (e->dev == dev && e->ino == ino) {
            *prev = e->next;
            unkeep_locked(e);
            created_count -= e->created;
            free(e);
            atomic_fetch_sub_explicit(&entry_count, 1, memory_order_release);
            break;
        }
    }
}

/* Drop the kept entries once no create runs that could still need one. */
static void drop_kept_locked(void)
{
    if (atomic_load_explicit(&creates_running, memory_order_seq_cst) != 0)
        return;
    while (kept_entries)
        remove_locked(kept_entries->dev, kept_entries->ino);
}

static void clear_all_locked(void)
{
    for (size_t i = 0; i < bucket_count; i++) {
        overlay_entry_t *e = buckets[i];
        while (e) {
            overlay_entry_t *next = e->next;
            free(e);
            e = next;
        }
        buckets[i] = NULL;
    }
    kept_entries = NULL;
    atomic_store_explicit(&kept_count, 0, memory_order_relaxed);
    created_count = 0;
    atomic_store_explicit(&entry_count, 0, memory_order_release);
}

/* Double the bucket array. Without memory for it the lists get longer instead.
 */
static void grow_locked(void)
{
    size_t old_count = bucket_count;
    overlay_entry_t **old = buckets;
    overlay_entry_t **grown = calloc(old_count * 2, sizeof(*grown));
    if (!grown)
        return;

    buckets = grown;
    bucket_count = old_count * 2;
    for (size_t i = 0; i < old_count; i++) {
        overlay_entry_t *e = old[i];
        while (e) {
            overlay_entry_t *next = e->next;
            size_t idx = bucket_index(e->dev, e->ino);
            e->next = buckets[idx];
            buckets[idx] = e;
            e = next;
        }
    }
    if (old != min_buckets)
        free(old);
}

/* Add an entry for (dev, ino), which has none. Returns NULL without memory. */
static overlay_entry_t *insert_locked(uint64_t dev,
                                      uint64_t ino,
                                      uint32_t uid,
                                      uint32_t gid,
                                      bool created)
{
    overlay_entry_t *e = calloc(1, sizeof(*e));
    if (!e)
        return NULL;
    if (atomic_load_explicit(&entry_count, memory_order_relaxed) >=
        bucket_count)
        grow_locked();

    size_t idx = bucket_index(dev, ino);
    *e = (overlay_entry_t) {.next = buckets[idx],
                            .dev = dev,
                            .ino = ino,
                            .uid = uid,
                            .gid = gid,
                            .created = created};
    buckets[idx] = e;
    created_count += created;
    atomic_fetch_add_explicit(&entry_count, 1, memory_order_release);
    return e;
}

/* Whether an entry with these ids shows what the file shows without one. */
static bool same_owner(uint32_t uid,
                       uint32_t gid,
                       uint32_t base_uid,
                       uint32_t base_gid)
{
    return (uid == (uint32_t) -1 || uid == base_uid) &&
           (gid == (uint32_t) -1 || gid == base_gid);
}

int chown_overlay_set(uint64_t dev,
                      uint64_t ino,
                      uint32_t new_owner,
                      uint32_t new_group,
                      uint32_t cur_uid,
                      uint32_t cur_gid)
{
    if (new_owner == (uint32_t) -1 && new_group == (uint32_t) -1)
        return 0;

    int rc = 0;

    pthread_rwlock_wrlock(&overlay_lock);

    overlay_entry_t *e = find_locked(dev, ino);
    if (!e) {
        bool same = same_owner(new_owner, new_group, cur_uid, cur_gid);
        if (same &&
            atomic_load_explicit(&creates_running, memory_order_seq_cst) == 0)
            goto out;

        /* Initialise with the sentinel (uint32_t)-1, meaning "no override
         * recorded for this field yet". The apply path skips sentinel fields,
         * so a partial chown that only touches one of uid/gid does not corrupt
         * the other field with a stale physical host value.
         */
        if (atomic_load_explicit(&entry_count, memory_order_relaxed) -
                created_count <
            CHOWN_OVERLAY_MAX_CHOWN_ENTRIES)
            e = insert_locked(dev, ino, (uint32_t) -1, (uint32_t) -1, false);
        if (!e) {
            /* Without an entry the file shows the same owner already, but a
             * create still running can record its own ids over it.
             */
            rc = same && atomic_load_explicit(&creates_running,
                                              memory_order_seq_cst) == 0
                     ? 0
                     : -1;
            goto out;
        }
    }

    uint64_t now =
        atomic_fetch_add_explicit(&chown_count, 1, memory_order_release) + 1;

    /* Linux chown semantic: -1 means "do not change this field". */
    if (new_owner != (uint32_t) -1) {
        e->uid = new_owner;
        e->uid_chowned = now;
    }
    if (new_group != (uint32_t) -1) {
        e->gid = new_group;
        e->gid_chowned = now;
    }

    if (same_owner(e->uid, e->gid, cur_uid, cur_gid))
        keep_locked(e);
    else
        unkeep_locked(e);
    drop_kept_locked();

out:
    pthread_rwlock_unlock(&overlay_lock);
    return rc;
}

void chown_overlay_clear(uint64_t dev, uint64_t ino)
{
    /* Most files have no entry, so look under the shared lock first: a create
     * or an unlink then does not hold up every concurrent stat.
     */
    if (!chown_overlay_recorded(dev, ino))
        return;

    pthread_rwlock_wrlock(&overlay_lock);

    remove_locked(dev, ino);

    pthread_rwlock_unlock(&overlay_lock);
}

bool chown_overlay_empty(void)
{
    return atomic_load_explicit(&entry_count, memory_order_acquire) == 0;
}

bool chown_overlay_recorded(uint64_t dev, uint64_t ino)
{
    if (chown_overlay_empty())
        return false;

    pthread_rwlock_rdlock(&overlay_lock);
    bool found = find_locked(dev, ino) != NULL;
    pthread_rwlock_unlock(&overlay_lock);
    return found;
}

/* The host euid and egid elfuse runs under, read once. macOS makes elfuse the
 * owner of every file it creates; the group is the directory's.
 */
static pthread_once_t host_ids_once = PTHREAD_ONCE_INIT;
static uid_t host_uid;
static gid_t host_gid;

/* The groups the host user is in, which are the ones it can give a file. -1
 * when they could not be read. getgroups stops at NGROUPS_MAX.
 */
static gid_t host_groups[NGROUPS_MAX];
static int host_group_count;

/* All of them, for a user getgroups may not list in full. Read only when a file
 * in a group missing from host_groups turns up: the lookup asks another process
 * and takes about 1 ms. -1 when it failed.
 */
static pthread_once_t all_host_groups_once = PTHREAD_ONCE_INIT;
static int *all_host_groups;
static int all_host_group_count = -1;

/* The guest's ids at launch, which the host user's ids are shown as. Written
 * before any guest code runs (chown_overlay_set_owner at launch,
 * chown_overlay_recv in a fork child) and only read after that, so no lock.
 */
static uint32_t owner_uid;
static uint32_t owner_gid;

static void host_ids_init(void)
{
    host_uid = geteuid();
    host_gid = getegid();
    host_group_count = getgroups(NGROUPS_MAX, host_groups);
}

static void all_host_groups_init(void)
{
    char buf[4096];
    struct passwd pw, *found = NULL;
    if (getpwuid_r(host_uid, &pw, buf, sizeof(buf), &found) != 0 || !found)
        return;

    /* getgrouplist only says that the list did not fit, not its length. */
    for (int size = 64; size <= 65536; size *= 2) {
        int *grown = realloc(all_host_groups, (size_t) size * sizeof(*grown));
        if (!grown)
            return;
        all_host_groups = grown;
        int count = size;
        if (getgrouplist(pw.pw_name, (int) host_gid, all_host_groups, &count) ==
            0) {
            all_host_group_count = count;
            return;
        }
    }
}

/* Whether the host user is in group gid, or that is not known. */
static bool host_user_may_be_in(gid_t gid)
{
    if (host_group_count < 0)
        return true;
    for (int i = 0; i < host_group_count; i++) {
        if (host_groups[i] == gid)
            return true;
    }
    if (host_group_count < NGROUPS_MAX)
        return false;

    int saved_errno = errno;
    pthread_once(&all_host_groups_once, all_host_groups_init);
    errno = saved_errno;
    for (int i = 0; i < all_host_group_count; i++) {
        if ((gid_t) all_host_groups[i] == gid)
            return true;
    }
    return all_host_group_count < 0;
}

/* Whether a file of the host user shows the guest's group in place of its own:
 * that is the host user's own group, or one the host user is not in and so
 * cannot have chosen. macOS gave the file that one from its directory, as wheel
 * in /tmp, where Linux gives the creator's. A group the host user is in may
 * have been chosen, by the guest too, and stays. So does the group of a device,
 * such as tty on the user's terminal: the guest cannot have made it.
 */
static bool group_shows_as_owner(const struct stat *st)
{
    return !S_ISCHR(st->st_mode) && !S_ISBLK(st->st_mode) &&
           (st->st_gid == host_gid || !host_user_may_be_in(st->st_gid));
}

void chown_overlay_set_owner(uint32_t uid, uint32_t gid)
{
    owner_uid = uid;
    owner_gid = gid;
}

/* Whether the default rule of chown_overlay_apply covers st. Not when elfuse
 * runs as host root, whose ids own the system files and must not become the
 * guest's (a root-owned setuid image would stop raising the euid), and not for
 * an inode an emulation layer made up: a FUSE inode carries the daemon's ids, a
 * /proc one, a dma-buf and a fence the guest's own, and a USB or /dev/dri one
 * root's. The /dev/pts/N stat procemu makes up carries st_dev 0, the guest's
 * uid and the group tty; macOS gives a pipe and an internet socket st_dev 0
 * too, with the host user's ids.
 */
static bool default_rule_covers(const struct stat *st)
{
    pthread_once(&host_ids_once, host_ids_init);
    return host_uid != 0 &&
           (st->st_dev != 0 || S_ISFIFO(st->st_mode) ||
            S_ISSOCK(st->st_mode)) &&
           st->st_dev != (dev_t) FUSE_FAKE_DEV &&
           st->st_dev != PROC_SYNTH_DEV && st->st_dev != USB_SYNTH_DEV &&
           st->st_dev != RENDER_SYNTH_DEV && st->st_dev != RENDER_ANON_DEV &&
           st->st_dev != SOUND_SYNTH_DEV;
}

void chown_overlay_base_owner(const struct stat *host_st,
                              uint32_t *uid,
                              uint32_t *gid)
{
    /* The group only on the host user's own files: every macOS account has
     * staff as its group, so the gid alone would cover other users' files too.
     */
    bool own = default_rule_covers(host_st) && host_st->st_uid == host_uid;
    *uid = own ? owner_uid : (uint32_t) host_st->st_uid;
    *gid = own && group_shows_as_owner(host_st) ? owner_gid
                                                : (uint32_t) host_st->st_gid;
}

static void begin_recorded_create(void)
{
    atomic_fetch_add_explicit(&creates_running, 1, memory_order_seq_cst);
}

chown_overlay_creator_t chown_overlay_creator(void)
{
    pthread_once(&host_ids_once, host_ids_init);
    chown_overlay_creator_t creator = {
        .uid = proc_get_euid(),
        .gid = proc_get_egid(),
        .chowns = atomic_load_explicit(&chown_count, memory_order_acquire),
    };
    creator.record =
        host_uid != 0 && (creator.uid != owner_uid ||
                          creator.gid != owner_gid || !chown_overlay_empty());
    if (creator.record)
        begin_recorded_create();
    return creator;
}

/* stat the directory that dirfd/path names an entry of. */
static int stat_parent(int dirfd, const char *path, struct stat *st)
{
    size_t len = strlen(path);
    while (len > 0 && path[len - 1] == '/')
        len--;
    while (len > 0 && path[len - 1] != '/')
        len--;
    if (len == 0)
        return fstatat(dirfd, ".", st, 0);

    char dir[PATH_MAX];
    if (len >= sizeof(dir)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(dir, path, len);
    dir[len] = '\0';
    return fstatat(dirfd, dir, st, 0);
}

chown_overlay_creator_t chown_overlay_creator_at(int dirfd, const char *path)
{
    chown_overlay_creator_t creator = chown_overlay_creator();
    struct stat st;

    /* inode_init_owner in Linux: a file made in a set-group-ID directory gets
     * the directory's group in place of the creator's.
     */
    if (host_uid == 0 || stat_parent(dirfd, path, &st) != 0 ||
        !(st.st_mode & S_ISGID))
        return creator;

    /* What the file shows without a record: macOS gives it the directory's
     * group and the host user as owner. In a directory of another user that can
     * be the launch group where the directory shows its own.
     */
    uint32_t base_uid, base_gid;
    struct stat made = {
        .st_dev = st.st_dev, .st_uid = host_uid, .st_gid = st.st_gid};
    chown_overlay_base_owner(&made, &base_uid, &base_gid);

    chown_overlay_apply(&st);
    creator.gid = st.st_gid;
    creator.gid_from_dir = true;
    if (!creator.record && creator.gid != base_gid) {
        creator.record = true;
        begin_recorded_create();
    }
    return creator;
}

void chown_overlay_creator_done(const chown_overlay_creator_t *creator)
{
    if (!creator->record ||
        atomic_fetch_sub_explicit(&creates_running, 1, memory_order_seq_cst) !=
            1 ||
        atomic_load_explicit(&kept_count, memory_order_seq_cst) == 0)
        return;

    int saved_errno = errno;
    pthread_rwlock_wrlock(&overlay_lock);
    drop_kept_locked();
    pthread_rwlock_unlock(&overlay_lock);
    errno = saved_errno;
}

/* Give a file just created the owner uid and gid, -1 for the one it shows with
 * no entry. An entry left on its inode is replaced, except a field with a chown
 * past the first chowns ones: another thread has changed the new file already.
 *
 * The file exists: failing the call would leave it behind with an error, so
 * without a record it shows the default owner instead. Logged once, since a
 * full table fails every later create the same way.
 */
static void record_new_file(const struct stat *host_st,
                            uint32_t uid,
                            uint32_t gid,
                            uint64_t chowns)
{
    static _Atomic bool logged;
    uint64_t dev = (uint64_t) host_st->st_dev;
    uint64_t ino = (uint64_t) host_st->st_ino;
    uint32_t base_uid, base_gid;
    chown_overlay_base_owner(host_st, &base_uid, &base_gid);

    /* Most new files of the launch user have no entry to replace: look under
     * the shared lock first, as chown_overlay_clear does.
     */
    if (same_owner(uid, gid, base_uid, base_gid) &&
        !chown_overlay_recorded(dev, ino))
        return;

    bool failed = false;
    pthread_rwlock_wrlock(&overlay_lock);
    overlay_entry_t *e = find_locked(dev, ino);
    if (e && e->uid_chowned > chowns)
        uid = e->uid;
    if (e && e->gid_chowned > chowns)
        gid = e->gid;

    if (same_owner(uid, gid, base_uid, base_gid)) {
        remove_locked(dev, ino);
    } else if (e) {
        e->uid = uid;
        e->gid = gid;
        unkeep_locked(e);
    } else {
        failed = created_count >= CHOWN_OVERLAY_MAX_CREATOR_ENTRIES ||
                 !insert_locked(dev, ino, uid, gid, true);
    }
    pthread_rwlock_unlock(&overlay_lock);

    if (failed &&
        !atomic_exchange_explicit(&logged, true, memory_order_relaxed))
        log_error(
            "chown overlay: no record for a new file, out of memory or at the "
            "cap of %u; such files show the starting user",
            CHOWN_OVERLAY_MAX_CREATOR_ENTRIES);
}

void chown_overlay_record_creator(const struct stat *host_st,
                                  const chown_overlay_creator_t *creator)
{
    /* Linux gives a new file the creator's fsuid and fsgid, which elfuse keeps
     * equal to the euid and egid. Only an id the default rule replaces is: a
     * group the host user is in, other than its own, stays, unless the
     * directory decides the group. Where the default rule is off, the file only
     * loses an old entry.
     */
    bool covered = default_rule_covers(host_st);
    uint32_t uid =
        covered && host_st->st_uid == host_uid ? creator->uid : (uint32_t) -1;
    uint32_t gid =
        covered && (creator->gid_from_dir || group_shows_as_owner(host_st))
            ? creator->gid
            : (uint32_t) -1;
    record_new_file(host_st, uid, gid, creator->chowns);
}

void chown_overlay_copy_owner(const struct stat *from,
                              const struct stat *to,
                              const chown_overlay_creator_t *creator)
{
    struct stat shown = *from;
    chown_overlay_apply(&shown);
    record_new_file(to, shown.st_uid, shown.st_gid, creator->chowns);
}

void chown_overlay_apply(struct stat *st)
{
    /* Default rule, ahead of any recorded override: what the host user owns,
     * the guest's launch user owns. Linux gives a new file its creator's ids,
     * and here every file the guest creates belongs to the host user, whose ids
     * the guest does not have. Programs that compare st_uid with geteuid()
     * refuse their own files otherwise. Fixed ids, not the caller's current
     * ones, so that the owner of a file does not depend on who calls stat; a
     * creator whose ids differ from them gets an entry at creation
     * (chown_overlay_record_creator).
     */
    uint32_t base_uid, base_gid;
    chown_overlay_base_owner(st, &base_uid, &base_gid);
    st->st_uid = base_uid;
    st->st_gid = base_gid;
    chown_overlay_apply_entry((uint64_t) st->st_dev, (uint64_t) st->st_ino, st);
}

void chown_overlay_apply_entry(uint64_t dev, uint64_t ino, struct stat *st)
{
    if (chown_overlay_empty())
        return;

    pthread_rwlock_rdlock(&overlay_lock);

    overlay_entry_t *e = find_locked(dev, ino);
    if (e) {
        /* Skip sentinel fields: (uint32_t)-1 means "no override recorded" for
         * that field, so leave the value st came with.
         */
        if (e->uid != (uint32_t) -1)
            st->st_uid = e->uid;
        if (e->gid != (uint32_t) -1)
            st->st_gid = e->gid;
    }

    pthread_rwlock_unlock(&overlay_lock);
}

/* Wire format: uint32_t owner_uid, owner_gid, count and created, followed by
 * count records of { uint64_t dev; uint64_t ino; uint32_t uid; uint32_t gid; },
 * of which the first created ones are those new files added. Matches the
 * in-memory layout so the child can install the table without an intermediate
 * translation step.
 */
typedef struct {
    uint64_t dev;
    uint64_t ino;
    uint32_t uid;
    uint32_t gid;
} overlay_wire_t;

int chown_overlay_send(int ipc_sock)
{
    /* Copy the table under the lock and write it after: the write blocks until
     * the child reads, and a create or chown on another thread would wait for
     * the lock that long.
     */
    pthread_rwlock_rdlock(&overlay_lock);

    /* The kept entries stay behind: no create runs in the child yet. */
    size_t n = atomic_load_explicit(&entry_count, memory_order_acquire) -
               atomic_load_explicit(&kept_count, memory_order_relaxed);

    /* Past the cap the child could not take the table whole (see
     * CHOWN_OVERLAY_MAX_ENTRIES). Refuse to truncate-on-success and fail the
     * fork so the caller sees the problem.
     */
    if (n > CHOWN_OVERLAY_MAX_ENTRIES) {
        pthread_rwlock_unlock(&overlay_lock);
        log_error(
            "chown overlay: %zu records of changed owners, more than the %u a "
            "fork can carry",
            n, CHOWN_OVERLAY_MAX_ENTRIES);
        return -1;
    }

    overlay_wire_t *records = NULL;
    size_t created = 0, chowned = n;
    if (n > 0) {
        records = malloc(n * sizeof(*records));
        if (!records) {
            pthread_rwlock_unlock(&overlay_lock);
            log_error("chown overlay: no memory to send %zu records to a fork",
                      n);
            return -1;
        }
        for (size_t i = 0; i < bucket_count; i++) {
            for (overlay_entry_t *e = buckets[i]; e && created < chowned;
                 e = e->next) {
                if (e->kept_link)
                    continue;
                records[e->created ? created++ : --chowned] = (overlay_wire_t) {
                    .dev = e->dev,
                    .ino = e->ino,
                    .uid = e->uid,
                    .gid = e->gid,
                };
            }
        }
    }

    pthread_rwlock_unlock(&overlay_lock);

    /* The counts cannot drift under the lock, so the copy is whole. */
    uint32_t head[4] = {owner_uid, owner_gid, (uint32_t) n, (uint32_t) created};
    int rc = -1;
    if (created == chowned &&
        fork_ipc_write_all(ipc_sock, head, sizeof(head)) == 0 &&
        (n == 0 ||
         fork_ipc_write_all(ipc_sock, records, n * sizeof(*records)) == 0))
        rc = 0;
    free(records);
    return rc;
}

int chown_overlay_recv(int ipc_sock)
{
    uint32_t head[4];
    if (fork_ipc_read_all(ipc_sock, head, sizeof(head)) < 0)
        return -1;
    uint32_t count = head[2];
    if (count > CHOWN_OVERLAY_MAX_ENTRIES || head[3] > count)
        return -1;
    chown_overlay_set_owner(head[0], head[1]);

    /* Read every record into a transient buffer before touching the live table.
     * Keeps the rwlock free for siblings during the blocking IO, and a partial
     * read just drops the buffer without leaving a half-built table behind.
     */
    overlay_wire_t *records = NULL;
    if (count > 0) {
        records = calloc(count, sizeof(*records));
        if (!records)
            return -1;
        if (fork_ipc_read_all(ipc_sock, records,
                              (size_t) count * sizeof(*records)) < 0) {
            free(records);
            return -1;
        }
    }

    pthread_rwlock_wrlock(&overlay_lock);
    clear_all_locked();

    for (uint32_t i = 0; i < count; i++) {
        if (!insert_locked(records[i].dev, records[i].ino, records[i].uid,
                           records[i].gid, i < head[3])) {
            clear_all_locked();
            pthread_rwlock_unlock(&overlay_lock);
            free(records);
            return -1;
        }
    }

    pthread_rwlock_unlock(&overlay_lock);
    free(records);
    return 0;
}
