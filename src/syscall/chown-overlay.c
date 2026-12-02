/*
 * Virtual chown overlay (fakeroot-style)
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <pthread.h>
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
 */
#define CHOWN_OVERLAY_BUCKETS 512u

/* Wire-format guardrail. 24 bytes per record (dev, ino, uid, gid), so the cap
 * bounds the recv-side allocation regardless of what the IPC stream claims. 1M
 * entries is above a chown-heavy install (dpkg) but small enough that a
 * corrupted count cannot allocate gigabytes. The table itself stops there too:
 * a run that creates more files than that under ELFUSE_FAKEROOT_EXEC, one
 * record each, would otherwise fail every later fork.
 */
#define CHOWN_OVERLAY_MAX_ENTRIES (1u << 20)

typedef struct overlay_entry {
    struct overlay_entry *next;
    uint64_t dev;
    uint64_t ino;
    uint32_t uid;
    uint32_t gid;
} overlay_entry_t;

static overlay_entry_t *buckets[CHOWN_OVERLAY_BUCKETS];
static pthread_rwlock_t overlay_lock = PTHREAD_RWLOCK_INITIALIZER;
static _Atomic size_t entry_count = 0;

/* fnv-1a-style mix; (dev, ino) is unique per host file but ino values cluster
 * low so spread before masking.
 */
static unsigned int bucket_index(uint64_t dev, uint64_t ino)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    h = (h ^ dev) * 0x100000001b3ULL;
    h = (h ^ ino) * 0x100000001b3ULL;
    return (unsigned int) ((h ^ (h >> 32)) & (CHOWN_OVERLAY_BUCKETS - 1));
}

static overlay_entry_t *find_locked(uint64_t dev, uint64_t ino)
{
    unsigned int idx = bucket_index(dev, ino);
    for (overlay_entry_t *e = buckets[idx]; e; e = e->next) {
        if (e->dev == dev && e->ino == ino)
            return e;
    }
    return NULL;
}

static void remove_locked(uint64_t dev, uint64_t ino)
{
    unsigned int idx = bucket_index(dev, ino);
    overlay_entry_t **prev = &buckets[idx];
    for (overlay_entry_t *e = *prev; e; prev = &e->next, e = e->next) {
        if (e->dev == dev && e->ino == ino) {
            *prev = e->next;
            free(e);
            atomic_fetch_sub_explicit(&entry_count, 1, memory_order_release);
            break;
        }
    }
}

static void clear_all_locked(void)
{
    for (unsigned int i = 0; i < CHOWN_OVERLAY_BUCKETS; i++) {
        overlay_entry_t *e = buckets[i];
        while (e) {
            overlay_entry_t *next = e->next;
            free(e);
            e = next;
        }
        buckets[i] = NULL;
    }
    atomic_store_explicit(&entry_count, 0, memory_order_release);
}

/* chown_overlay_set. With replace, an entry already on (dev, ino) is dropped
 * first, under the same lock hold, so no other thread sees or changes the table
 * in between. A new entry past CHOWN_OVERLAY_MAX_ENTRIES fails like a failed
 * allocation.
 */
static int overlay_set(uint64_t dev,
                       uint64_t ino,
                       uint32_t new_owner,
                       uint32_t new_group,
                       uint32_t cur_uid,
                       uint32_t cur_gid,
                       bool replace)
{
    int rc = 0;

    pthread_rwlock_wrlock(&overlay_lock);

    if (replace)
        remove_locked(dev, ino);

    overlay_entry_t *e = find_locked(dev, ino);
    if (!e) {
        uint32_t next_uid = new_owner == (uint32_t) -1 ? cur_uid : new_owner;
        uint32_t next_gid = new_group == (uint32_t) -1 ? cur_gid : new_group;
        if (next_uid == cur_uid && next_gid == cur_gid)
            goto out;

        if (atomic_load_explicit(&entry_count, memory_order_relaxed) >=
            CHOWN_OVERLAY_MAX_ENTRIES) {
            rc = -1;
            goto out;
        }
        e = calloc(1, sizeof(*e));
        if (!e) {
            rc = -1;
            goto out;
        }
        e->dev = dev;
        e->ino = ino;

        /* Initialise with the sentinel (uint32_t)-1, meaning "no override
         * recorded for this field yet". The apply path skips sentinel fields,
         * so a partial chown that only touches one of uid/gid does not corrupt
         * the other field with a stale physical host value.
         */
        e->uid = (uint32_t) -1;
        e->gid = (uint32_t) -1;
        unsigned int idx = bucket_index(dev, ino);
        e->next = buckets[idx];
        buckets[idx] = e;
        atomic_fetch_add_explicit(&entry_count, 1, memory_order_release);
    }

    /* Linux chown semantic: -1 means "do not change this field". */
    if (new_owner != (uint32_t) -1)
        e->uid = new_owner;
    if (new_group != (uint32_t) -1)
        e->gid = new_group;

    /* A sentinel field means "keep whatever cur reports". Resolve before
     * comparing so the no-op check is evaluated in the guest-virtual ID space
     * on both sides.
     */
    uint32_t effective_uid = e->uid == (uint32_t) -1 ? cur_uid : e->uid;
    uint32_t effective_gid = e->gid == (uint32_t) -1 ? cur_gid : e->gid;
    if (effective_uid == cur_uid && effective_gid == cur_gid)
        remove_locked(dev, ino);

out:
    pthread_rwlock_unlock(&overlay_lock);
    return rc;
}

int chown_overlay_set(uint64_t dev,
                      uint64_t ino,
                      uint32_t new_owner,
                      uint32_t new_group,
                      uint32_t cur_uid,
                      uint32_t cur_gid)
{
    return overlay_set(dev, ino, new_owner, new_group, cur_uid, cur_gid, false);
}

void chown_overlay_clear(uint64_t dev, uint64_t ino)
{
    /* Skipping the lock when the table is empty saves one rwlock op when no
     * overrides exist.
     */
    if (atomic_load_explicit(&entry_count, memory_order_acquire) == 0)
        return;

    pthread_rwlock_wrlock(&overlay_lock);

    remove_locked(dev, ino);

    pthread_rwlock_unlock(&overlay_lock);
}

/* The host euid and egid elfuse runs under, read once. macOS makes elfuse the
 * owner of every file it creates; the group is the directory's, which is the
 * host egid only in a directory of that group.
 */
static pthread_once_t host_ids_once = PTHREAD_ONCE_INIT;
static uid_t host_uid;
static gid_t host_gid;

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
 * /proc one the guest's own, and a USB one root's. The /dev/pts/N stat procemu
 * makes up carries st_dev 0, none of those ids, so the rule still covers it.
 */
static bool default_rule_covers(const struct stat *st)
{
    pthread_once(&host_ids_once, host_ids_init);
    return host_uid != 0 && st->st_dev != (dev_t) FUSE_FAKE_DEV &&
           st->st_dev != PROC_SYNTH_DEV && st->st_dev != USB_SYNTH_DEV;
}

void chown_overlay_base_owner(const struct stat *host_st,
                              uint32_t *uid,
                              uint32_t *gid)
{
    bool covered = default_rule_covers(host_st);
    *uid = covered && host_st->st_uid == host_uid ? owner_uid
                                                  : (uint32_t) host_st->st_uid;
    *gid = covered && host_st->st_gid == host_gid ? owner_gid
                                                  : (uint32_t) host_st->st_gid;
}

bool chown_overlay_creator_differs(void)
{
    pthread_once(&host_ids_once, host_ids_init);
    return host_uid != 0 &&
           (proc_get_euid() != owner_uid || proc_get_egid() != owner_gid);
}

void chown_overlay_record_creator(const struct stat *host_st)
{
    uint64_t dev = (uint64_t) host_st->st_dev;
    uint64_t ino = (uint64_t) host_st->st_ino;

    /* An entry left from an inode the host reused belongs to another file, so
     * it goes here, and in the overlay_set below.
     */
    if (!default_rule_covers(host_st)) {
        chown_overlay_clear(dev, ino);
        return;
    }

    /* Linux gives a new file the creator's fsuid and fsgid, which elfuse keeps
     * equal to the euid and egid. Only an id the host user holds is replaced: a
     * group other than the host user's, which macOS took from the directory,
     * stays.
     */
    uint32_t base_uid, base_gid;
    chown_overlay_base_owner(host_st, &base_uid, &base_gid);
    uint32_t uid =
        host_st->st_uid == host_uid ? proc_get_euid() : (uint32_t) -1;
    uint32_t gid =
        host_st->st_gid == host_gid ? proc_get_egid() : (uint32_t) -1;

    /* The file exists already: failing the call would leave it behind with an
     * error, so without a record it shows the launch owner instead. Logged
     * once, since a full table fails every later create the same way.
     */
    static _Atomic bool logged;
    if (overlay_set(dev, ino, uid, gid, base_uid, base_gid, true) < 0 &&
        !atomic_exchange_explicit(&logged, true, memory_order_relaxed))
        log_error(
            "chown overlay: no record for a new file, out of memory or at the "
            "cap of %u; such files show the starting user",
            CHOWN_OVERLAY_MAX_ENTRIES);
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
    if (default_rule_covers(st)) {
        if (st->st_uid == host_uid)
            st->st_uid = owner_uid;
        if (st->st_gid == host_gid)
            st->st_gid = owner_gid;
    }

    if (atomic_load_explicit(&entry_count, memory_order_acquire) == 0)
        return;

    pthread_rwlock_rdlock(&overlay_lock);

    overlay_entry_t *e =
        find_locked((uint64_t) st->st_dev, (uint64_t) st->st_ino);
    if (e) {
        /* Skip sentinel fields: (uint32_t)-1 means "no override recorded" for
         * that field, so leave the value the default rule gave.
         */
        if (e->uid != (uint32_t) -1)
            st->st_uid = e->uid;
        if (e->gid != (uint32_t) -1)
            st->st_gid = e->gid;
    }

    pthread_rwlock_unlock(&overlay_lock);
}

/* Wire format: uint32_t owner_uid, owner_gid and count, followed by count
 * records of { uint64_t dev; uint64_t ino; uint32_t uid; uint32_t gid; }.
 * Matches the in-memory layout so the child can install the table without an
 * intermediate translation step.
 */
typedef struct {
    uint64_t dev;
    uint64_t ino;
    uint32_t uid;
    uint32_t gid;
} overlay_wire_t;

int chown_overlay_send(int ipc_sock)
{
    pthread_rwlock_rdlock(&overlay_lock);

    size_t n = atomic_load_explicit(&entry_count, memory_order_acquire);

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
    uint32_t count = (uint32_t) n;

    uint32_t head[3] = {owner_uid, owner_gid, count};
    if (fork_ipc_write_all(ipc_sock, head, sizeof(head)) < 0) {
        pthread_rwlock_unlock(&overlay_lock);
        return -1;
    }
    if (count == 0) {
        pthread_rwlock_unlock(&overlay_lock);
        return 0;
    }

    uint32_t emitted = 0;
    for (unsigned int i = 0; i < CHOWN_OVERLAY_BUCKETS; i++) {
        for (overlay_entry_t *e = buckets[i]; e; e = e->next) {
            overlay_wire_t w = {
                .dev = e->dev,
                .ino = e->ino,
                .uid = e->uid,
                .gid = e->gid,
            };
            if (fork_ipc_write_all(ipc_sock, &w, sizeof(w)) < 0) {
                pthread_rwlock_unlock(&overlay_lock);
                return -1;
            }
            emitted++;
        }
    }

    /* entry_count under the rwlock cannot drift; emitted must equal the count
     * we wrote.
     */
    int rc = (emitted == count) ? 0 : -1;
    pthread_rwlock_unlock(&overlay_lock);
    return rc;
}

int chown_overlay_recv(int ipc_sock)
{
    uint32_t head[3];
    if (fork_ipc_read_all(ipc_sock, head, sizeof(head)) < 0)
        return -1;
    uint32_t count = head[2];
    if (count > CHOWN_OVERLAY_MAX_ENTRIES)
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
        overlay_entry_t *e = calloc(1, sizeof(*e));
        if (!e) {
            clear_all_locked();
            pthread_rwlock_unlock(&overlay_lock);
            free(records);
            return -1;
        }
        e->dev = records[i].dev;
        e->ino = records[i].ino;
        e->uid = records[i].uid;
        e->gid = records[i].gid;
        unsigned int idx = bucket_index(e->dev, e->ino);
        e->next = buckets[idx];
        buckets[idx] = e;
        atomic_fetch_add_explicit(&entry_count, 1, memory_order_release);
    }

    pthread_rwlock_unlock(&overlay_lock);
    free(records);
    return 0;
}
