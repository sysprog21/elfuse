/*
 * FUSE session reuse: a closed daemon whose files are still open must not pin a
 * session slot, and an open failure of /dev/fuse keeps its errno.
 *
 * A session is referenced by its /dev/fuse fd, by each live mount and by each
 * open FUSE file fd. With a fixed table of eight sessions, a daemon that
 * restarted while consumers kept old files open ran out of slots: the ninth
 * open("/dev/fuse") failed with EPERM (fuse_proc_open's -1 was returned as the
 * syscall result) until the held files closed.
 *
 *   rounds  Twelve rounds each open /dev/fuse, mount it, open a file under the
 *           mount and keep that fd, then close /dev/fuse to simulate the
 *           daemon exiting. Every round has to succeed, and a read on the old
 *           file has to report ENOTCONN instead of reaching the dead daemon.
 *           Mount directories are created under ELFUSE_FUSE_SESSION_SCRATCH
 *           (the make recipe removes that tree); they cannot be rmdir'd from
 *           the guest because a closed mount path stays a tombstone.
 *   fdtable The guest descriptor table is full, so opening /dev/fuse has to
 *           fail with EMFILE, the errno the descriptor allocator set, not
 *           EPERM.
 *   limit   The guest holds FUSE_MAX_SESSIONS /dev/fuse fds, so the next open
 *           must fail with ENFILE without consuming a guest descriptor; after
 *           closing one held fd, the next open succeeds.
 *   closeopen The daemon closes /dev/fuse instead of answering FUSE_OPEN, so
 *           the open fails with ENOTCONN and its node-ref drop runs after the
 *           held-lookup table is already freed.
 *   race    Two threads repeatedly mount and close sessions on reused fd
 *           numbers. Held files from earlier mounts must read ENOTCONN within
 *           the timeout, and fresh /dev/fuse opens must not hit ENFILE.
 *
 * Each mode is selected by argv[1] and runs in its own process, so a failure in
 * one case leaves no sessions or fds behind for the next.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "linux-fuse.h"
#include "../src/elfuse-limits.h"

#define ROUNDS 12

static const char file_data[] = "fuse session reuse\n";
static const char good_name[] = "good";
static int failures;

struct round_ctx {
    int fusefd;
    int stop_pipe[2];
    bool close_on_open;
    char mount_dir[256];
    char good_path[288];
};

static void die(const char *msg)
{
    perror(msg);
    exit(1);
}

static void fill_attr(struct fuse_attr *attr, uint64_t ino)
{
    memset(attr, 0, sizeof(*attr));
    attr->ino = ino;
    attr->uid = getuid();
    attr->gid = getgid();
    attr->blksize = 4096;
    if (ino == FUSE_ROOT_ID) {
        attr->mode = S_IFDIR | 0755;
        attr->nlink = 2;
    } else {
        attr->mode = S_IFREG | 0644;
        attr->nlink = 1;
        attr->size = sizeof(file_data) - 1;
        attr->blocks = 1;
    }
}

static void reply(int fusefd,
                  uint64_t unique,
                  int32_t error,
                  const void *payload,
                  size_t len)
{
    uint8_t buf[8192];
    struct fuse_out_header out = {
        .len = (uint32_t) (sizeof(out) + len),
        .error = error,
        .unique = unique,
    };
    memcpy(buf, &out, sizeof(out));
    if (len)
        memcpy(buf + sizeof(out), payload, len);
    if (write(fusefd, buf, sizeof(out) + len) != (ssize_t) (sizeof(out) + len))
        die("write(/dev/fuse)");
}

static void *daemon_main(void *arg)
{
    struct round_ctx *ctx = arg;
    uint8_t buf[1 << 16];
    struct pollfd pfds[2] = {
        {.fd = ctx->fusefd, .events = POLLIN},
        {.fd = ctx->stop_pipe[0], .events = POLLIN},
    };
    for (;;) {
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            die("poll(/dev/fuse)");
        }
        if (pfds[1].revents) {
            close(ctx->fusefd);
            ctx->fusefd = -1;
            return NULL;
        }
        if (!(pfds[0].revents & (POLLIN | POLLHUP | POLLERR)))
            continue;
        ssize_t nr = read(ctx->fusefd, buf, sizeof(buf));
        if (nr < 0) {
            if (errno == ENOTCONN || errno == EBADF)
                return NULL;
            die("read(/dev/fuse)");
        }
        if ((size_t) nr < sizeof(struct fuse_in_header)) {
            fprintf(stderr, "short read(/dev/fuse): %zd bytes\n", nr);
            exit(1);
        }
        struct fuse_in_header *in = (struct fuse_in_header *) buf;
        switch (in->opcode) {
        case FUSE_INIT: {
            struct fuse_init_out out = {
                .major = 7,
                .minor = 45,
                .max_readahead = 1024 * 1024,
                .max_write = 65536,
            };
            reply(ctx->fusefd, in->unique, 0, &out, sizeof(out));
            break;
        }
        case FUSE_GETATTR: {
            struct fuse_attr_out out;
            memset(&out, 0, sizeof(out));
            fill_attr(&out.attr, in->nodeid);
            reply(ctx->fusefd, in->unique, 0, &out, sizeof(out));
            break;
        }
        case FUSE_LOOKUP: {
            const char *name = (const char *) (in + 1);
            if (in->nodeid != FUSE_ROOT_ID || strcmp(name, good_name)) {
                reply(ctx->fusefd, in->unique, -ENOENT, NULL, 0);
                break;
            }
            struct fuse_entry_out out;
            memset(&out, 0, sizeof(out));
            out.nodeid = 2;
            fill_attr(&out.attr, 2);
            reply(ctx->fusefd, in->unique, 0, &out, sizeof(out));
            break;
        }
        case FUSE_OPEN: {
            if (ctx->close_on_open) {
                close(ctx->fusefd);
                ctx->fusefd = -1;
                return NULL;
            }
            struct fuse_open_out out = {.fh = 7};
            reply(ctx->fusefd, in->unique, 0, &out, sizeof(out));
            break;
        }
        case FUSE_READ: {
            struct fuse_read_in *rin = (struct fuse_read_in *) (in + 1);
            size_t total = sizeof(file_data) - 1;
            size_t avail = rin->offset < total ? total - rin->offset : 0;
            if (avail > rin->size)
                avail = rin->size;
            reply(ctx->fusefd, in->unique, 0, file_data + rin->offset, avail);
            break;
        }
        case FUSE_RELEASE:
            reply(ctx->fusefd, in->unique, 0, NULL, 0);
            break;
        case FUSE_FORGET:
        case FUSE_BATCH_FORGET:
        case FUSE_INTERRUPT:
            break;
        default:
            reply(ctx->fusefd, in->unique, -ENOSYS, NULL, 0);
            break;
        }
    }
}

/* Open /dev/fuse, start its daemon, mount it at ctx->mount_dir and open the
 * file under the mount.
 *
 * Returns the /dev/fuse fd or -1. The caller closes the /dev/fuse fd and joins
 * the daemon.
 */
static void stop_session(struct round_ctx *ctx,
                         pthread_t daemon,
                         bool signal_stop)
{
    if (signal_stop && ctx->stop_pipe[1] >= 0) {
        char byte = 1;
        while (write(ctx->stop_pipe[1], &byte, 1) < 0 && errno == EINTR)
            ;
    }
    if (ctx->stop_pipe[1] >= 0) {
        close(ctx->stop_pipe[1]);
        ctx->stop_pipe[1] = -1;
    }
    pthread_join(daemon, NULL);
    if (ctx->stop_pipe[0] >= 0) {
        close(ctx->stop_pipe[0]);
        ctx->stop_pipe[0] = -1;
    }
}

static int start_session(pthread_t *daemon, struct round_ctx *ctx, int *file_fd)
{
    ctx->stop_pipe[0] = -1;
    ctx->stop_pipe[1] = -1;
    int fusefd = open("/dev/fuse", O_RDWR);
    if (fusefd < 0) {
        fprintf(stderr, "open(/dev/fuse) failed errno=%d (%s)\n", errno,
                strerror(errno));
        return -1;
    }
    ctx->fusefd = fusefd;
    if (pipe(ctx->stop_pipe) < 0) {
        fprintf(stderr, "pipe failed errno=%d (%s)\n", errno,
                strerror(errno));
        close(fusefd);
        return -1;
    }
    int rc = pthread_create(daemon, NULL, daemon_main, ctx);
    if (rc != 0) {
        fprintf(stderr, "pthread_create failed rc=%d\n", rc);
        close(fusefd);
        close(ctx->stop_pipe[0]);
        close(ctx->stop_pipe[1]);
        return -1;
    }
    char opts[128];
    snprintf(opts, sizeof(opts), "fd=%d,rootmode=40000,user_id=%u,group_id=%u",
             fusefd, (unsigned) getuid(), (unsigned) getgid());
    if (syscall(SYS_mount, "elfuse-test", ctx->mount_dir, "fuse", 0, opts) <
        0) {
        fprintf(stderr, "mount(fuse) failed errno=%d (%s)\n", errno,
                strerror(errno));
        stop_session(ctx, *daemon, true);
        return -1;
    }
    if (ctx->close_on_open) {
        *file_fd = -1;
        return fusefd;
    }
    int fd = open(ctx->good_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open(%s) failed errno=%d (%s)\n", ctx->good_path,
                errno, strerror(errno));
        stop_session(ctx, *daemon, true);
        return -1;
    }
    *file_fd = fd;
    return fusefd;
}

/* The guest descriptor table is full: opening /dev/fuse has to fail with
 * EMFILE, the errno fuse_proc_open's descriptor allocator set.
 */
static void run_fd_table_full(void)
{
    struct rlimit old;
    if (getrlimit(RLIMIT_NOFILE, &old) < 0)
        die("getrlimit");
    struct rlimit low = {.rlim_cur = 64, .rlim_max = old.rlim_max};
    if (setrlimit(RLIMIT_NOFILE, &low) < 0)
        die("setrlimit");
    int fillers[64], n = 0;
    while (n < 64) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0)
            break;
        fillers[n++] = fd;
    }
    if (n == 64 || errno != EMFILE) {
        fprintf(stderr, "filling the fd table stopped with errno=%d\n", errno);
        failures++;
    } else {
        errno = 0;
        int fd = open("/dev/fuse", O_RDWR);
        if (fd >= 0 || errno != EMFILE) {
            fprintf(stderr,
                    "open(/dev/fuse) with full fd table returned %d errno=%d, "
                    "want errno=%d\n",
                    fd, errno, EMFILE);
            failures++;
            if (fd >= 0)
                close(fd);
        }
    }
    while (n > 0)
        close(fillers[--n]);
    if (setrlimit(RLIMIT_NOFILE, &old) < 0)
        die("setrlimit(restore)");
}

static void run_session_limit(void);

static void run_rounds(void)
{
    int held[ROUNDS];
    int lookup_fd[ROUNDS];
    struct round_ctx ctx[ROUNDS] = {0};
    int done = 0;
    const char *scratch = getenv("ELFUSE_FUSE_SESSION_SCRATCH");
    if (!scratch || !scratch[0]) {
        fprintf(stderr, "ELFUSE_FUSE_SESSION_SCRATCH unset; run via make\n");
        exit(1);
    }
    for (int r = 0; r < ROUNDS; r++) {
        snprintf(ctx[r].mount_dir, sizeof(ctx[r].mount_dir),
                 "%s/elfuse-fuse-session-%d-XXXXXX", scratch, r + 1);
        if (!mkdtemp(ctx[r].mount_dir))
            die("mkdtemp");
        snprintf(ctx[r].good_path, sizeof(ctx[r].good_path), "%s/%s",
                 ctx[r].mount_dir, good_name);
        pthread_t daemon;
        int file_fd = -1;
        int fusefd = start_session(&daemon, &ctx[r], &file_fd);
        if (fusefd < 0) {
            fprintf(stderr, "round %d: session did not start\n", r + 1);
            failures++;
            break;
        }

        /* Keep the file and an O_PATH lookup open across the daemon exit so the
         * session core stays pinned until both close.
         * fuse_release_common_locked returns at daemon_dead before
         * fuse_node_ref_drop_locked, so closing them after the ENOTCONN check
         * exercises the final session put; the drop path that runs with the
         * lookup table already freed is the open exit when the daemon dies
         * during a request wait, covered by run_daemon_close_on_open below.
         */
        int probe = open(ctx[r].good_path, O_PATH);
        if (probe < 0) {
            fprintf(stderr, "round %d: O_PATH open failed errno=%d (%s)\n",
                    r + 1, errno, strerror(errno));
            failures++;
            close(fusefd);
            pthread_join(daemon, NULL);
            close(file_fd);
            break;
        }
        char buf[64];
        ssize_t nr = read(file_fd, buf, sizeof(buf));
        if (nr != (ssize_t) (sizeof(file_data) - 1) ||
            memcmp(buf, file_data, (size_t) nr) != 0) {
            fprintf(stderr, "round %d: unexpected read payload (nr=%zd)\n",
                    r + 1, nr);
            failures++;
        }
        held[r] = file_fd;
        lookup_fd[r] = probe;
        done++;
        stop_session(&ctx[r], daemon, true); /* the daemon exits */
        if (failures)
            break;
        errno = 0;
        nr = read(file_fd, buf, sizeof(buf));
        if (nr >= 0 || errno != ENOTCONN) {
            fprintf(stderr,
                    "round %d: read on held file returned %zd errno=%d, "
                    "want ENOTCONN\n",
                    r + 1, nr, errno);
            failures++;
        }
    }
    if (done == ROUNDS && !failures)
        run_session_limit();
    for (int r = 0; r < done; r++) {
        close(held[r]);
        close(lookup_fd[r]);
    }
}

/* The daemon closes /dev/fuse instead of answering FUSE_OPEN. The open waits on
 * that request, wakes with ENOTCONN, and its error path drops the retained node
 * lookup after fuse_fd_cleanup has already freed the lookup table. The drop
 * must tolerate the NULL table instead of dereferencing it.
 */
static void run_daemon_close_on_open(void)
{
    const char *scratch = getenv("ELFUSE_FUSE_SESSION_SCRATCH");
    if (!scratch || !scratch[0]) {
        fprintf(stderr, "ELFUSE_FUSE_SESSION_SCRATCH unset; run via make\n");
        exit(1);
    }
    struct round_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.close_on_open = true;
    snprintf(ctx.mount_dir, sizeof(ctx.mount_dir),
             "%s/elfuse-fuse-close-open-XXXXXX", scratch);
    if (!mkdtemp(ctx.mount_dir))
        die("mkdtemp");
    snprintf(ctx.good_path, sizeof(ctx.good_path), "%s/%s", ctx.mount_dir,
             good_name);
    pthread_t daemon;
    int file_fd = -1;
    int fusefd = start_session(&daemon, &ctx, &file_fd);
    if (fusefd < 0) {
        fprintf(stderr, "close-on-open: session did not start\n");
        failures++;
        return;
    }
    errno = 0;
    int fd = open(ctx.good_path, O_RDONLY);
    if (fd >= 0 || errno != ENOTCONN) {
        fprintf(stderr,
                "close-on-open: open returned %d errno=%d, want ENOTCONN\n", fd,
                errno);
        failures++;
        if (fd >= 0)
            close(fd);
    }
    stop_session(&ctx, daemon, false); /* the daemon closed /dev/fuse */
}

#define RACE_THREADS 2
#define RACE_ITERS 80
#define RACE_KEEP 16

struct race_state {
    const char *scratch;
    int id;
    int held[RACE_KEEP];
    int nheld;
    int failures;
};

static void race_timeout(int sig)
{
    (void) sig;
    static const char msg[] = "race: timed out waiting for ENOTCONN\n";
    (void) write(2, msg, sizeof(msg) - 1);
    _exit(1);
}

static void *race_worker(void *arg)
{
    struct race_state *st = arg;
    for (int i = 0; i < RACE_ITERS; i++) {
        struct round_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        snprintf(ctx.mount_dir, sizeof(ctx.mount_dir),
                 "%s/elfuse-fuse-race-%d-%d-XXXXXX", st->scratch, st->id, i);
        if (!mkdtemp(ctx.mount_dir)) {
            fprintf(stderr, "race %d:%d: mkdtemp failed errno=%d\n", st->id, i,
                    errno);
            st->failures++;
            break;
        }
        snprintf(ctx.good_path, sizeof(ctx.good_path), "%s/%s",
                 ctx.mount_dir, good_name);
        pthread_t daemon;
        int file_fd = -1;
        int fusefd = start_session(&daemon, &ctx, &file_fd);
        if (fusefd < 0) {
            fprintf(stderr, "race %d:%d: session did not start\n", st->id, i);
            st->failures++;
            break;
        }
        if (i % 5 == 0 && st->nheld < RACE_KEEP)
            st->held[st->nheld++] = file_fd;
        else
            close(file_fd);
        stop_session(&ctx, daemon, true);
    }
    return NULL;
}

static void run_race(void)
{
    const char *scratch = getenv("ELFUSE_FUSE_SESSION_SCRATCH");
    if (!scratch || !scratch[0]) {
        fprintf(stderr, "ELFUSE_FUSE_SESSION_SCRATCH unset; run via make\n");
        exit(1);
    }
    signal(SIGALRM, race_timeout);
    alarm(120);
    pthread_t threads[RACE_THREADS];
    struct race_state states[RACE_THREADS];
    bool started[RACE_THREADS];
    memset(states, 0, sizeof(states));
    memset(started, 0, sizeof(started));
    for (int i = 0; i < RACE_THREADS; i++) {
        states[i].scratch = scratch;
        states[i].id = i;
        int rc = pthread_create(&threads[i], NULL, race_worker, &states[i]);
        if (rc != 0) {
            fprintf(stderr, "race: pthread_create failed rc=%d\n", rc);
            failures++;
        } else {
            started[i] = true;
        }
    }
    for (int i = 0; i < RACE_THREADS; i++)
        if (started[i])
            pthread_join(threads[i], NULL);
    for (int t = 0; t < RACE_THREADS; t++) {
        failures += states[t].failures;
        for (int h = 0; h < states[t].nheld; h++) {
            char buf[8];
            errno = 0;
            ssize_t nr = read(states[t].held[h], buf, sizeof(buf));
            if (nr >= 0 || errno != ENOTCONN) {
                fprintf(stderr,
                        "race: held file %d:%d read returned %zd errno=%d, "
                        "want ENOTCONN\n",
                        t, h, nr, errno);
                failures++;
            }
            close(states[t].held[h]);
        }
    }
    int fresh[8];
    int opened = 0;
    for (int i = 0; i < 8; i++) {
        errno = 0;
        int fd = open("/dev/fuse", O_RDWR);
        if (fd < 0) {
            fprintf(stderr,
                    "race: final open %d failed errno=%d (%s), want success\n",
                    i + 1, errno, strerror(errno));
            failures++;
            break;
        }
        fresh[opened++] = fd;
    }
    for (int i = 0; i < opened; i++)
        close(fresh[i]);
    alarm(0);
}

static void run_session_limit(void)
{
    enum { MAX_SESSIONS = FUSE_MAX_SESSIONS };
    int held[MAX_SESSIONS];
    int opened = 0;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        held[i] = open("/dev/fuse", O_RDWR);
        if (held[i] < 0) {
            fprintf(stderr,
                    "session limit: open %d of %d failed errno=%d (%s)\n",
                    i + 1, MAX_SESSIONS, errno, strerror(errno));
            failures++;
            break;
        }
        opened++;
    }
    if (opened == MAX_SESSIONS) {
        int probe = open("/dev/null", O_RDONLY);
        if (probe < 0)
            die("session limit: open(/dev/null)");
        close(probe);
        errno = 0;
        int extra = open("/dev/fuse", O_RDWR);
        if (extra >= 0 || errno != ENFILE) {
            fprintf(stderr,
                    "session limit: open past cap returned %d errno=%d, want "
                    "ENFILE\n",
                    extra, errno);
            failures++;
            if (extra >= 0)
                close(extra);
        }
        int after = open("/dev/null", O_RDONLY);
        if (after != probe) {
            fprintf(stderr,
                    "session limit: refused open consumed a descriptor "
                    "(next fd %d, want %d)\n",
                    after, probe);
            failures++;
        }
        if (after >= 0)
            close(after);
        close(held[0]);
        held[0] = -1;
        errno = 0;
        int again = open("/dev/fuse", O_RDWR);
        if (again < 0) {
            fprintf(stderr,
                    "session limit: open after close failed errno=%d (%s)\n",
                    errno, strerror(errno));
            failures++;
        } else {
            close(again);
        }
    }
    for (int i = 0; i < opened; i++) {
        if (held[i] >= 0)
            close(held[i]);
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s rounds|fdtable|limit|closeopen|race\n",
                argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "rounds"))
        run_rounds();
    else if (!strcmp(argv[1], "fdtable"))
        run_fd_table_full();
    else if (!strcmp(argv[1], "limit"))
        run_session_limit();
    else if (!strcmp(argv[1], "closeopen"))
        run_daemon_close_on_open();
    else if (!strcmp(argv[1], "race"))
        run_race();
    else {
        fprintf(stderr, "unknown mode: %s\n", argv[1]);
        return 2;
    }
    if (failures) {
        fprintf(stderr, "%s: %d check(s) failed\n", argv[1], failures);
        return 1;
    }
    printf("test-fuse-session-reuse %s: ok\n", argv[1]);
    return 0;
}
