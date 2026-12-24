/*
 * Native-host unit test for the fork snapshot's copies
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Each fork puts a copy-on-write copy between the parent's slab and the older
 * children's. Once a fork's child is gone, the parent has to get the kernel to
 * merge its copy, or each fork keeps what the parent wrote before the next one
 * for as long as an older child lives. This test forks a process that then
 * waits, takes ROUNDS more snapshots with a write before each, and counts the
 * copies below that process. The same for a grandchild whose parent has exited.
 * A child that has replaced its slab, as execve does, must leave the list while
 * it lives, and what a waiting child has written must stay writable for it. It
 * also checks that a wait for a message ends when the peer is gone, that a
 * message that cannot be sent and a child that takes no snapshot leave no port
 * right behind, that a right to a child does not allow writes to it, and what
 * any other child inherits. No VM is created.
 */

#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

/* The list of descendants is private to it. */
#include "../src/runtime/fork-snapshot.c"

int passes = 0, fails = 0;

#define ROUNDS 20
#define SLAB_SIZE (1ULL << 30)

/* What the parent writes before each fork. It stays off the first page, which a
 * child reports and which few guests use.
 */
#define WRITE_SIZE (1UL << 20)
#define WRITE_AT (2 * WRITE_SIZE)

/* What a waiting child has written for itself. */
#define CHILD_SIZE (64UL << 20)
#define CHILD_AT (128UL << 20)

/* A page that no process writes. */
#define UNTOUCHED_AT (SLAB_SIZE / 2)

/* How often that is written again, each time after settle_descendants. Write
 * protection costs one fault per page every time. One run in about 200 had
 * nearly as many for an unknown reason, so the lowest count is the one to
 * check.
 */
#define FAULT_ROUNDS 5

/* As in a guest, near the end of the slab. */
#define PT_POOL_BASE (SLAB_SIZE - WRITE_SIZE)

/* Copies that may be left at any time: the last fork's own, and those of a
 * process on its way out.
 */
#define MAX_COPIES 10

static int warnings;

void log_impl(int level, const char *file, int line, const char *fmt, ...)
{
    (void) file, (void) line, (void) fmt;
    warnings += level == LOG_WARN;
}

typedef struct {
    pid_t pid;
    char *argv[6];
} start_t;

static int start(void *arg)
{
    extern char **environ;
    start_t *s = arg;
    return posix_spawn(&s->pid, s->argv[0], NULL, NULL, s->argv, environ);
}

/* Fork this program in @role with a snapshot of @g. The new process reports on
 * @hold, or on its own socket when that is -1.
 * Returns the parent's end of that socket, or -1.
 */
static int fork_role(guest_t *g, char *self, char *role, int hold, pid_t *pid)
{
    int sock[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sock) < 0)
        return -1;
    char ipc_arg[16], hold_arg[16];
    snprintf(ipc_arg, sizeof(ipc_arg), "%d", sock[1]);
    snprintf(hold_arg, sizeof(hold_arg), "%d", hold < 0 ? sock[1] : hold);
    start_t s = {.argv = {self, role, ipc_arg, hold_arg, NULL}};
    fork_snapshot_t snap;
    int err = fork_snapshot_spawn(&snap, start, &s);
    close(sock[1]);
    bool ok = err == 0 && fork_snapshot_take(&snap, g) &&
              fork_snapshot_send(&snap, sock[0]);
    fork_snapshot_release(&snap);
    if (!ok) {
        close(sock[0]);
        return -1;
    }
    *pid = s.pid;
    return sock[0];
}

/* Whether a process started from here would inherit a port. */
static bool ports_registered(void)
{
    mach_port_array_t ports = NULL;
    mach_msg_type_number_t count = 0;
    if (mach_ports_lookup(mach_task_self(), &ports, &count) != KERN_SUCCESS)
        return true;
    bool any = false;
    for (mach_msg_type_number_t i = 0; i < count; i++)
        any |= ports[i] != MACH_PORT_NULL;
    if (ports)
        mach_vm_deallocate(mach_task_self(),
                           (mach_vm_address_t) (uintptr_t) ports,
                           count * sizeof(*ports));
    return any;
}

static long page_faults(void)
{
    struct rusage use;
    getrusage(RUSAGE_SELF, &use);
    return use.ru_minflt;
}

/* A forked process: map the slab, and either fork on and exit, or write to it,
 * say where it is, wait, and then say whether it still holds what it held at
 * the fork, and how many page faults it takes to write the same pages again.
 */
static int child_main(char **argv)
{
    int ipc = atoi(argv[2]), hold = atoi(argv[3]);
    guest_t g = {
        .guest_size = SLAB_SIZE,
        .slab_inherited = true,
        .pt_pool_base = PT_POOL_BASE,
    };
    fork_snapshot_inherit();
    if (ports_registered())
        return 1;
    if (strcmp(argv[1], "declines") == 0) {
        const mach_port_t got[] = {parent_hello, parent_reports};
        fork_snapshot_decline();
        for (size_t i = 0; i < ARRAY_SIZE(got); i++) {
            mach_port_type_t type;
            if (got[i] == MACH_PORT_NULL ||
                mach_port_type(mach_task_self(), got[i], &type) !=
                    KERN_INVALID_NAME)
                return 1;
        }
        return 0;
    }
    mach_port_t port = fork_snapshot_connect();
    if (port == MACH_PORT_NULL || !fork_snapshot_map(port, ipc, &g))
        return 1;
    if (strcmp(argv[1], "middle") == 0) {
        pid_t pid;
        return fork_role(&g, argv[0], "idle", hold, &pid) < 0;
    }
    if (strcmp(argv[1], "execs") == 0) {
        if (!slab_map(g.host_base, SLAB_SIZE) ||
            !slab_alias(g.slab, g.host_base, SLAB_SIZE))
            return 1;
        fork_snapshot_retire();
    }
    char *own = (char *) g.host_base + CHILD_AT;
    memset(own, 1, CHILD_SIZE);
    char c;
    if (write(hold, &g.slab, sizeof(g.slab)) != sizeof(g.slab) ||
        read(hold, &c, 1) != 1)
        return 1;
    volatile char *mem = g.host_base;
    c = mem[0] == 1 && mem[WRITE_AT] == 1 ? 'y' : 'n';
    if (write(hold, &c, 1) != 1)
        return 1;
    for (int i = 0; i < FAULT_ROUNDS && strcmp(argv[1], "execs") != 0; i++) {
        if (read(hold, &c, 1) != 1)
            return 1;
        long faults = page_faults();
        memset(own, i + 2, CHILD_SIZE);
        faults = page_faults() - faults;
        if (write(hold, &faults, sizeof(faults)) != sizeof(faults))
            return 1;
    }
    return 0;
}

/* The copies between the slab of @d, which it has at @slab, and the memory
 * below them, or -1. The kernel counts only down to the first one that holds
 * the page asked about, hence one that none holds.
 */
static int copies_below(const descendant_t *d, const char *slab)
{
    const descendant_t untouched = {.task = d->task,
                                    .page = (uintptr_t) slab + UNTOUCHED_AT};
    mach_vm_address_t page = map_reported_page(&untouched);
    if (!page)
        return -1;
    mach_vm_address_t at = page;
    mach_vm_size_t size;
    vm_region_extended_info_data_t info;
    mach_msg_type_number_t count = VM_REGION_EXTENDED_INFO_COUNT;
    mach_port_t name;
    kern_return_t kr =
        mach_vm_region(mach_task_self(), &at, &size, VM_REGION_EXTENDED_INFO,
                       (vm_region_info_t) &info, &count, &name);
    mach_vm_deallocate(mach_task_self(), page, vm_page_size);
    return kr == KERN_SUCCESS && at == page ? info.shadow_depth : -1;
}

/* A fork whose child writes to its memory and is gone again. This process maps
 * the entry in the child's place.
 */
static bool snapshot_and_drop(guest_t *g)
{
    start_t s = {.argv = {"/usr/bin/true", NULL}};
    fork_snapshot_t snap;
    bool ok = fork_snapshot_spawn(&snap, start, &s) == 0 &&
              fork_snapshot_take(&snap, g);
    mach_vm_address_t at = 0;
    ok = ok &&
         mach_vm_map(mach_task_self(), &at, SLAB_SIZE, 0, VM_FLAGS_ANYWHERE,
                     snap.entry, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE,
                     VM_PROT_READ | VM_PROT_WRITE,
                     VM_INHERIT_NONE) == KERN_SUCCESS;
    fork_snapshot_release(&snap);
    if (ok) {
        *(volatile char *) (uintptr_t) at = 1;
        mach_vm_deallocate(mach_task_self(), at, SLAB_SIZE);
    }
    return waitpid(s.pid, NULL, 0) == s.pid && ok;
}

static void check(guest_t *g, char *self, char *role)
{
    char *written = (char *) g->host_base + WRITE_AT;
    memset(written, 1, WRITE_SIZE);
    *(volatile char *) g->host_base = 1;
    pid_t pid = -1;
    int sock = fork_role(g, self, role, -1, &pid);
    char c = 0, *slab;
    bool idle = sock >= 0 && read(sock, &slab, sizeof(slab)) == sizeof(slab);
    if (idle && strcmp(role, "middle") == 0)
        idle = waitpid(pid, NULL, 0) == pid;
    EXPECT_TRUE(idle, "no process waits");
    if (!idle)
        return;

    /* The port of "middle" is dead only some time after waitpid, and until then
     * it is listed too.
     */
    TEST("it alone is listed");
    for (int i = 0; i < 500; i++) {
        settle_descendants();
        if (descendants && !descendants->next)
            break;
        usleep(10000);
    }
    EXPECT_TRUE(descendants && !descendants->next, "not listed, or not alone");

    TEST("the right to it allows no write");
    char zero = 0;
    EXPECT_TRUE(descendants &&
                    mach_vm_write(mach_task_self(), (uintptr_t) &zero,
                                  (uintptr_t) &zero, 1) == KERN_SUCCESS &&
                    mach_vm_write(descendants->task, descendants->page,
                                  (uintptr_t) &zero, 1) != KERN_SUCCESS,
                "written");

    TEST("the copies below it stay few");
    bool forked = true;
    for (int i = 0; i < ROUNDS; i++) {
        memset(written, i + 2, WRITE_SIZE);
        forked &= snapshot_and_drop(g);
    }
    int copies = descendants && !descendants->next
                     ? copies_below(descendants, slab)
                     : -1;
    printf("(%d after %d forks) ", copies, ROUNDS);
    EXPECT_TRUE(forked && copies >= 0 && copies <= MAX_COPIES,
                "copies pile up, or it did not report");

    TEST("its memory is as it was at the fork");
    EXPECT_TRUE(write(sock, "", 1) == 1 && read(sock, &c, 1) == 1 && c == 'y',
                "changed");

    /* Without the write protection there are next to none. */
    TEST("it can write its own pages without a fault");
    long lowest = CHILD_SIZE / vm_page_size;
    bool told = true;
    for (int i = 0; i < FAULT_ROUNDS && told; i++) {
        long faults;
        settle_descendants();
        told = write(sock, "", 1) == 1 &&
               read(sock, &faults, sizeof(faults)) == sizeof(faults);
        if (told && faults < lowest)
            lowest = faults;
    }
    printf("(%ld for %lu pages) ", lowest, CHILD_SIZE / vm_page_size);
    EXPECT_TRUE(told && lowest < (long) (CHILD_SIZE / vm_page_size / 10),
                "write-protected");

    TEST("it is forgotten once it is gone");
    while (read(sock, &c, 1) > 0)
        ;
    close(sock);
    waitpid(pid, NULL, 0);
    bool forgotten = false;
    for (int i = 0; i < 100 && !forgotten; i++) {
        usleep(10000);
        fork_snapshot_prune();
        forgotten = !descendants;
    }
    EXPECT_TRUE(forgotten, "still listed");
}

static bool forgotten_after_exec(guest_t *g, char *self)
{
    pid_t pid = -1;
    int sock = fork_role(g, self, "execs", -1, &pid);
    char *slab;
    if (sock < 0 || read(sock, &slab, sizeof(slab)) != sizeof(slab))
        return false;
    settle_descendants();
    bool forgotten = !descendants && waitpid(pid, NULL, WNOHANG) == 0;
    bool told = write(sock, "", 1) == 1;
    if (!told)
        kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    close(sock);
    return told && forgotten;
}

static bool declined_ports_are_released(char *self)
{
    start_t s = {.argv = {self, "declines", "-1", "-1", NULL}};
    fork_snapshot_t snap;
    int status = -1;
    bool ok = fork_snapshot_spawn(&snap, start, &s) == 0 &&
              waitpid(s.pid, &status, 0) == s.pid && status == 0;
    fork_snapshot_release(&snap);
    return ok;
}

static bool other_child_inherits_stdio_only(void)
{
    extern char **environ;
    int fd = dup(STDOUT_FILENO);
    char script[64];
    snprintf(script, sizeof(script),
             "test -e /dev/fd/1 && ! test -e /dev/fd/%d", fd);
    char *argv[] = {"/bin/sh", "-c", script, NULL};
    pid_t pid;
    int status = -1;
    bool ok = fd > STDERR_FILENO &&
              fork_snapshot_spawn_other(&pid, argv[0], argv, environ) == 0 &&
              waitpid(pid, &status, 0) == pid && status == 0;
    close(fd);
    return ok;
}

/* The parent sends the registers before the memory entry, so a child that waits
 * for the entry has not read them yet.
 */
static bool wait_ends_without_peer(void)
{
    int sock[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sock) < 0)
        return false;
    mach_port_t port = receive_port_new();
    bool ready = port != MACH_PORT_NULL && write(sock[0], "unread", 6) == 6;
    close(sock[0]);
    snapshot_rcv_t in;
    alarm(10);
    bool ended = !receive_port(port, sock[1], &in);
    alarm(0);
    receive_port_free(port);
    close(sock[1]);
    return ready && ended;
}

/* A send to a full queue hands the rights in its message back, and send_port
 * has to release them: the one it carried, and the one it was sent to.
 */
static bool full_queue_leaves_no_right(void)
{
    const mach_port_t self = mach_task_self();
    mach_port_t full = receive_port_new(), port = receive_port_new();
    if (full == MACH_PORT_NULL || port == MACH_PORT_NULL ||
        mach_port_insert_right(self, full, full, MACH_MSG_TYPE_MAKE_SEND) !=
            KERN_SUCCESS)
        return false;

    mach_port_urefs_t before = 0, after = 0, to = 0;
    mach_port_get_refs(self, self, MACH_PORT_RIGHT_SEND, &before);
    int sent = 0;
    while (sent < MACH_PORT_QLIMIT_LARGE &&
           send_port(full, self, MACH_MSG_TYPE_COPY_SEND, 0) ==
               MACH_MSG_SUCCESS)
        sent++;
    bool refused = sent < MACH_PORT_QLIMIT_LARGE &&
                   send_port(full, port, MACH_MSG_TYPE_MAKE_SEND, 0) ==
                       MACH_SEND_TIMED_OUT;
    mach_port_get_refs(self, self, MACH_PORT_RIGHT_SEND, &after);
    mach_port_get_refs(self, full, MACH_PORT_RIGHT_SEND, &to);

    /* A send right left behind would keep the name, as a dead one. */
    receive_port_free(port);
    mach_port_type_t type;
    bool gone = mach_port_type(self, port, &type) == KERN_INVALID_NAME;
    receive_port_free(full);
    mach_port_deallocate(self, full);
    printf("(task %u to %u, queue %u, name %s) ", before, after, to,
           gone ? "gone" : "left");
    return refused && before > 0 && after == before && to == 1 && gone;
}

/* The middle process of a nested fork is often gone when its report is read. */
static bool dead_report_hides_no_other(void)
{
    pthread_mutex_lock(&spawn_lock);
    mach_port_t port = reports_port(), dead = receive_port_new();
    bool sent =
        send_port(port, dead, MACH_MSG_TYPE_MAKE_SEND, 0) == MACH_MSG_SUCCESS;
    receive_port_free(dead);
    sent &= send_port(port, mach_task_self(), MACH_MSG_TYPE_COPY_SEND, 0) ==
            MACH_MSG_SUCCESS;
    take_reports();
    bool found = descendants && !descendants->next;
    while (descendants)
        forget_descendant(&descendants);
    pthread_mutex_unlock(&spawn_lock);
    return sent && found;
}

/* Fill the queue twice, with reports that name no page. */
static bool full_queue_warns_once(void)
{
    pthread_mutex_lock(&spawn_lock);
    mach_port_t port = reports_port();
    pthread_mutex_unlock(&spawn_lock);
    warnings = 0;
    bool filled = true;
    for (int i = 0; i < 2; i++) {
        kern_return_t kr;
        while ((kr = send_port(port, mach_task_self(), MACH_MSG_TYPE_COPY_SEND,
                               0)) == MACH_MSG_SUCCESS)
            ;
        filled &= kr == MACH_SEND_TIMED_OUT;
        settle_descendants();
    }
    return filled && warnings == 1 && !descendants;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    if (argc > 1)
        return child_main(argv);

    printf("test-fork-snapshot-host: starting\n");
    guest_t g = {.guest_size = SLAB_SIZE};
    g.host_base = slab_map(NULL, SLAB_SIZE);
    g.slab = g.host_base ? slab_alias(NULL, g.host_base, SLAB_SIZE) : NULL;
    if (!g.slab)
        return 1;

    TEST("a child waits");
    check(&g, argv[0], "idle");
    TEST("a grandchild waits, its parent has exited");
    check(&g, argv[0], "middle");

    TEST("a child that called execve is forgotten while it lives");
    EXPECT_TRUE(forgotten_after_exec(&g, argv[0]), "listed, or no child");

    TEST("a child that takes no snapshot keeps no right");
    EXPECT_TRUE(declined_ports_are_released(argv[0]), "one is left");

    TEST("another child inherits no descriptor but stdio");
    EXPECT_TRUE(other_child_inherits_stdio_only(), "it does, or no child");

    TEST("a wait ends when the peer is gone, behind unread bytes too");
    EXPECT_TRUE(wait_ends_without_peer(), "got a message, or no port");

    TEST("a send to a full queue leaves no right behind");
    EXPECT_TRUE(full_queue_leaves_no_right(), "a right is left, or no port");

    TEST("a report from a dead process hides none behind it");
    EXPECT_TRUE(dead_report_hides_no_other(), "not found, or no port");

    TEST("a full queue of reports is warned about once");
    EXPECT_TRUE(full_queue_warns_once(), "no warning, or more than one");

    SUMMARY("test-fork-snapshot-host");
    return fails ? 1 : 0;
}
