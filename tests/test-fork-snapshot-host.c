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
 * it lives. It also checks that a wait for a message ends when the peer is
 * gone. No VM is created.
 */

#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

/* The list of descendants is private to it. */
#include "../src/runtime/fork-snapshot.c"

int passes = 0, fails = 0;

#define ROUNDS 20
#define SLAB_SIZE (64ULL << 20)

/* What the parent writes before each fork. */
#define WRITE_SIZE (1UL << 20)

/* The page that a child reports. In a guest it holds page tables, which the
 * parent rarely writes.
 */
#define REPORTED_PAGE (2 * WRITE_SIZE)

/* Copies that may be left at any time: the last fork's own, and those of a
 * process on its way out.
 */
#define MAX_COPIES 10

void log_impl(int level, const char *file, int line, const char *fmt, ...)
{
    (void) level, (void) file, (void) line, (void) fmt;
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
    int err = fork_snapshot_spawn(&snap, g, start, &s);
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

/* A forked process: map the slab, and either fork on and exit, or wait and then
 * say whether the slab still holds what it held at the fork.
 */
static int child_main(char **argv)
{
    int ipc = atoi(argv[2]), hold = atoi(argv[3]);
    guest_t g = {
        .guest_size = SLAB_SIZE,
        .slab_inherited = true,
        .pt_pool_base = REPORTED_PAGE,
    };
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
    char c = 'm';
    if (write(hold, &c, 1) != 1 || read(hold, &c, 1) != 1)
        return 1;
    volatile char *mem = g.host_base;
    c = mem[0] == 1 && mem[REPORTED_PAGE] == 1 ? 'y' : 'n';
    return write(hold, &c, 1) != 1;
}

/* The copies between the slab of @d and the memory below them, or -1. */
static int copies_below(const descendant_t *d)
{
    mach_vm_address_t page = 0;
    vm_prot_t cur, max;
    if (mach_vm_remap(mach_task_self(), &page, vm_page_size, 0,
                      VM_FLAGS_ANYWHERE, d->task, d->page, TRUE, &cur, &max,
                      VM_INHERIT_NONE) != KERN_SUCCESS)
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
    bool ok = fork_snapshot_spawn(&snap, g, start, &s) == 0 &&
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
    memset(g->host_base, 1, WRITE_SIZE);
    *((volatile char *) g->host_base + REPORTED_PAGE) = 1;
    pid_t pid = -1;
    int sock = fork_role(g, self, role, -1, &pid);
    char c = 0;
    bool idle = sock >= 0 && read(sock, &c, 1) == 1 && c == 'm';
    if (idle && strcmp(role, "middle") == 0)
        idle = waitpid(pid, NULL, 0) == pid;
    EXPECT_TRUE(idle, "no process waits");
    if (!idle)
        return;

    /* For "middle", the report of the process that has exited comes first. Its
     * port is dead only some time after waitpid.
     */
    TEST("one look finds its report");
    usleep(300000);
    settle_descendants();
    EXPECT_TRUE(descendants && !descendants->next, "not listed");

    TEST("the copies below it stay few");
    bool forked = true;
    for (int i = 0; i < ROUNDS; i++) {
        memset(g->host_base, i + 2, WRITE_SIZE);
        forked &= snapshot_and_drop(g);
    }
    int copies =
        descendants && !descendants->next ? copies_below(descendants) : -1;
    printf("(%d after %d forks) ", copies, ROUNDS);
    EXPECT_TRUE(forked && copies >= 0 && copies <= MAX_COPIES,
                "copies pile up, or it did not report");

    TEST("its memory is as it was at the fork");
    EXPECT_TRUE(write(sock, "", 1) == 1 && read(sock, &c, 1) == 1 && c == 'y',
                "changed");

    TEST("it is forgotten once it is gone");
    while (read(sock, &c, 1) > 0)
        ;
    close(sock);
    waitpid(pid, NULL, 0);
    bool forgotten = false;
    for (int i = 0; i < 100 && !forgotten; i++) {
        usleep(10000);
        settle_descendants();
        forgotten = !descendants;
    }
    EXPECT_TRUE(forgotten, "still listed");
}

static bool forgotten_after_exec(guest_t *g, char *self)
{
    pid_t pid = -1;
    int sock = fork_role(g, self, "execs", -1, &pid);
    char c = 0;
    if (sock < 0 || read(sock, &c, 1) != 1 || c != 'm')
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

    TEST("a wait ends when the peer is gone, behind unread bytes too");
    EXPECT_TRUE(wait_ends_without_peer(), "got a message, or no port");

    SUMMARY("test-fork-snapshot-host");
    return fails ? 1 : 0;
}
