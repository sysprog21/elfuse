/*
 * Copy-on-write snapshot of guest memory for fork
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>

#include "core/slab-map.h"
#include "debug/log.h"
#include "runtime/fork-snapshot.h"
#include "utils.h"

/* Each message carries one port: the child's inbox in its hello, the memory
 * entry in the parent's answer, the child's task in its report.
 */
typedef struct {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t port;
    uint64_t page; /* in the report: a page of its slab, in its address space */
} snapshot_msg_t;

typedef struct {
    snapshot_msg_t msg;
    mach_msg_trailer_t trailer;
} snapshot_rcv_t;

/* How often a wait for a message looks for a dead peer. */
#define PEER_CHECK_MS 100

/* The registered ports belong to the whole process, and every child inherits
 * them, so one fork at a time sets them, spawns and clears them, and no other
 * child starts meanwhile.
 */
static pthread_mutex_t spawn_lock = PTHREAD_MUTEX_INITIALIZER;

/* The children and grandchildren that mapped an entry and may still be alive.
 */
typedef struct descendant {
    struct descendant *next;
    mach_port_t task;
    mach_vm_address_t page;
} descendant_t;

static descendant_t *descendants;

/* Descendants report to this port, and settle_descendants reads it. Under
 * spawn_lock.
 */
static mach_port_t reports = MACH_PORT_NULL;

/* The same port of the process that forked this one, and of its parent. */
static mach_port_t parent_reports = MACH_PORT_NULL;
static mach_port_t grandparent_reports = MACH_PORT_NULL;

/* The page this process reported: a slab page, mapped a second time. */
static void *reported_page;

static mach_port_t receive_port_new(void)
{
    mach_port_t port = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) !=
        KERN_SUCCESS)
        return MACH_PORT_NULL;
    return port;
}

static void receive_port_free(mach_port_t port)
{
    if (port != MACH_PORT_NULL)
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
}

/* Send @port, and @page with it. Never waits: a full queue is an error. */
static bool send_port(mach_port_t to,
                      mach_port_t port,
                      mach_msg_type_name_t how,
                      uint64_t page)
{
    snapshot_msg_t msg = {
        .header = {.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) |
                                MACH_MSGH_BITS_COMPLEX,
                   .msgh_size = sizeof(msg),
                   .msgh_remote_port = to},
        .body = {.msgh_descriptor_count = 1},
        .port = {.name = port,
                 .disposition = how,
                 .type = MACH_MSG_PORT_DESCRIPTOR},
        .page = page,
    };
    return mach_msg(&msg.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(msg),
                    0, MACH_PORT_NULL, 0, MACH_PORT_NULL) == MACH_MSG_SUCCESS;
}

/* Take one message from @on within @timeout_ms.
 * Returns MACH_MSG_SUCCESS only for one that carries a live port right.
 */
static kern_return_t receive_message(mach_port_t on,
                                     mach_msg_timeout_t timeout_ms,
                                     snapshot_rcv_t *in)
{
    kern_return_t kr =
        mach_msg(&in->msg.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                 sizeof(*in), on, timeout_ms, MACH_PORT_NULL);
    if (kr != MACH_MSG_SUCCESS)
        return kr;
    if (in->msg.header.msgh_size == sizeof(in->msg) &&
        (in->msg.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) &&
        in->msg.body.msgh_descriptor_count == 1 &&
        in->msg.port.type == MACH_MSG_PORT_DESCRIPTOR &&
        MACH_PORT_VALID(in->msg.port.name))
        return MACH_MSG_SUCCESS;
    mach_msg_destroy(&in->msg.header);
    return KERN_INVALID_ARGUMENT;
}

/* Wait for one message on @on, and take only a live port right: mapping a null
 * one gives zero pages instead of an error. The peer's death does not end a
 * Mach receive, but it closes @sock, so the wait looks there between timeouts.
 * It polls for the hangup, which macOS reports only when asked, because a read
 * finds no end of file behind what the peer sent and nobody has read yet. The
 * peer may also have sent the message and closed @sock since the last look at
 * @on, so a hangup is followed by one more.
 */
static bool receive_port(mach_port_t on, int sock, snapshot_rcv_t *in)
{
    for (bool gone = false;;) {
        kern_return_t kr = receive_message(on, gone ? 0 : PEER_CHECK_MS, in);
        if (kr != MACH_RCV_TIMED_OUT && kr != MACH_RCV_INTERRUPTED)
            return kr == MACH_MSG_SUCCESS;
        if (gone && kr == MACH_RCV_TIMED_OUT)
            return false;
        struct pollfd peer = {.fd = sock, .events = POLLHUP};
        gone = poll(&peer, 1, 0) > 0;
    }
}

/* The port descendants report to, with a send right for them to inherit, or
 * MACH_PORT_NULL. The caller holds spawn_lock.
 */
static mach_port_t reports_port(void)
{
    if (reports != MACH_PORT_NULL)
        return reports;
    mach_port_t port = receive_port_new();
    if (port == MACH_PORT_NULL)
        return MACH_PORT_NULL;
    if (mach_port_insert_right(mach_task_self(), port, port,
                               MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
        receive_port_free(port);
        return MACH_PORT_NULL;
    }

    /* The reports wait here until the next fork. */
    mach_port_limits_t limits = {.mpl_qlimit = MACH_PORT_QLIMIT_LARGE};
    mach_port_set_attributes(mach_task_self(), port, MACH_PORT_LIMITS_INFO,
                             (mach_port_info_t) &limits,
                             MACH_PORT_LIMITS_INFO_COUNT);
    reports = port;
    return reports;
}

/* Keep this process's memory from growing with every fork beside a descendant
 * that stays alive.
 *
 * A page that this process overwrites after a fork is first saved in the copy
 * that the fork made. The next fork puts its own copy between this process and
 * the older ones. When that fork's child ends, its copy stays below the older
 * child's, and the kernel merges the two only when the older child copies a
 * page. A child that waits in a system call never does, so each fork would
 * leave behind what this process wrote before the next one. Map one page of the
 * child's slab copy-on-write here, write to it, and drop it: the kernel merges
 * on that write too, and the child's memory stays as it is.
 *
 * A grandchild whose parent has exited is in the same place, so it reports here
 * too. One further down does not.
 *
 * The caller holds mmap_lock, which guards the list.
 */
static void settle_descendants(void)
{
    pthread_mutex_lock(&spawn_lock);
    mach_port_t port = reports;
    pthread_mutex_unlock(&spawn_lock);

    snapshot_rcv_t in;
    while (port != MACH_PORT_NULL) {
        kern_return_t kr = receive_message(port, 0, &in);
        if (kr == KERN_INVALID_ARGUMENT)
            continue; /* from a process that is gone: its port is dead */
        if (kr != MACH_MSG_SUCCESS)
            break;
        descendant_t *d = malloc(sizeof(*d));
        if (!d) {
            mach_port_deallocate(mach_task_self(), in.msg.port.name);
            break;
        }
        *d = (descendant_t) {descendants, in.msg.port.name, in.msg.page};
        descendants = d;
    }

    for (descendant_t **at = &descendants; *at;) {
        descendant_t *d = *at;
        mach_vm_address_t page = 0;
        vm_prot_t cur, max;
        bool mapped =
            mach_vm_remap(mach_task_self(), &page, vm_page_size, 0,
                          VM_FLAGS_ANYWHERE, d->task, d->page, TRUE, &cur, &max,
                          VM_INHERIT_NONE) == KERN_SUCCESS;
        bool shares = mapped && (cur & VM_PROT_WRITE);
        if (shares)
            *(volatile uint8_t *) (uintptr_t) page = 0;
        if (mapped)
            mach_vm_deallocate(mach_task_self(), page, vm_page_size);
        if (shares) {
            at = &d->next;
            continue;
        }

        /* It is gone, or fork_snapshot_retire has run there. */
        *at = d->next;
        mach_port_deallocate(mach_task_self(), d->task);
        free(d);
    }
}

int fork_snapshot_spawn(fork_snapshot_t *snap,
                        const guest_t *g,
                        int (*spawn)(void *arg),
                        void *arg)
{
    memset(snap, 0, sizeof(*snap));
    snap->hello = receive_port_new();

    pthread_mutex_lock(&spawn_lock);
    bool registered = false;
    if (snap->hello != MACH_PORT_NULL &&
        mach_port_insert_right(mach_task_self(), snap->hello, snap->hello,
                               MACH_MSG_TYPE_MAKE_SEND) == KERN_SUCCESS) {
        /* After an execve the slab shares nothing with the parent's, so the
         * parent needs no report from this child.
         */
        mach_port_t ports[] = {
            snap->hello,
            reports_port(),
            g->slab_inherited ? parent_reports : MACH_PORT_NULL,
        };
        registered = mach_ports_register(mach_task_self(), ports,
                                         ARRAY_SIZE(ports)) == KERN_SUCCESS;
        mach_port_deallocate(mach_task_self(), snap->hello);
    }
    int ret = spawn(arg);
    if (registered)
        mach_ports_register(mach_task_self(), NULL, 0);
    pthread_mutex_unlock(&spawn_lock);

    if (!registered) {
        receive_port_free(snap->hello);
        snap->hello = MACH_PORT_NULL;
    }
    return ret;
}

int fork_snapshot_spawn_other(pid_t *pid,
                              const char *path,
                              char *const argv[],
                              char *const envp[])
{
    pthread_mutex_lock(&spawn_lock);
    int ret = posix_spawn(pid, path, NULL, NULL, argv, envp);
    pthread_mutex_unlock(&spawn_lock);
    return ret;
}

bool fork_snapshot_take(fork_snapshot_t *snap, const guest_t *g)
{
    if (snap->hello == MACH_PORT_NULL)
        return false;
    settle_descendants();

    memory_object_size_t size = g->guest_size;
    kern_return_t kr = mach_make_memory_entry_64(
        mach_task_self(), &size, (memory_object_offset_t) (uintptr_t) g->slab,
        MAP_MEM_VM_COPY | VM_PROT_READ | VM_PROT_WRITE, &snap->entry,
        MACH_PORT_NULL);
    if (kr == KERN_SUCCESS && size == g->guest_size)
        return true;
    log_debug("clone: no memory entry for the slab: %s", mach_error_string(kr));
    return false;
}

bool fork_snapshot_send(fork_snapshot_t *snap, int ipc_sock)
{
    snapshot_rcv_t in;
    if (!receive_port(snap->hello, ipc_sock, &in))
        return false;
    mach_port_t child = in.msg.port.name;

    bool sent = send_port(child, snap->entry, MACH_MSG_TYPE_COPY_SEND, 0);
    mach_port_deallocate(mach_task_self(), child);
    return sent;
}

void fork_snapshot_release(fork_snapshot_t *snap)
{
    if (snap->entry != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), snap->entry);
    snap->entry = MACH_PORT_NULL;
    receive_port_free(snap->hello);
    snap->hello = MACH_PORT_NULL;
}

mach_port_t fork_snapshot_connect(void)
{
    mach_port_array_t ports = NULL;
    mach_msg_type_number_t count = 0;
    if (mach_ports_lookup(mach_task_self(), &ports, &count) != KERN_SUCCESS)
        return MACH_PORT_NULL;
    mach_port_t parent = count > 0 ? ports[0] : MACH_PORT_NULL;
    parent_reports = count > 1 ? ports[1] : MACH_PORT_NULL;
    grandparent_reports = count > 2 ? ports[2] : MACH_PORT_NULL;
    if (ports)
        mach_vm_deallocate(mach_task_self(),
                           (mach_vm_address_t) (uintptr_t) ports,
                           count * sizeof(*ports));
    mach_ports_register(mach_task_self(), NULL, 0);
    if (parent == MACH_PORT_NULL)
        return MACH_PORT_NULL;

    mach_port_t port = receive_port_new();
    if (port != MACH_PORT_NULL &&
        !send_port(parent, port, MACH_MSG_TYPE_MAKE_SEND, 0)) {
        receive_port_free(port);
        port = MACH_PORT_NULL;
    }
    mach_port_deallocate(mach_task_self(), parent);
    return port;
}

bool fork_snapshot_map(mach_port_t port, int ipc_fd, guest_t *g)
{
    snapshot_rcv_t in;
    bool arrived = receive_port(port, ipc_fd, &in);
    receive_port_free(port);
    if (!arrived) {
        log_error("fork-child: the memory entry did not arrive");
        return false;
    }

    mach_vm_address_t at = 0;
    kern_return_t kr =
        mach_vm_map(mach_task_self(), &at, g->guest_size, 0, VM_FLAGS_ANYWHERE,
                    in.msg.port.name, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE,
                    VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
    mach_port_deallocate(mach_task_self(), in.msg.port.name);
    if (kr != KERN_SUCCESS) {
        log_error("fork-child: mapping the memory entry failed: %s",
                  mach_error_string(kr));
        return false;
    }
    void *second = slab_alias(NULL, (void *) (uintptr_t) at, g->guest_size);
    if (!second) {
        mach_vm_deallocate(mach_task_self(), at, g->guest_size);
        return false;
    }
    g->slab = (void *) (uintptr_t) at;
    g->host_base = second;

    /* For settle_descendants, with a page that every guest has in use: the page
     * tables. Without a report, the fork still works.
     */
    reported_page =
        slab_alias(NULL, (uint8_t *) g->slab + g->pt_pool_base, vm_page_size);
    const mach_port_t to[] = {parent_reports, grandparent_reports};
    for (size_t i = 0; reported_page && i < ARRAY_SIZE(to); i++) {
        if (to[i] != MACH_PORT_NULL &&
            !send_port(to[i], mach_task_self(), MACH_MSG_TYPE_COPY_SEND,
                       (uintptr_t) reported_page))
            log_debug("fork-child: could not report the slab");
    }
    if (grandparent_reports != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), grandparent_reports);
    grandparent_reports = MACH_PORT_NULL;
    return true;
}

void fork_snapshot_retire(void)
{
    if (reported_page &&
        mmap(reported_page, vm_page_size, PROT_NONE,
             MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) == MAP_FAILED)
        log_debug("execve: could not retire the reported page: %s",
                  strerror(errno));
    reported_page = NULL;
}
