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
#include <stdatomic.h>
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
 * child starts meanwhile. Also guards the reports port and the list of
 * descendants.
 */
static pthread_mutex_t spawn_lock = PTHREAD_MUTEX_INITIALIZER;

/* The children and grandchildren that mapped an entry and may still be alive.
 */
typedef struct descendant {
    struct descendant *next;
    mach_port_t task; /* its read port */
    mach_vm_address_t page;
} descendant_t;

static descendant_t *descendants;

/* Descendants report to this port, and take_reports reads it. */
static mach_port_t reports = MACH_PORT_NULL;

/* The hello port of the parent, from fork_snapshot_inherit to
 * fork_snapshot_connect.
 */
static mach_port_t parent_hello = MACH_PORT_NULL;

/* The reports port of the process that forked this one, and of its parent. */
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

static void send_right_free(mach_port_t *port)
{
    if (*port != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), *port);
    *port = MACH_PORT_NULL;
}

/* Send @port, and @page with it. Never waits: a full queue is
 * MACH_SEND_TIMED_OUT.
 */
static kern_return_t send_port(mach_port_t to,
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
    kern_return_t kr =
        mach_msg(&msg.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(msg), 0,
                 MACH_PORT_NULL, 0, MACH_PORT_NULL);

    /* After a timeout the message holds its rights again, and this process owns
     * them.
     */
    if (kr != MACH_MSG_SUCCESS)
        mach_msg_destroy(&msg.header);
    return kr;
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

    /* The reports wait here until take_reports runs. */
    mach_port_limits_t limits = {.mpl_qlimit = MACH_PORT_QLIMIT_LARGE};
    mach_port_set_attributes(mach_task_self(), port, MACH_PORT_LIMITS_INFO,
                             (mach_port_info_t) &limits,
                             MACH_PORT_LIMITS_INFO_COUNT);
    reports = port;
    return reports;
}

/* Move the reports that have arrived to the list. The caller holds spawn_lock.
 *
 * A report carries a task control port, because the kernel kills a process that
 * sends its own read port (macOS 27.3). Only the read port made from it here is
 * kept.
 */
static void take_reports(void)
{
    if (reports == MACH_PORT_NULL)
        return;

    /* The descendants whose reports found no room cannot say so: each is a new
     * process, and would warn for itself.
     */
    static bool warned;
    mach_port_status_t status = {0};
    mach_msg_type_number_t count = MACH_PORT_RECEIVE_STATUS_COUNT;
    if (!warned &&
        mach_port_get_attributes(
            mach_task_self(), reports, MACH_PORT_RECEIVE_STATUS,
            (mach_port_info_t) &status, &count) == KERN_SUCCESS &&
        status.mps_msgcount >= status.mps_qlimit) {
        warned = true;
        log_warn(
            "clone: %u or more grandchildren since the last fork or wait; "
            "memory may grow with each fork while a later one of them lives",
            status.mps_qlimit);
    }

    for (;;) {
        snapshot_rcv_t in;
        kern_return_t kr = receive_message(reports, 0, &in);
        if (kr == KERN_INVALID_ARGUMENT)
            continue; /* from a process that is gone: its port is dead */
        if (kr != MACH_MSG_SUCCESS)
            return;
        mach_port_t task = MACH_PORT_NULL;
        kr = task_get_special_port(in.msg.port.name, TASK_READ_PORT, &task);
        mach_port_deallocate(mach_task_self(), in.msg.port.name);
        if (kr != KERN_SUCCESS || !MACH_PORT_VALID(task))
            continue; /* gone since */
        descendant_t *d = malloc(sizeof(*d));
        if (!d) {
            mach_port_deallocate(mach_task_self(), task);
            return;
        }
        *d = (descendant_t) {descendants, task, in.msg.page};
        descendants = d;
    }
}

/* Take the descendant at @at off the list. */
static void forget_descendant(descendant_t **at)
{
    descendant_t *d = *at;
    *at = d->next;
    mach_port_deallocate(mach_task_self(), d->task);
    free(d);
}

void fork_snapshot_prune(void)
{
    /* The sigwait thread comes here too and must not wait for a spawn. The
     * holder is most often a fork, which does this itself.
     */
    if (pthread_mutex_trylock(&spawn_lock) != 0)
        return;
    take_reports();
    for (descendant_t **at = &descendants; *at;) {
        mach_port_type_t type;
        if (mach_port_type(mach_task_self(), (*at)->task, &type) ==
                KERN_SUCCESS &&
            !(type & MACH_PORT_TYPE_DEAD_NAME))
            at = &(*at)->next;
        else
            forget_descendant(at);
    }
    pthread_mutex_unlock(&spawn_lock);
}

/* Map the page @d reported here, copy-on-write.
 * Returns its address, or 0 when the process is gone or fork_snapshot_retire
 * has run there.
 */
static mach_vm_address_t map_reported_page(const descendant_t *d)
{
    /* mach_vm_remap refuses a read port. */
    mach_vm_address_t page = 0;
    vm_prot_t cur = VM_PROT_READ | VM_PROT_WRITE, max = cur;
    return mach_vm_remap_new(mach_task_self(), &page, vm_page_size, 0,
                             VM_FLAGS_ANYWHERE, d->task, d->page, TRUE, &cur,
                             &max, VM_INHERIT_NONE) == KERN_SUCCESS
               ? page
               : 0;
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
 */
static void settle_descendants(void)
{
    pthread_mutex_lock(&spawn_lock);
    take_reports();
    for (descendant_t **at = &descendants; *at;) {
        mach_vm_address_t page = map_reported_page(*at);
        if (!page) {
            forget_descendant(at);
            continue;
        }
        *(volatile uint8_t *) (uintptr_t) page = 0;
        mach_vm_deallocate(mach_task_self(), page, vm_page_size);
        at = &(*at)->next;
    }
    pthread_mutex_unlock(&spawn_lock);
}

int fork_snapshot_spawn(fork_snapshot_t *snap,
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
        mach_port_t ports[] = {snap->hello, reports_port(), parent_reports};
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
    } else if (ret == 0) {
        /* Not in fork_snapshot_take, where the sibling vCPUs would wait. */
        settle_descendants();
    }
    return ret;
}

int fork_snapshot_spawn_other(pid_t *pid,
                              const char *path,
                              char *const argv[],
                              char *const envp[])
{
    /* A fork beside this one waits for the hangup of its socket when its child
     * dies, so no other process may hold the child's end.
     */
    posix_spawnattr_t attr;
    int ret = posix_spawnattr_init(&attr);
    if (ret != 0)
        return ret;
    posix_spawn_file_actions_t actions;
    ret = posix_spawn_file_actions_init(&actions);
    if (ret != 0)
        goto destroy_attr;
    ret = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
    for (int fd = STDIN_FILENO; ret == 0 && fd <= STDERR_FILENO; fd++)
        ret = posix_spawn_file_actions_addinherit_np(&actions, fd);

    if (ret == 0) {
        pthread_mutex_lock(&spawn_lock);
        ret = posix_spawn(pid, path, &actions, &attr, argv, envp);
        pthread_mutex_unlock(&spawn_lock);
    }
    posix_spawn_file_actions_destroy(&actions);
destroy_attr:
    posix_spawnattr_destroy(&attr);
    return ret;
}

void fork_snapshot_warn_copy(const char *why)
{
    static _Atomic bool warned;
    bool first = !atomic_exchange_explicit(&warned, true, memory_order_relaxed);
    log_impl(first ? LOG_WARN : LOG_DEBUG, __FILE__, __LINE__,
             "clone: copying guest memory to the child, which is slower: %s",
             why);
}

bool fork_snapshot_take(fork_snapshot_t *snap, const guest_t *g)
{
    if (snap->hello == MACH_PORT_NULL) {
        fork_snapshot_warn_copy("no Mach port for the child");
        return false;
    }

    memory_object_size_t size = g->guest_size;
    kern_return_t kr = mach_make_memory_entry_64(
        mach_task_self(), &size, (memory_object_offset_t) (uintptr_t) g->slab,
        MAP_MEM_VM_COPY | VM_PROT_READ | VM_PROT_WRITE, &snap->entry,
        MACH_PORT_NULL);
    if (kr == KERN_SUCCESS && size == g->guest_size)
        return true;
    fork_snapshot_warn_copy(kr == KERN_SUCCESS ? "the memory entry is too small"
                                               : mach_error_string(kr));
    return false;
}

bool fork_snapshot_send(fork_snapshot_t *snap, int ipc_sock)
{
    snapshot_rcv_t in;
    if (!receive_port(snap->hello, ipc_sock, &in))
        return false;
    mach_port_t child = in.msg.port.name;

    bool sent = send_port(child, snap->entry, MACH_MSG_TYPE_COPY_SEND, 0) ==
                MACH_MSG_SUCCESS;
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

void fork_snapshot_inherit(void)
{
    mach_port_array_t ports = NULL;
    mach_msg_type_number_t count = 0;
    if (mach_ports_lookup(mach_task_self(), &ports, &count) != KERN_SUCCESS)
        return;
    parent_hello = count > 0 ? ports[0] : MACH_PORT_NULL;
    parent_reports = count > 1 ? ports[1] : MACH_PORT_NULL;
    grandparent_reports = count > 2 ? ports[2] : MACH_PORT_NULL;
    if (ports)
        mach_vm_deallocate(mach_task_self(),
                           (mach_vm_address_t) (uintptr_t) ports,
                           count * sizeof(*ports));
    mach_ports_register(mach_task_self(), NULL, 0);
}

void fork_snapshot_decline(void)
{
    send_right_free(&parent_hello);
    send_right_free(&parent_reports);
    send_right_free(&grandparent_reports);
}

mach_port_t fork_snapshot_connect(void)
{
    if (parent_hello == MACH_PORT_NULL)
        return MACH_PORT_NULL;

    mach_port_t port = receive_port_new();
    if (port != MACH_PORT_NULL &&
        send_port(parent_hello, port, MACH_MSG_TYPE_MAKE_SEND, 0) !=
            MACH_MSG_SUCCESS) {
        receive_port_free(port);
        port = MACH_PORT_NULL;
    }
    send_right_free(&parent_hello);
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

    /* For settle_descendants. Its copy write-protects every page this process
     * has written below the reported one, so report the first page. The kernel
     * merges only when this process has that page itself, hence the write. It
     * stores the byte it reads, because a guest can map address 0.
     *
     * Without a report, the fork still works. A process that is gone needs
     * none, and one whose queue is full warns when it forks.
     */
    reported_page = slab_alias(NULL, g->slab, vm_page_size);
    if (reported_page) {
        volatile uint8_t *first = reported_page;
        const uint8_t byte = *first;
        *first = byte;
    }
    const mach_port_t to[] = {parent_reports, grandparent_reports};
    for (size_t i = 0; reported_page && i < ARRAY_SIZE(to); i++) {
        if (to[i] == MACH_PORT_NULL)
            continue;
        kr = send_port(to[i], mach_task_self(), MACH_MSG_TYPE_COPY_SEND,
                       (uintptr_t) reported_page);
        if (kr != MACH_MSG_SUCCESS && kr != MACH_SEND_INVALID_DEST &&
            kr != MACH_SEND_TIMED_OUT)
            log_warn(
                "fork-child: could not report the slab, so memory may grow "
                "with each fork of an ancestor: %s",
                mach_error_string(kr));
    }
    send_right_free(&grandparent_reports);
    return true;
}

void fork_snapshot_retire(void)
{
    /* With PROT_NONE alone, a copy of the page could still be writable. */
    mach_vm_address_t at = (uintptr_t) reported_page;
    if (reported_page) {
        kern_return_t kr =
            mach_vm_map(mach_task_self(), &at, vm_page_size, 0,
                        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, MACH_PORT_NULL, 0,
                        FALSE, VM_PROT_NONE, VM_PROT_NONE, VM_INHERIT_NONE);
        if (kr != KERN_SUCCESS)
            log_debug("execve: could not retire the reported page: %s",
                      mach_error_string(kr));
    }
    reported_page = NULL;

    pthread_mutex_lock(&spawn_lock);
    send_right_free(&parent_reports);
    while (descendants)
        forget_descendant(&descendants);
    receive_port_free(reports);
    send_right_free(&reports);
    pthread_mutex_unlock(&spawn_lock);
}
