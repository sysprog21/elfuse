#pragma once

/* Copy-on-write snapshot of guest memory for fork
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The parent makes a copy-on-write Mach memory entry for its whole slab and
 * sends it to the fork child, which maps it. Neither side copies a page until
 * one of them writes to it.
 *
 * A Mach port right cannot cross the fork socket, so the two sides first set up
 * a Mach channel: the child inherits a send right to the parent's port through
 * mach_ports_register, and answers with a send right to its own.
 */

#include <mach/mach.h>
#include <stdbool.h>
#include <sys/types.h>

#include "core/guest.h"

typedef struct {
    mach_port_t hello; /* the child's first message arrives here */
    mach_port_t entry;
} fork_snapshot_t;

/* Set @snap up and give the child that @spawn starts a send right to it.
 * Without a channel the spawn still runs, and fork_snapshot_take then fails.
 * After the spawn, makes the kernel merge the copies that earlier forks left.
 * That takes time for each live descendant, so call this before the sibling
 * vCPUs are quiesced and without mmap_lock.
 *
 * Returns what @spawn returned.
 */
int fork_snapshot_spawn(fork_snapshot_t *snap,
                        int (*spawn)(void *arg),
                        void *arg);

/* posix_spawn for a child that is no fork child. Every spawn that can run
 * beside a fork goes through here, because a child started while a fork has its
 * port registered inherits a right to that port. The spawns in core/sysroot.c
 * do not need it: they run before the guest starts and after it has ended. The
 * child inherits no descriptor but stdin, stdout and stderr.
 *
 * Returns 0, or the error number of the call that failed.
 */
int fork_snapshot_spawn_other(pid_t *pid,
                              const char *path,
                              char *const argv[],
                              char *const envp[]);

/* Make the entry. The caller holds mmap_lock and has quiesced the sibling
 * vCPUs.
 *
 * Returns false, after fork_snapshot_warn_copy, when the caller has to copy the
 * memory instead.
 */
bool fork_snapshot_take(fork_snapshot_t *snap, const guest_t *g);

/* Send the entry to the child at the other end of @ipc_sock.
 * Returns false when the child is gone.
 */
bool fork_snapshot_send(fork_snapshot_t *snap, int ipc_sock);

/* Release what @snap holds. Safe after any of the calls above failed. */
void fork_snapshot_release(fork_snapshot_t *snap);

/* Take the reports of descendants that have arrived, and forget the descendants
 * that are gone. Called at the end of a fork and when a child has been reaped,
 * to keep a right to a process no longer than needed.
 */
void fork_snapshot_prune(void);

/* Report that a fork copies the memory because of @why: as a warning the first
 * time in this process, at debug level after that.
 */
void fork_snapshot_warn_copy(const char *why);

/* Child side: take the ports the parent registered, and clear the registration
 * so that no process started from here inherits them. Every fork child calls
 * this first, whether or not it then calls fork_snapshot_connect.
 */
void fork_snapshot_inherit(void);

/* Child side: answer the parent's port.
 * Returns the port the entry arrives on, or MACH_PORT_NULL when it cannot.
 */
mach_port_t fork_snapshot_connect(void);

/* Child side, when the memory is copied instead: release the ports the parent
 * registered.
 */
void fork_snapshot_decline(void);

/* Child side: receive the entry on @port and map it as the slab of @g. Takes
 * over @port.
 *
 * Also sends the parent and the grandparent a send right to this process's task
 * control port, for the page that settle_descendants copies. They turn it into
 * a read port at their next fork_snapshot_prune or fork, and drop that at the
 * first one after this process has exited. With a read port they can read all
 * of this process's memory and suspend it, but not write to it.
 *
 * Returns false after logging the failure.
 */
bool fork_snapshot_map(mach_port_t port, int ipc_fd, guest_t *g);

/* The slab no longer shares pages with that of any other process, after an
 * execve: let the processes this one reported to forget it, and forget those
 * that reported here. An unwritable page takes the place of the reported one,
 * so that nothing else is mapped there and taken for it.
 */
void fork_snapshot_retire(void);
