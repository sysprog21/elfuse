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
 *
 * Returns what @spawn returned.
 */
int fork_snapshot_spawn(fork_snapshot_t *snap,
                        const guest_t *g,
                        int (*spawn)(void *arg),
                        void *arg);

/* posix_spawn for a child that is no fork child. Every spawn that can run
 * beside a fork goes through here, because a child started while a fork has its
 * port registered inherits a right to that port. The spawns in core/sysroot.c
 * do not need it: they run before the guest starts and after it has ended.
 *
 * Returns what posix_spawn returned.
 */
int fork_snapshot_spawn_other(pid_t *pid,
                              const char *path,
                              char *const argv[],
                              char *const envp[]);

/* Make the entry. The caller holds mmap_lock and has quiesced the sibling
 * vCPUs.
 *
 * Returns false when the caller has to copy the memory instead.
 */
bool fork_snapshot_take(fork_snapshot_t *snap, const guest_t *g);

/* Send the entry to the child at the other end of @ipc_sock.
 * Returns false when the child is gone.
 */
bool fork_snapshot_send(fork_snapshot_t *snap, int ipc_sock);

/* Release what @snap holds. Safe after any of the calls above failed. */
void fork_snapshot_release(fork_snapshot_t *snap);

/* Child side: answer the parent's port.
 * Returns the port the entry arrives on, or MACH_PORT_NULL when it cannot.
 */
mach_port_t fork_snapshot_connect(void);

/* Child side: receive the entry on @port and map it as the slab of @g. Takes
 * over @port.
 *
 * Returns false after logging the failure.
 */
bool fork_snapshot_map(mach_port_t port, int ipc_fd, guest_t *g);

/* The slab no longer shares pages with the parent's, after an execve: let the
 * processes this one reported to forget it. An unwritable page takes the place
 * of the reported one, so that nothing else is mapped there and taken for it.
 */
void fork_snapshot_retire(void);
