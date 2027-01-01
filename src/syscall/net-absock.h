/*
 * Abstract AF_UNIX emulation helpers
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

int absock_is_abstract_unix(const uint8_t *linux_sa, uint32_t addrlen);

/* Convert a guest sockaddr to the host form. Pathname AF_UNIX addresses go
 * through sysroot path translation (create semantics for bind, lookup for
 * connect/sendto/sendmsg), with over-long translated paths diverted through a
 * short symlink in the private absock dir; every other family delegates to
 * linux_to_mac_sockaddr.
 *
 * Returns the mac sockaddr length, or a negative LINUX errno usable directly as
 * the syscall result.
 */
int net_sockaddr_to_mac(const uint8_t *linux_sa,
                        uint32_t addrlen,
                        bool create,
                        struct sockaddr_storage *mac_sa);

/* When sun_path is a short symlink net_sockaddr_to_mac made for an over-long
 * path, copy the path it stands for into out and return true.
 */
bool absock_short_link_target(const char *sun_path, char *out, size_t out_sz);

/* Convert a host sockaddr back to the guest form. Pathname AF_UNIX addresses
 * are reverse-mapped through path_host_to_guest (undoing the over-length
 * shortening symlink first) so the guest reads back the spelling it bound or
 * connected with; every other family delegates to mac_to_linux_sockaddr. Same
 * return convention as mac_to_linux_sockaddr.
 */
int net_sockaddr_from_mac(const struct sockaddr *mac_sa,
                          uint32_t mac_len,
                          uint8_t *linux_sa,
                          uint32_t linux_sa_size);
int absock_rewrite_connect(const uint8_t *linux_sa,
                           uint32_t addrlen,
                           struct sockaddr_storage *mac_sa);
int absock_bind_prepare(const uint8_t *linux_sa,
                        uint32_t addrlen,
                        struct sockaddr_storage *mac_sa,
                        int guest_fd,
                        uint64_t generation,
                        uint64_t ofd_id,
                        int *out_len);
void absock_bind_commit(int idx, int guest_fd, uint64_t generation,
                        uint64_t ofd_id);
void absock_unregister_ofd(int guest_fd, uint64_t generation, uint64_t ofd_id);
void absock_bind_rollback(int idx);
bool absock_reverse_lookup(const char *fs_path,
                           uint8_t *out_name,
                           uint32_t *out_len);

/* Naming helpers, non-static only as a unit-test seam: no real volume can be
 * made to produce the collisions tests/test-absock-names-host.c proves
 * impossible, so the test feeds these directly.
 *
 * absock_encode_name spells the backing filename for an abstract-socket name
 * under @dir: hex of the bytes when it fits, else a literal prefix plus a
 * 64-bit FNV-1a tail. Deterministic across processes, which
 * absock_rewrite_connect requires: a connect must re-derive the path a bind in
 * another process produced.
 *
 * absock_link_name spells a shortening-link name for @host_path under @dir,
 * pid-scoped so no two live processes ever share a link and every exit-time
 * unlink is provably of the process's own property.
 *
 * Returns 0, or -1 with errno set to ENAMETOOLONG when @out cannot hold the
 * digest.
 */
void absock_encode_name(const char *dir,
                        const uint8_t *name,
                        uint32_t len,
                        char *out,
                        size_t out_sz);
int absock_link_name(const char *dir,
                     const char *host_path,
                     char *out,
                     size_t out_sz);
