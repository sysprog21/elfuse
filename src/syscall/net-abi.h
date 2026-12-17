/*
 * Socket ABI translation helpers
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

int socket_small_int_normalize(int level, int optname, int value);
int socket_opt_uses_small_int(int level, int optname);
int translate_small_int_sockopt(int level,
                                int optname,
                                int *mac_level,
                                int *mac_optname);
int translate_af_to_mac(int linux_af);

/* The Linux address family and the protocol number of a host socket, for
 * SO_DOMAIN and SO_PROTOCOL: macOS has neither option. Asked of the host
 * socket, not of the per-fd option cache, because the cache does not follow a
 * socket through fork or SCM_RIGHTS. The host reports the protocol a socket
 * created with 0 was given (IPPROTO_TCP, IPPROTO_UDP), as Linux does, and the
 * protocol numbers are the same on both systems. XNU's socreate_internal keeps
 * the protocol of the protosw entry it matched, though, not the one asked for,
 * so a raw socket whose protocol has no entry of its own (socket(AF_INET,
 * SOCK_RAW, 253), host root only) reads 0 where Linux reports 253.
 *
 * Returns false with errno set (ENOTSOCK when host_fd is not a socket).
 */
bool socket_host_identity(int host_fd, int *linux_domain, int *protocol);

int linux_to_mac_sockaddr(const void *linux_sa,
                          uint32_t linux_len,
                          struct sockaddr_storage *mac_sa);
int mac_to_linux_sockaddr(const struct sockaddr *mac_sa,
                          socklen_t mac_len,
                          uint8_t *linux_sa,
                          uint32_t linux_buf_len);
int extract_sock_type(int linux_type);
int extract_sock_nonblock(int linux_type);
int extract_sock_cloexec(int linux_type);
int translate_sockopt(int linux_optname);
int translate_ip_sockopt_to_mac(int linux_optname);
int translate_ip_cmsg_to_mac(int linux_type);
int translate_ip_cmsg_to_linux(int mac_type);
int translate_msg_flags(int linux_flags);
int mac_to_linux_msg_flags(int mac_flags);
int sockaddr_has_zero_port(const struct sockaddr_storage *sa);
void sockaddr_set_port(struct sockaddr_storage *sa, in_port_t port);
