/*
 * Test AF_INET/AF_INET6 networking syscalls
 *
 * Copyright 2026 elfuse contributors
 * Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests: TCP self-connect (socket/bind/listen/connect/accept/send/recv),
 *        UDP loopback (sendto/recvfrom), AF_INET6 socket creation,
 *        setsockopt/getsockopt (SO_REUSEADDR, SO_SNDBUF, SO_RCVBUF),
 *        getsockopt SO_DOMAIN and SO_PROTOCOL
 *
 * Syscalls exercised: socket(198), bind(200), listen(201), connect(203),
 *                     accept(202), sendto(206), recvfrom(207),
 *                     getsockname(204), setsockopt(208), getsockopt(209),
 *                     shutdown(210), socketpair(199), sendmsg(211),
 *                     recvmsg(212), openat(56), pipe2(59), clone(220),
 *                     execve(221), wait4(260), close(57)
 */

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "test-harness.h"

int passes = 0, fails = 0;

static int ip_bool_roundtrip(int sock, int optname)
{
    int val = 42;
    if (setsockopt(sock, IPPROTO_IP, optname, &val, sizeof(val)) < 0)
        return -1;

    val = 0;
    socklen_t len = sizeof(val);
    if (getsockopt(sock, IPPROTO_IP, optname, &val, &len) < 0)
        return -1;

    return val;
}

static void test_tcp_udp(void)
{
    /* Test TCP self-connect: server binds, client connects, exchange data */
    TEST("TCP self-connect");
    {
        int server = socket(AF_INET, SOCK_STREAM, 0);
        if (server < 0) {
            FAIL("server socket");
            goto tcp_done;
        }

        /* Bind to 127.0.0.1:0 (kernel picks port) */
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;

        if (bind(server, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
            FAIL("bind");
            close(server);
            goto tcp_done;
        }
        if (listen(server, 1) < 0) {
            FAIL("listen");
            close(server);
            goto tcp_done;
        }

        /* Get assigned port */
        socklen_t alen = sizeof(addr);
        getsockname(server, (struct sockaddr *) &addr, &alen);

        /* Connect client */
        int client = socket(AF_INET, SOCK_STREAM, 0);
        if (client < 0) {
            FAIL("client socket");
            close(server);
            goto tcp_done;
        }
        if (connect(client, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
            FAIL("connect");
            close(client);
            close(server);
            goto tcp_done;
        }

        /* Accept connection */
        int conn = accept(server, NULL, NULL);
        if (conn < 0) {
            FAIL("accept");
            close(client);
            close(server);
            goto tcp_done;
        }

        /* Exchange data */
        const char *msg = "hello-tcp";
        send(client, msg, strlen(msg), 0);

        char buf[64];
        ssize_t n = recv(conn, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            EXPECT_TRUE(!strcmp(buf, msg), "data mismatch");
        } else
            FAIL("recv failed");

        close(conn);
        close(client);
        close(server);
    }
tcp_done:;

    /* Test UDP loopback: send + receive on same socket */
    TEST("UDP loopback");
    {
        int sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock < 0) {
            FAIL("socket");
            goto udp_done;
        }

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;

        if (bind(sock, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
            FAIL("bind");
            close(sock);
            goto udp_done;
        }

        /* Get assigned port */
        socklen_t alen = sizeof(addr);
        getsockname(sock, (struct sockaddr *) &addr, &alen);

        /* Send to self */
        const char *msg = "hello-udp";
        ssize_t sent = sendto(sock, msg, strlen(msg), 0,
                              (struct sockaddr *) &addr, sizeof(addr));
        if (sent < 0) {
            FAIL("sendto");
            close(sock);
            goto udp_done;
        }

        /* Receive */
        char buf[64];
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(sock, buf, sizeof(buf) - 1, 0,
                             (struct sockaddr *) &from, &flen);
        if (n > 0) {
            buf[n] = '\0';
            EXPECT_TRUE(!strcmp(buf, msg), "data mismatch");
        } else
            FAIL("recvfrom failed");

        close(sock);
    }
udp_done:;
}

static void test_efault_consumes(void)
{
    TEST("accept consumes pending connection on EFAULT");
    {
        int server = -1, client = -1;
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;

        server = socket(AF_INET, SOCK_STREAM, 0);
        if (server < 0) {
            FAIL("server socket");
        } else if (bind(server, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
            FAIL("bind");
        } else if (listen(server, 1) < 0) {
            FAIL("listen");
        } else {
            socklen_t alen = sizeof(addr);
            getsockname(server, (struct sockaddr *) &addr, &alen);

            client = socket(AF_INET, SOCK_STREAM, 0);
            if (client < 0) {
                FAIL("client socket");
            } else if (connect(client, (struct sockaddr *) &addr,
                               sizeof(addr)) < 0) {
                FAIL("connect");
            } else {
                struct sockaddr_in peer;
                errno = 0;
                int conn = accept(server, (struct sockaddr *) &peer, NULL);
                int saved_errno = errno;
                int fl = fcntl(server, F_GETFL, 0);
                int drained = 0;

                if (conn >= 0) {
                    close(conn);
                    FAIL("accept unexpectedly succeeded");
                } else if (saved_errno != EFAULT) {
                    FAIL("accept did not report EFAULT");
                } else if (fl < 0 ||
                           fcntl(server, F_SETFL, fl | O_NONBLOCK) < 0) {
                    FAIL("fcntl");
                } else {
                    errno = 0;
                    drained = accept(server, NULL, NULL);
                    EXPECT_TRUE(drained < 0 && errno == EAGAIN,
                                "pending connection was not consumed");
                }
            }
        }

        if (client >= 0)
            close(client);
        if (server >= 0)
            close(server);
    }

    TEST("recvfrom consumes datagram on EFAULT");
    {
        int sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock < 0) {
            FAIL("socket");
        } else {
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;

            if (bind(sock, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
                FAIL("bind");
            } else {
                socklen_t alen = sizeof(addr);
                char buf[64];
                struct sockaddr_in from;
                const char *msg = "drop-me";
                getsockname(sock, (struct sockaddr *) &addr, &alen);

                if (sendto(sock, msg, strlen(msg), 0, (struct sockaddr *) &addr,
                           sizeof(addr)) < 0) {
                    FAIL("sendto");
                } else {
                    errno = 0;
                    ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                                         (struct sockaddr *) &from, NULL);
                    int saved_errno = errno;
                    int fl = fcntl(sock, F_GETFL, 0);

                    if (n >= 0) {
                        FAIL("recvfrom unexpectedly succeeded");
                    } else if (saved_errno != EFAULT) {
                        FAIL("recvfrom did not report EFAULT");
                    } else if (fl < 0 ||
                               fcntl(sock, F_SETFL, fl | O_NONBLOCK) < 0) {
                        FAIL("fcntl");
                    } else {
                        errno = 0;
                        n = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
                        EXPECT_TRUE(n < 0 && errno == EAGAIN,
                                    "pending datagram was not consumed");
                    }
                }
            }
            close(sock);
        }
    }
}

static void test_ipv6(void)
{
    /* Test AF_INET6 socket creation + bind to ::1 */
    TEST("AF_INET6 socket + bind");
    {
        int sock = socket(AF_INET6, SOCK_STREAM, 0);
        if (sock < 0) {
            FAIL("socket");
            goto ipv6_done;
        }

        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_addr = in6addr_loopback;
        addr6.sin6_port = 0;

        if (bind(sock, (struct sockaddr *) &addr6, sizeof(addr6)) == 0) {
            /* Verify getsockname returns AF_INET6 */
            struct sockaddr_in6 out;
            socklen_t olen = sizeof(out);
            getsockname(sock, (struct sockaddr *) &out, &olen);
            EXPECT_TRUE(out.sin6_family == AF_INET6, "wrong family");
        } else
            FAIL("bind ::1");

        close(sock);
    }
ipv6_done:;

    TEST("IPV6_V6ONLY after bind still fails");
    {
        int sock = socket(AF_INET6, SOCK_STREAM, 0);
        if (sock >= 0) {
            struct sockaddr_in6 addr6;
            memset(&addr6, 0, sizeof(addr6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_loopback;
            addr6.sin6_port = 0;

            if (bind(sock, (struct sockaddr *) &addr6, sizeof(addr6)) < 0) {
                FAIL("bind ::1");
            } else {
                int val = 0;
                errno = 0;
                int rc = setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &val,
                                    sizeof(val));
                EXPECT_TRUE(rc < 0 && errno == EINVAL,
                            "setsockopt(IPV6_V6ONLY) did not fail with EINVAL");
            }
            close(sock);
        } else
            FAIL("socket failed");
    }
}

static void test_sockopts(void)
{
    /* Test setsockopt + getsockopt: SO_REUSEADDR */
    TEST("SO_REUSEADDR set+get");
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            int val = 1;
            if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val)) ==
                0) {
                int got = 0;
                socklen_t glen = sizeof(got);
                getsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &got, &glen);
                EXPECT_TRUE(got != 0, "SO_REUSEADDR not set");
            } else
                FAIL("setsockopt failed");
            close(sock);
        } else
            FAIL("socket failed");
    }

    /* Test SO_SNDBUF get */
    TEST("SO_SNDBUF getsockopt");
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            int val = 0;
            socklen_t vlen = sizeof(val);
            if (getsockopt(sock, SOL_SOCKET, SO_SNDBUF, &val, &vlen) == 0) {
                EXPECT_TRUE(val > 0, "SO_SNDBUF is 0");
            } else
                FAIL("getsockopt failed");
            close(sock);
        } else
            FAIL("socket failed");
    }

    TEST("cached SO_TYPE setsockopt still fails");
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            int val = 0;
            socklen_t len = sizeof(val);
            if (getsockopt(sock, SOL_SOCKET, SO_TYPE, &val, &len) < 0) {
                FAIL("getsockopt failed");
            } else {
                errno = 0;
                EXPECT_TRUE(setsockopt(sock, SOL_SOCKET, SO_TYPE, &val,
                                       sizeof(val)) < 0,
                            "setsockopt(SO_TYPE) unexpectedly succeeded");
            }
            close(sock);
        } else
            FAIL("socket failed");
    }

    TEST("cached SO_SNDLOWAT setsockopt still fails");
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            int val = 0;
            socklen_t len = sizeof(val);
            if (getsockopt(sock, SOL_SOCKET, SO_SNDLOWAT, &val, &len) < 0) {
                FAIL("getsockopt failed");
            } else {
                errno = 0;
                EXPECT_TRUE(setsockopt(sock, SOL_SOCKET, SO_SNDLOWAT, &val,
                                       sizeof(val)) < 0,
                            "setsockopt(SO_SNDLOWAT) unexpectedly succeeded");
            }
            close(sock);
        } else
            FAIL("socket failed");
    }

    TEST("SO_ACCEPTCONN setsockopt still fails");
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            int val = 0;
            errno = 0;
            EXPECT_TRUE(setsockopt(sock, SOL_SOCKET, SO_ACCEPTCONN, &val,
                                   sizeof(val)) < 0,
                        "setsockopt(SO_ACCEPTCONN) unexpectedly succeeded");
            close(sock);
        } else
            FAIL("socket failed");
    }

    /* Test SO_RCVBUF get */
    TEST("SO_RCVBUF getsockopt");
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            int val = 0;
            socklen_t vlen = sizeof(val);
            if (getsockopt(sock, SOL_SOCKET, SO_RCVBUF, &val, &vlen) == 0) {
                EXPECT_TRUE(val > 0, "SO_RCVBUF is 0");
            } else
                FAIL("getsockopt failed");
            close(sock);
        } else
            FAIL("socket failed");
    }

    TEST("IP boolean sockopts normalize to 1");
    {
        int sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock >= 0) {
            int pktinfo = ip_bool_roundtrip(sock, IP_PKTINFO);
            int recvttl = ip_bool_roundtrip(sock, IP_RECVTTL);
            int recvtos = ip_bool_roundtrip(sock, IP_RECVTOS);

            EXPECT_TRUE(pktinfo == 1 && recvttl == 1 && recvtos == 1,
                        "IP boolean sockopt returned non-normalized value");
            close(sock);
        } else
            FAIL("socket failed");
    }
}

/* Nonzero when SO_DOMAIN and SO_PROTOCOL of fd are the given values. */
static int identity_is(int fd, int domain, int protocol)
{
    int d = -1, p = -1;
    socklen_t dl = sizeof(d), pl = sizeof(p);
    return getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &d, &dl) == 0 &&
           getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &p, &pl) == 0 &&
           dl == sizeof(d) && pl == sizeof(p) && d == domain && p == protocol;
}

/* Send fd over a socketpair with SCM_RIGHTS; return the descriptor received. */
static int pass_fd(int fd)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
        return -1;
    char byte = 'x';
    struct iovec iov = {.iov_base = &byte, .iov_len = 1};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctl;
    memset(&ctl, 0, sizeof(ctl));
    struct msghdr msg = {.msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = ctl.buf,
                         .msg_controllen = sizeof(ctl.buf)};
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

    int got = -1;
    if (sendmsg(sv[0], &msg, 0) == 1) {
        memset(&ctl, 0, sizeof(ctl));
        msg.msg_controllen = sizeof(ctl.buf);
        cmsg = CMSG_FIRSTHDR(&msg);
        if (recvmsg(sv[1], &msg, 0) == 1 && cmsg &&
            cmsg->cmsg_type == SCM_RIGHTS)
            memcpy(&got, CMSG_DATA(cmsg), sizeof(int));
    }
    close(sv[0]);
    close(sv[1]);
    return got;
}

/* Python's multiprocessing asks a listening socket for SO_PROTOCOL in a process
 * that inherited it through fork and execve (#557), so the answer has to hold
 * for a descriptor this process did not create.
 */
static void test_socket_identity(const char *self)
{
    TEST("SO_DOMAIN and SO_PROTOCOL of new sockets");
    int un = socket(AF_UNIX, SOCK_STREAM, 0);
    int tcp = socket(AF_INET, SOCK_STREAM, 0);
    int udp6 = socket(AF_INET6, SOCK_DGRAM, 0);
    EXPECT_TRUE(identity_is(un, AF_UNIX, 0) &&
                    identity_is(tcp, AF_INET, IPPROTO_TCP) &&
                    identity_is(udp6, AF_INET6, IPPROTO_UDP),
                "wrong family or protocol");
    close(udp6);

    TEST("an accepted socket reports them");
    struct sockaddr_in addr = {.sin_family = AF_INET,
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t addr_len = sizeof(addr);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    int accepted = -1;
    if (bind(tcp, (struct sockaddr *) &addr, sizeof(addr)) == 0 &&
        listen(tcp, 1) == 0 &&
        getsockname(tcp, (struct sockaddr *) &addr, &addr_len) == 0 &&
        connect(client, (struct sockaddr *) &addr, sizeof(addr)) == 0)
        accepted = accept(tcp, NULL, NULL);
    EXPECT_TRUE(accepted >= 0 && identity_is(accepted, AF_INET, IPPROTO_TCP),
                "wrong family or protocol");

    /* Without an accepted socket the check above already failed. */
    if (accepted >= 0) {
        TEST("sockets kept across fork and execve report them");
        pid_t pid = fork();
        if (pid == 0) {
            char un_arg[16], tcp_arg[16], acc_arg[16];
            snprintf(un_arg, sizeof(un_arg), "%d", un);
            snprintf(tcp_arg, sizeof(tcp_arg), "%d", tcp);
            snprintf(acc_arg, sizeof(acc_arg), "%d", accepted);
            execl(self, self, "identity-child", un_arg, tcp_arg, acc_arg,
                  (char *) NULL);
            _exit(127);
        }
        int status = 0;
        EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                        WIFEXITED(status) && WEXITSTATUS(status) == 0,
                    "wrong family or protocol in the child");
    }

    TEST("a socket received by SCM_RIGHTS reports them");
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    int got = pass_fd(udp);
    EXPECT_TRUE(got >= 0 && identity_is(got, AF_INET, IPPROTO_UDP),
                "wrong family or protocol");
    if (got >= 0)
        close(got);
    close(udp);

    /* sk_getsockopt copies min(optlen, sizeof(int)) bytes and reports that. */
    int want = IPPROTO_TCP;
    unsigned char buf[8], untouched[8];
    memset(untouched, 0xa5, sizeof(untouched));
    socklen_t len = sizeof(buf);

    TEST("a long optlen is cut to an int");
    memset(buf, 0xa5, sizeof(buf));
    EXPECT_TRUE(getsockopt(tcp, SOL_SOCKET, SO_PROTOCOL, buf, &len) == 0 &&
                    len == sizeof(int) && !memcmp(buf, &want, sizeof(int)) &&
                    !memcmp(buf + 4, untouched, 4),
                "wrong length or bytes past the int written");

    TEST("a short optlen copies that much");
    memset(buf, 0xa5, sizeof(buf));
    len = 2;
    EXPECT_TRUE(getsockopt(tcp, SOL_SOCKET, SO_PROTOCOL, buf, &len) == 0 &&
                    len == 2 && !memcmp(buf, &want, 2) &&
                    !memcmp(buf + 2, untouched, 6),
                "wrong length or bytes past optlen written");

    TEST("a zero optlen copies nothing");
    memset(buf, 0xa5, sizeof(buf));
    len = 0;
    EXPECT_TRUE(getsockopt(tcp, SOL_SOCKET, SO_PROTOCOL, buf, &len) == 0 &&
                    len == 0 && !memcmp(buf, untouched, sizeof(buf)),
                "wrong length or bytes written");

    TEST("a negative optlen is refused");
    len = (socklen_t) -1;
    EXPECT_ERRNO(getsockopt(tcp, SOL_SOCKET, SO_PROTOCOL, buf, &len), EINVAL,
                 "expected EINVAL");

    TEST("SO_PROTOCOL cannot be set");
    EXPECT_ERRNO(setsockopt(tcp, SOL_SOCKET, SO_PROTOCOL, &want, sizeof(want)),
                 ENOPROTOOPT, "expected ENOPROTOOPT");

    TEST("a descriptor that is no socket is refused");
    int pfd[2] = {-1, -1};
    int val = 0;
    len = sizeof(val);
    EXPECT_TRUE(pipe(pfd) == 0 &&
                    getsockopt(pfd[0], SOL_SOCKET, SO_DOMAIN, &val, &len) < 0 &&
                    errno == ENOTSOCK,
                "expected ENOTSOCK");

    TEST("an O_PATH descriptor is refused");
    int opath = open(".", O_PATH);
    len = sizeof(val);
    EXPECT_TRUE(opath >= 0 &&
                    getsockopt(opath, SOL_SOCKET, SO_DOMAIN, &val, &len) < 0 &&
                    errno == EBADF,
                "expected EBADF");
    if (opath >= 0)
        close(opath);

    close(pfd[0]);
    close(pfd[1]);
    close(accepted);
    close(client);
    close(tcp);
    close(un);
}

int main(int argc, char **argv)
{
    if (argc == 5 && !strcmp(argv[1], "identity-child"))
        return identity_is(atoi(argv[2]), AF_UNIX, 0) &&
                       identity_is(atoi(argv[3]), AF_INET, IPPROTO_TCP) &&
                       identity_is(atoi(argv[4]), AF_INET, IPPROTO_TCP)
                   ? 0
                   : 1;

    printf("test-net: AF_INET/AF_INET6 networking tests\n");

    test_tcp_udp();
    test_efault_consumes();
    test_ipv6();
    test_sockopts();
    test_socket_identity(argv[0]);

    SUMMARY("test-net");
    return fails > 0 ? 1 : 0;
}
