/*
 * Anonymous files made in a private directory
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/clonefile.h>
#include <sys/stat.h>

#include "runtime/anon-file.h"

/* The directory, and the file's name inside it. */
typedef struct {
    char dir[64];
    char path[64];
} anon_name_t;

static int anon_dir_make(anon_name_t *n, const char *what)
{
    int len = snprintf(n->dir, sizeof(n->dir), "/tmp/elfuse-%s-XXXXXX", what);
    if (len < 0 || (size_t) len >= sizeof(n->dir) - sizeof("/f")) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (!mkdtemp(n->dir))
        return -1;
    if (chmod(n->dir, 0700) < 0) {
        int saved_errno = errno;
        (void) rmdir(n->dir);
        errno = saved_errno;
        return -1;
    }
    snprintf(n->path, sizeof(n->path), "%s/f", n->dir);
    return 0;
}

/* Best effort: an open descriptor alone keeps the file, so a name or directory
 * left behind wastes an entry in /tmp and nothing more.
 */
static void anon_dir_drop(const anon_name_t *n)
{
    int saved_errno = errno;
    (void) unlink(n->path);
    (void) rmdir(n->dir);
    errno = saved_errno;
}

int anon_file_clone(int src_fd, const char *what, int oflags)
{
    anon_name_t n;
    if (anon_dir_make(&n, what) < 0)
        return -1;
    int fd = -1;
    if (fclonefileat(src_fd, AT_FDCWD, n.path, 0) == 0)
        fd = open(n.path, oflags | O_NOFOLLOW | O_CLOEXEC);
    anon_dir_drop(&n);
    return fd;
}

int anon_file_create(const char *what, int *ro_fd)
{
    anon_name_t n;
    if (anon_dir_make(&n, what) < 0)
        return -1;
    int fd =
        open(n.path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    int ro = fd >= 0 && fchmod(fd, 0600) == 0
                 ? open(n.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                 : -1;
    anon_dir_drop(&n);
    if (ro < 0) {
        if (fd >= 0) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
        }
        return -1;
    }
    *ro_fd = ro;
    return fd;
}
