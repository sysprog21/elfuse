#pragma once

/* Anonymous files made in a private directory
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Each file is made inside a fresh mkdtemp directory under /tmp (mode 0700), so
 * no other local user can claim or replace its name while it has one, and both
 * the name and the directory are gone before the call returns. The modes are
 * set after each create, because the process umask is the guest's (umask passes
 * through) and a guest mask such as 0700 would leave the owner no access. Host
 * only: tmpfile_anon in utils.h is the variant without the directory.
 */

/* An APFS clone of @src_fd: O(metadata), and independent of the source once
 * either side writes. It has the source's mode, whatever the umask. @oflags is
 * the access mode of the descriptor returned (O_RDONLY or O_RDWR); it is
 * close-on-exec. @what names the directory, as /tmp/elfuse-<what>-XXXXXX.
 *
 * fclonefileat needs the destination on the same APFS volume as the source.
 * /tmp is APFS on every shipped macOS Apple Silicon configuration; a /tmp
 * remapped to another filesystem, or a source on another volume, makes the call
 * fail and the caller falls back to its own copy.
 *
 * Returns the fd, or -1 with errno set (non-APFS /tmp, EXDEV, ENOSPC, ...).
 */
int anon_file_clone(int src_fd, const char *what, int oflags);

/* An empty file, returned read-write, with a second, read-only descriptor of it
 * in @ro_fd that has its own file offset. Both are close-on-exec.
 *
 * Returns the read-write fd, or -1 with errno set and @ro_fd untouched.
 */
int anon_file_create(const char *what, int *ro_fd);
