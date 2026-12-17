/*
 * The names a program started by execveat sees: AT_EXECFN and the process name
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Linux reports the path execveat was given, not the file it leads to: as it is
 * when it is absolute, as /dev/fd/<dirfd>/<path> when it is relative to a
 * descriptor, and as /dev/fd/<fd> for an empty path, where the process name is
 * the file's. Each case starts a copy of this program through a symlink or a #!
 * script, and the copy compares.
 *
 * Usage: test-execveat-name
 *        COPY [SCRIPT] check EXECFN COMM   (internal)
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"
#include "test-util.h"

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

int passes = 0, fails = 0;

typedef struct {
    int fd, flags;
    const char *path, *execfn, *comm;
} exec_case_t;

static int check(const char *want_execfn, const char *want_comm)
{
    const char *execfn = (const char *) getauxval(AT_EXECFN);
    char stat[512] = "";
    int fd = open("/proc/self/stat", O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, stat, sizeof(stat) - 1) : -1;
    char *comm = n > 0 ? strchr(stat, '(') : NULL;
    char *end = n > 0 ? strrchr(stat, ')') : NULL;
    if (!execfn || !comm || !end)
        return 1;
    *end = '\0';
    comm++;
    if (!strcmp(execfn, want_execfn) && !strcmp(comm, want_comm))
        return 0;
    printf("(AT_EXECFN: %s, comm: %s) ", execfn, comm);
    return 1;
}

static void *exec_it(void *arg)
{
    const exec_case_t *c = arg;
    char *argv[] = {"copy", "check", (char *) c->execfn, (char *) c->comm,
                    NULL};
    char *envp[] = {NULL};
    syscall(SYS_execveat, c->fd, c->path, argv, envp, c->flags);
    printf("(execveat: %s) ", strerror(errno));
    _exit(1);
}

static void run(const char *what, exec_case_t c, int from_thread)
{
    TEST(what);
    pid_t pid = fork();
    if (pid == 0) {
        pthread_t t;
        if (!from_thread)
            exec_it(&c);
        int err = pthread_create(&t, NULL, exec_it, &c);
        if (err == 0)
            err = pthread_join(t, NULL);
        printf("(thread: %s) ", strerror(err));
        _exit(1);
    }
    int st = -1;
    waitpid(pid, &st, 0);
    EXPECT_TRUE(WIFEXITED(st) && WEXITSTATUS(st) == 0,
                "another name, or no exec");
}

static int copy_self(int dir)
{
    int in = open("/proc/self/exe", O_RDONLY);
    int out = openat(dir, "copy", O_CREAT | O_WRONLY, 0755);
    return in >= 0 && out >= 0 && copy_fd(in, out) && close(in) == 0 &&
           close(out) == 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 4 && !strcmp(argv[argc - 3], "check"))
        return check(argv[argc - 2], argv[argc - 1]);
    if (argc > 1)
        return 2;

    char dir[] = "/tmp/execveat-name-XXXXXX";
    char path[128], rel[64], dot[64], empty[64], script[64], longer[64];
    if (!mkdtemp(dir) || chmod(dir, 0755) < 0) {
        perror("mkdtemp");
        return 1;
    }
    int d = open(dir, O_RDONLY | O_DIRECTORY);
    int s = openat(d, "script", O_CREAT | O_WRONLY, 0755);
    if (!copy_self(d) || symlinkat("copy", d, "alias") < 0 ||
        symlinkat("copy", d, "alias-of-sixteen") < 0 ||
        dprintf(s, "#!%s/copy\n", dir) < 0 || close(s) < 0) {
        perror("setup");
        return 1;
    }
    int file = openat(d, "alias", O_RDONLY);
    snprintf(path, sizeof(path), "%s/alias", dir);
    snprintf(rel, sizeof(rel), "/dev/fd/%d/alias", d);
    snprintf(dot, sizeof(dot), "/dev/fd/%d/./alias", d);
    snprintf(longer, sizeof(longer), "/dev/fd/%d/alias-of-sixteen", d);
    snprintf(script, sizeof(script), "/dev/fd/%d/script", d);
    snprintf(empty, sizeof(empty), "/dev/fd/%d", file);

    printf("test-execveat-name\n");
    const exec_case_t relative = {d, 0, "alias", rel, "alias"};
    run("a name relative to a descriptor", relative, 0);
    run("the same from a second thread", relative, 1);
    run("a name that starts with ./",
        (exec_case_t) {d, 0, "./alias", dot, "alias"}, 0);
    run("an absolute path", (exec_case_t) {d, 0, path, path, "alias"}, 0);
    run("a name of 16 bytes, cut to 15",
        (exec_case_t) {d, 0, "alias-of-sixteen", longer, "alias-of-sixtee"}, 0);
    run("an empty path", (exec_case_t) {file, AT_EMPTY_PATH, "", empty, "copy"},
        0);
    run("a script", (exec_case_t) {d, 0, "script", script, "script"}, 0);

    unlinkat(d, "alias", 0);
    unlinkat(d, "alias-of-sixteen", 0);
    unlinkat(d, "copy", 0);
    unlinkat(d, "script", 0);
    rmdir(dir);
    SUMMARY("test-execveat-name");
    return fails ? 1 : 0;
}
