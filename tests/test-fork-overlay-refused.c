/*
 * fork when the child cannot map a shared file again
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A fork child maps the files of its parent's MAP_SHARED mappings itself. The
 * lane makes the host refuse that for the file in argv[1] once this program has
 * written through its mapping and forked once. The next child must not run on
 * the memory from before the file was mapped, so that fork fails with ENOMEM.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

#define LEN 16384
#define FROM_PARENT 'P'
#define FROM_CHILD 'C'

/* What a child that runs exits with. */
#define SAW_WRITE 40
#define SAW_OLD_BYTES 41

/* Fork a child that reads mem[0] and writes mem[1], and wait for it.
 * Returns 0 with its wait status in *status, the errno of a failed fork, or -1
 * when the wait failed.
 */
static int run_child(volatile char *mem, int *status)
{
    pid_t pid = fork();
    if (pid == 0) {
        int saw = mem[0] == FROM_PARENT ? SAW_WRITE : SAW_OLD_BYTES;
        mem[1] = FROM_CHILD;
        _exit(saw);
    }
    if (pid < 0)
        return errno;
    return waitpid(pid, status, 0) == pid ? 0 : -1;
}

int main(int argc, char **argv)
{
    int fd = argc > 1 ? open(argv[1], O_RDWR) : -1;
    volatile char *mem =
        mmap(NULL, LEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    mem[0] = FROM_PARENT;

    TEST("a child shares the file mapping");
    int status = 0;
    int err = run_child(mem, &status);
    EXPECT_TRUE(err == 0 && WIFEXITED(status) &&
                    WEXITSTATUS(status) == SAW_WRITE && mem[1] == FROM_CHILD,
                "not shared");

    char c;
    printf("ready\n");
    fflush(stdout);
    if (read(STDIN_FILENO, &c, 1) != 1)
        return 1;

    TEST("no child runs without the file mapping");
    mem[1] = 0;
    err = run_child(mem, &status);
    char got[80];
    if (err)
        snprintf(got, sizeof(got), "%s failed, errno %d, not ENOMEM",
                 err < 0 ? "waitpid" : "fork", err < 0 ? errno : err);
    else if (WIFSIGNALED(status))
        snprintf(got, sizeof(got), "fork worked, signal %d ended the child",
                 WTERMSIG(status));
    else
        snprintf(got, sizeof(got), "fork worked, the child exited with %d%s",
                 WEXITSTATUS(status),
                 WEXITSTATUS(status) == SAW_OLD_BYTES ? " on old bytes" : "");
    EXPECT_TRUE(err == ENOMEM && mem[1] == 0, got);

    SUMMARY("test-fork-overlay-refused");
    return fails ? 1 : 0;
}
