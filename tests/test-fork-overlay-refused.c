/*
 * fork when the child cannot map a shared file again
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A fork child maps the files of its parent's MAP_SHARED mappings itself. The
 * lane makes the host refuse that for the file in argv[1] once this program has
 * written through its mapping and forked once. The next child must not run on
 * the memory from before the file was mapped: the fork fails, or the child ends
 * before its first instruction.
 */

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

/* Fork a child that reads mem[0] and writes mem[1].
 * Returns its exit status, or -1 when there is none.
 */
static int child_status(volatile char *mem)
{
    pid_t pid = fork();
    if (pid == 0) {
        int saw = mem[0] == FROM_PARENT ? SAW_WRITE : SAW_OLD_BYTES;
        mem[1] = FROM_CHILD;
        _exit(saw);
    }
    int status;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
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
    EXPECT_TRUE(child_status(mem) == SAW_WRITE && mem[1] == FROM_CHILD,
                "not shared");

    char c;
    printf("ready\n");
    fflush(stdout);
    if (read(STDIN_FILENO, &c, 1) != 1)
        return 1;

    TEST("no child runs without the file mapping");
    int status = child_status(mem);
    EXPECT_TRUE(status != SAW_WRITE && status != SAW_OLD_BYTES,
                status == SAW_WRITE ? "it ran" : "it ran on old bytes");

    SUMMARY("test-fork-overlay-refused");
    return fails ? 1 : 0;
}
