/*
 * fork after the elfuse binary on disk was replaced
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The lane, tests/test-fork-replaced-binary.sh, puts something in place of the
 * binary that runs this program, then sends it a line. The fork has to fail
 * rather than hang.
 */

#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

int main(void)
{
    char c;
    printf("ready\n");
    fflush(stdout);
    if (read(STDIN_FILENO, &c, 1) != 1)
        return 1;

    TEST("fork fails when its child is another build");
    pid_t pid = fork();
    if (pid == 0)
        _exit(0);
    if (pid > 0)
        waitpid(pid, NULL, 0);
    EXPECT_TRUE(pid < 0, "fork succeeded");

    SUMMARY("test-fork-replaced-binary");
    return fails ? 1 : 0;
}
