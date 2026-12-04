/*
 * A SIGKILL sent to the first process after it has exited changes nothing
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The first process forks eight children, lets them go after the last fork and
 * returns 0. Each child then sends it SIGKILL, 50 to 190 ms later. On Linux the
 * run exits 0: the process has already exited. Under elfuse,
 * ELFUSE_TEARDOWN_DELAY_US holds the teardown after the guest memory is
 * unmapped, so the kills arrive in that window.
 */

#include <signal.h>
#include <unistd.h>

int main(void)
{
    pid_t root = getpid();
    int go[2];
    if (pipe(go) != 0)
        return 1;
    for (int i = 0; i < 8; i++) {
        pid_t pid = fork();
        if (pid < 0)
            return 1;
        if (pid == 0) {
            char c;
            close(go[1]);
            if (read(go[0], &c, 1) != 1)
                _exit(1);
            usleep(50 * 1000 + i * 20 * 1000);
            kill(root, SIGKILL);
            _exit(0);
        }
    }
    if (write(go[1], "gggggggg", 8) != 8)
        return 1;
    return 0;
}
