/*
 * Stop before the first hypervisor call with host stderr redirected.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <unistd.h>

#include "syscall/proc.h"

static int stop(guest_t *g, void *opaque)
{
    return 1;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "closed") && close(STDERR_FILENO) < 0)
        return 1;

    if (argc > 2) {
        /* A Python environment mapping cannot represent these entries. */
        char *envp[] = {"ELFUSE_VM_PROFILE=1", "DUP=first",
                        "DUP=second",          "BARE",
                        "=nameless",           NULL};
        execve(argv[2], &argv[2], envp);
        return 1;
    }

    if (vm_profile_init() != (argc == 1))
        return 1;

    /* Reuse fd 2 before the first loop, as a startup open could. */
    if (dup2(STDOUT_FILENO, STDERR_FILENO) < 0)
        return 1;

    vcpu_run_hooks_t hooks = {.tick = stop};
    int rc = vcpu_run_loop_with_hooks(0, NULL, NULL, false, 0, NULL, &hooks);

    /* Start the flush deadline only after the driver drains the pipe. */
    char go;
    if (rc != 1 || write(STDOUT_FILENO, "done", 4) != 4 ||
        read(STDIN_FILENO, &go, 1) != 1)
        return 1;
    vm_profile_flush();
    return 0;
}
