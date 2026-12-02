/*
 * Replace host stderr after the run loop has resolved ELFUSE_VM_PROFILE.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <unistd.h>

#include "syscall/proc.h"

/* The first tick runs before hv_vcpu_run. Redirect fd 2 to stdout and stop here
 * so the driver can check both streams without creating a VM.
 */
static int redirect_and_stop(guest_t *g, void *opaque)
{
    (void) g;
    (void) opaque;
    return dup2(STDOUT_FILENO, STDERR_FILENO) < 0 ? 2 : 1;
}

int main(int argc, char **argv)
{
    (void) argv;
    /* Closing fd 2 before loop entry forces the private dup to fail. */
    if (argc > 1 && close(STDERR_FILENO) < 0)
        return 1;

    vcpu_run_hooks_t hooks = {.tick = redirect_and_stop};
    int rc = vcpu_run_loop_with_hooks(0, NULL, NULL, false, 0, NULL, &hooks);
    return rc == 1 ? 0 : 1;
}
