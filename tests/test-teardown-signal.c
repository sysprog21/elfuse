/*
 * A signal raised for the first process during its teardown changes nothing
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * kill (the default) and sigio: the first process forks eight children, lets
 * them go after the last fork and returns 0. Each child then sends it SIGKILL,
 * 250 to 530 ms later, or writes, 250 to 1370 ms later, to a pipe whose read
 * end the first process armed with O_ASYNC, which raises SIGIO. On Linux the
 * run exits 0: the process has already exited. Under elfuse,
 * ELFUSE_TEARDOWN_DELAY_US holds the teardown after the guest memory is
 * unmapped, so signals arrive in that window, the SIGKILLs through the signal
 * drain and the SIGIOs from the O_ASYNC watcher. On a loaded host the first one
 * can arrive before the exit, and the run exits 137 or 157 without reaching it.
 *
 * sigio also leaves an exited CLONE_VM child unreaped. Its thread entry stays
 * active with SIGIO unblocked; without one, elfuse finds no thread to take the
 * SIGIO and does not write the shim page. The teardown also waits about a
 * second for that entry before the unmap, hence the longer spread.
 *
 * inflight: the process writes to its own armed pipe and returns 0 once the
 * SIGIO handler has run. Under elfuse, ELFUSE_ATTENTION_DELAY_US holds the
 * watcher, which has queued that SIGIO, before its write to the shim page, so
 * the teardown starts while the write is still to come.
 */

#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile sig_atomic_t got_sigio;

static void on_sigio(int sig)
{
    (void) sig;
    got_sigio = 1;
}

static int arm_async(int fd)
{
    if (fcntl(fd, F_SETOWN, getpid()) != 0)
        return -1;
    return fcntl(fd, F_SETFL, O_ASYNC);
}

static int vm_child(void *arg)
{
    (void) arg;
    return 0;
}

/* Leaves an exited CLONE_VM child that no wait has taken. The child's exit
 * clears tid and wakes the futex on it, so the loop returns once it has exited.
 * A waitid with WNOWAIT would say so too on Linux, but elfuse answers ECHILD
 * for a CLONE_VM child.
 */
static int leave_vm_child(void)
{
    static char stack[16384] __attribute__((aligned(16)));
    static volatile pid_t tid = -1;
    if (clone(vm_child, stack + sizeof(stack),
              CLONE_VM | CLONE_CHILD_CLEARTID | SIGCHLD, NULL, NULL, NULL,
              &tid) < 0)
        return -1;
    for (pid_t t; (t = tid) != 0;)
        syscall(SYS_futex, &tid, FUTEX_WAIT, t, NULL, NULL, 0);
    return 0;
}

static int inflight(int async_pipe[2])
{
    struct sigaction sa = {.sa_handler = on_sigio};
    if (sigaction(SIGIO, &sa, NULL) != 0 || arm_async(async_pipe[0]) != 0 ||
        write(async_pipe[1], "x", 1) != 1)
        return 1;
    for (int i = 0; i < 2000 && !got_sigio; i++)
        usleep(1000);
    return got_sigio ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "kill";
    int use_sigio = strcmp(mode, "sigio") == 0;
    pid_t root = getpid();
    int go[2], async_pipe[2];
    if (pipe(go) != 0 || pipe(async_pipe) != 0)
        return 1;
    if (strcmp(mode, "inflight") == 0)
        return inflight(async_pipe);
    for (int i = 0; i < 8; i++) {
        pid_t pid = fork();
        if (pid < 0)
            return 1;
        if (pid == 0) {
            char c;
            close(go[1]);
            if (read(go[0], &c, 1) != 1)
                _exit(1);
            usleep(250 * 1000 + i * (use_sigio ? 160 : 40) * 1000);
            if (!use_sigio)
                kill(root, SIGKILL);
            else if (write(async_pipe[1], "x", 1) != 1)
                _exit(1);
            _exit(0);
        }
    }
    if (use_sigio && (leave_vm_child() != 0 || arm_async(async_pipe[0]) != 0))
        return 1;
    if (write(go[1], "gggggggg", 8) != 8)
        return 1;
    return 0;
}
