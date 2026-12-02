/*
 * Print Linux identities for comparison with vCPU timing records.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void exec_self(const char *path)
{
    execl(path, path, "after-exec", (char *) NULL);
    perror("execl");
    _exit(3);
}

static int vm_child(void *unused)
{
    syscall(SYS_exit, 0);
    return 1;
}

static void identify(void)
{
    dprintf(STDERR_FILENO, "%ld %ld\n", (long) getpid(), syscall(SYS_gettid));
}

static void *worker_main(void *exec_path)
{
    if (!exec_path) {
        struct timespec delay = {.tv_nsec = 200000000};
        if (nanosleep(&delay, NULL) < 0)
            _exit(4);
    }
    identify();
    if (exec_path)
        exec_self(exec_path);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc > 1)
        return 0;

    /* Send guest identities through a reused fd 2 to stdout. */
    if (close(STDERR_FILENO) < 0 || dup(STDOUT_FILENO) != STDERR_FILENO) {
        puts("failed to reuse fd 2");
        return 1;
    }
    identify();

    int status;
    pid_t child = fork();
    if (child == 0) {
        identify();
        exec_self(argv[0]);
    }
    if (child < 0 || waitpid(child, &status, 0) != child) {
        perror(child < 0 ? "fork" : "waitpid");
        return 2;
    }
    if (status != 0) {
        fprintf(stderr, "child wait status %d\n", status);
        return 2;
    }

    /* A waitable VM clone shares a host process, but the PID returned to the
     * parent by clone and waitpid is the child's own TID.
     */
    static char stack[65536] __attribute__((aligned(16)));
    child = clone(vm_child, stack + sizeof(stack), CLONE_VM | SIGCHLD, NULL);
    if (child < 0 || waitpid(child, &status, 0) != child || status != 0)
        return 2;
    dprintf(STDERR_FILENO, "%ld %ld\n", (long) child, (long) child);

    /* The fork child execs on its leader. Here the second worker asks the
     * leader to exec, so the worker must emit its own record as it stops.
     */
    for (int i = 0; i < 2; i++) {
        pthread_t worker;
        int rc = pthread_create(&worker, NULL, worker_main, i ? argv[0] : NULL);
        if (rc) {
            fprintf(stderr, "worker %d pthread_create failed (%d)\n", i, rc);
            return 1;
        }
        rc = pthread_join(worker, NULL);
        if (rc) {
            fprintf(stderr, "worker %d pthread_join failed (%d)\n", i, rc);
            return 1;
        }
    }
    fprintf(stderr, "worker exec returned\n");
    return 3;
}
