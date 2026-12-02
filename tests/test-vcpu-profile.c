/*
 * Print Linux identities for comparison with vCPU timing records.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include <pthread.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void exec_self(const char *path)
{
    execl(path, path, "after-exec", (char *) NULL);
    perror("execl");
    _exit(3);
}

static void *identify(void *exec_path)
{
    dprintf(STDERR_FILENO, "%ld %ld\n", (long) getpid(), syscall(SYS_gettid));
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
    identify(NULL);

    int status;
    pid_t child = fork();
    if (child == 0) {
        identify(NULL);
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

    /* The child execs on its leader. Here the second worker asks the leader to
     * exec, so the worker must emit its own record as it stops.
     */
    for (int i = 0; i < 2; i++) {
        pthread_t worker;
        int rc = pthread_create(&worker, NULL, identify, i ? argv[0] : NULL);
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
