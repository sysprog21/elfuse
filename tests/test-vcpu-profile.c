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

static void *identify(void *arg)
{
    (void) arg;
    printf("%ld %ld\n", (long) getpid(), syscall(SYS_gettid));
    fflush(stdout);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc > 1)
        return 0;
    identify(NULL);
    /* Sequential workers allow HVF to reuse a handle. */
    for (int i = 0; i < 2; i++) {
        pthread_t worker;
        int rc = pthread_create(&worker, NULL, identify, NULL);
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
    int status;
    pid_t child = fork();
    if (child == 0) {
        identify(NULL);
        _exit(0);
    }
    if (child < 0 || waitpid(child, &status, 0) != child) {
        perror(child < 0 ? "fork" : "waitpid");
        return 2;
    }
    if (status != 0) {
        fprintf(stderr, "child wait status %d\n", status);
        return 2;
    }
    execl(argv[0], argv[0], "after-exec", (char *) NULL);
    perror("execl");
    return 3;
}
