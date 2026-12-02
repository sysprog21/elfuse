/*
 * Check the Linux memory model on both sides of a translated exec.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define GET_MODEL 0x6d4d444c
#define SET_MODEL 0x4d4d444c

static int check_model(void)
{
#ifdef __x86_64__
    const unsigned long model = 1;
#else
    const unsigned long model = 0;
#endif
    if (prctl(GET_MODEL, 0UL, 0UL, 0UL, 0UL) != (int) model ||
        prctl(SET_MODEL, model, 0UL, 0UL, 0UL) != 0)
        return 1;
    if (prctl(SET_MODEL, 1UL - model, 0UL, 0UL, 0UL) != -1 || errno != EINVAL)
        return 2;
    if (prctl(GET_MODEL, 1UL, 0UL, 0UL, 0UL) != -1 || errno != EINVAL)
        return 3;
    if (prctl(SET_MODEL, model, 1UL, 0UL, 0UL) != -1 || errno != EINVAL)
        return 4;
    return prctl(GET_MODEL, 0UL, 0UL, 0UL, 0UL) != (int) model;
}

static void *worker(void *arg)
{
    (void) arg;
    return (void *) (intptr_t) check_model();
}

int main(int argc, char **argv)
{
    if (check_model())
        return 10;
    pthread_t tid;
    void *result;
    if (pthread_create(&tid, NULL, worker, NULL) ||
        pthread_join(tid, &result) || result)
        return 11;
    int status;
    pid_t pid = fork();
    if (pid == 0)
        _exit(check_model());
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0)
        return 12;
    if (argc > 1) {
        execv(argv[1], argv + 1);
        return 13;
    }
    return 0;
}
