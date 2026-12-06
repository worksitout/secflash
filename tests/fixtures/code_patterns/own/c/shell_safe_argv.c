/* The print server done carefully: the queue name goes to lpq as one argument of its own, with
 * no shell in between; the shell forms that remain run fixed text only. */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SHELL_PATH "/bin/sh"
#define SHELL_RUN "-c"
#define RUN_LIST execl

static void start_list(char *job)
{
    RUN_LIST(SHELL_PATH, SHELL_PATH, SHELL_RUN, job, NULL);
}

void serve(int sock)
{
    char queue[64];
    recv(sock, queue, sizeof(queue) - 1, 0);
    execlp("lpq", "lpq", "-P", queue, (char *)NULL);
}

void restart(void)
{
    char job[64] = "lpc ";
    strcat(job, "restart all");
    start_list(job);
    char *argv[] = {SHELL_PATH, SHELL_RUN, "lpc status", NULL};
    execv(SHELL_PATH, argv);
}
