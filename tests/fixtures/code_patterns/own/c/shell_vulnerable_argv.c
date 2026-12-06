/* A print server's job runner: the queue name read from a client is handed to a shell in the
 * exec and spawn forms, with the shell, its -c and the command behind the code base's own
 * #defines, and through helper functions of this file. */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef _WIN32
#define SHELL_PATH "C:\\Windows\\System32\\cmd.exe"
#define SHELL_RUN "/c"
#define RUN_LIST _execl
#define RUN_ARRAY _execv
#else
#define SHELL_PATH "/bin/sh"
#define SHELL_RUN "-c"
#define RUN_LIST execl
#define RUN_ARRAY execv
#endif
#define JOB_TEXT job

static void start_list(char *job)
{
    RUN_LIST(SHELL_PATH, SHELL_PATH, SHELL_RUN, JOB_TEXT, NULL);  // expect: own-c-shell
}

static void start_array(const char *job)
{
    char *argv[] = {SHELL_PATH, SHELL_RUN, (char *)job, NULL};
    RUN_ARRAY(SHELL_PATH, argv);  // expect: own-c-shell
}

static char *read_queue(int sock, char *into, size_t size)
{
    recv(sock, into, size - 1, 0);
    return into;
}

void serve(int sock)
{
    char line[128] = "lpq -P ";
    size_t used = strlen(line);
    recv(sock, line + used, sizeof(line) - used - 1, 0);
    start_list(line);
}

void serve_array(int sock)
{
    char buf[128];
    char *job = read_queue(sock, buf, sizeof buf);
    start_array(job);
}

void serve_spawn(void)
{
    char job[128] = "lprm ";
    size_t used = strlen(job);
    if (fgets(job + used, (int)(sizeof(job) - used), stdin) != NULL) {
        _spawnl(_P_WAIT, SHELL_PATH, SHELL_PATH, SHELL_RUN, job, NULL);  // expect: own-c-shell
    }
}
