/* A small admin daemon: a job name read from a socket or a line typed in is added to a command
 * that runs in a shell, through the portability names the code base defines for its calls. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#ifdef _WIN32
#define RUN_SHELL _wsystem
#define OPEN_PIPE _popen
#define FMT_INTO _snprintf
#else
#define RUN_SHELL system
#define OPEN_PIPE popen
#define FMT_INTO snprintf
#endif

void run_job(int sock)
{
    char cmd[128] = "jobctl start ";
    size_t used = strlen(cmd);
    recv(sock, (char *)(cmd + used), sizeof(cmd) - used - 1, 0);
    RUN_SHELL(cmd);  // expect: own-c-shell
}

void show_job(void)
{
    char cmd[128] = "jobctl show ";
    size_t used = strlen(cmd);
    if (fgets(cmd + used, (int)(sizeof(cmd) - used), stdin) != NULL) {
        FILE *out = OPEN_PIPE(cmd, "r");  // expect: own-c-shell
        pclose(out);
    }
}

void label(char *out, const char *name)
{
    FMT_INTO(out, 64, name);  // expect: own-c-format
}

void label_job(int sock, char *out)
{
    char name[64];
    recv(sock, name, sizeof(name) - 1, 0);
    label(out, name);
}
