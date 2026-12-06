/* The same daemon done carefully: the input read in a function above never reaches this
 * function's command, which holds fixed text only, and the label is printed with a format. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define RUN_SHELL system
#define FMT_INTO snprintf

void read_name(int sock, char *name, size_t size)
{
    recv(sock, name, size - 1, 0);
}

void restart_all(void)
{
    char cmd[64] = "jobctl ";
    strcat(cmd, "restart --all");
    RUN_SHELL(cmd);
}

void label(char *out, const char *name)
{
    FMT_INTO(out, 64, "%s", name);
}
