/* A device's remote-control daemon: the host name a client sends is pinged through a shell, in a
   helper function and through the code base's own name for system(). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define SYSTEM system

static void ping_host(const char *host)
{
    char cmd[300];
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", host);
    SYSTEM(cmd);  /* expect: sf-c-shell */
}

void on_client(int fd)
{
    char host[256];
    ssize_t n = recv(fd, host, sizeof(host) - 1, 0);
    if (n <= 0) return;
    host[n] = '\0';
    ping_host(host);
}
