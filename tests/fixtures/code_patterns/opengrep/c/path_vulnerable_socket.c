/* A small file server on a socket: the client names the file it wants, and the name is opened
   below the share folder with no check for "..". */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static FILE *open_shared(const char *name)
{
    char path[512] = "/srv/share/";
    strncat(path, name, sizeof(path) - strlen(path) - 1);
    return fopen(path, "rb");  /* expect: sf-c-path */
}

void on_request(int fd)
{
    char name[256];
    ssize_t n = recvfrom(fd, name, sizeof(name) - 1, 0, NULL, NULL);
    if (n <= 0) return;
    name[n] = '\0';
    FILE *f = open_shared(name);
    if (f) fclose(f);
}
