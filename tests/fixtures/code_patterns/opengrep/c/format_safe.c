/* The status server done carefully: what the client sends is an argument of a fixed format. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <syslog.h>

static void log_line(const char *line)
{
    syslog(LOG_INFO, "client: %s", line);
}

void serve_client(int fd)
{
    char line[256];
    ssize_t n = recv(fd, line, sizeof(line) - 1, 0);
    if (n <= 0) return;
    line[n] = '\0';
    log_line(line);
}

int page(void)
{
    const char *q = getenv("QUERY_STRING");
    printf("Content-type: text/plain\n\n");
    printf("%s\n", q);
    fprintf(stderr, "%d bytes\n", atoi(q));
    return 0;
}
