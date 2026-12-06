/* A small line-based status server, and its CGI page: what the client sends ends up as the
   format of the log and the page. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <syslog.h>

static void log_line(const char *line)
{
    syslog(LOG_INFO, line);  /* expect: sf-c-format */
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
    printf(q);  /* expect: sf-c-format */
    return 0;
}
