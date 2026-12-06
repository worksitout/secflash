/* A game server's chat: a line a player sends is logged through the server's own helpers, which
 * use it as the format; also through a logger that hands its format to vfprintf. */
#include <stdarg.h>
#include <stdio.h>
#include <sys/socket.h>
#include <syslog.h>

static void note(const char *line)
{
    syslog(LOG_NOTICE, line);  /* expect: own-c-format */
}

static void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);  /* expect: own-c-format */
    va_end(ap);
}

void on_chat(int client)
{
    char line[256];
    ssize_t n = recv(client, line, sizeof(line) - 1, 0);
    if (n <= 0) return;
    line[n] = '\0';
    note(line);
    say(line);
}
