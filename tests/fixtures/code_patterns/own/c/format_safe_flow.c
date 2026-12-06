/* The chat done carefully: the player's line is an argument of a fixed format; the helpers that
 * take a format are only handed fixed text, here or in a variable that holds nothing else. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>

static void note(const char *line)
{
    syslog(LOG_NOTICE, line);
}

static void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

void on_chat(int client)
{
    char line[256];
    ssize_t n = recv(client, line, sizeof(line) - 1, 0);
    if (n <= 0) return;
    line[n] = '\0';
    char banner[64] = "";
    strcpy(banner, "chat started\n");
    note(banner);
    say("chat: %s\n", line);
    printf(banner);
}
