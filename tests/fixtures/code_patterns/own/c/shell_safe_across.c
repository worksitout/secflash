/* The admin daemon's timer, done carefully: it hands the job runner in another file only a fixed
 * command, and its own logger of the same name as the runner's is static, so a call here is not
 * the other file's. */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

void run_report(char *command);

static void log_line(const char *line)
{
    puts(line);
}

void on_timer(int sock)
{
    char cmd[64] = "report --daily";
    run_report(cmd);
    char name[64];
    recv(sock, name, sizeof(name) - 1, 0);
    log_line(name);
}
