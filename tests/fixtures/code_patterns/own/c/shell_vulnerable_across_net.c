/* The network side of the admin daemon: a report name read from a socket is added to a command
 * and handed to the job runner in shell_vulnerable_across_jobs.c, through a helper of this file,
 * a function pointer and the saved command; the line typed in is logged as a format there. */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

char *saved_command;

void run_report(char *command);
void log_line(const char *line);

static void hand_on(char *text)
{
    run_report(text);
}

void on_report(int sock)
{
    char cmd[128] = "report --name ";
    size_t used = strlen(cmd);
    recv(sock, (char *)(cmd + used), sizeof(cmd) - used - 1, 0);
    hand_on(cmd);
    void (*runner)(char *) = run_report;
    runner(cmd);
    saved_command = cmd;
}

void on_line(void)
{
    char line[256];
    if (fgets(line, sizeof(line), stdin) != NULL) {
        log_line(line);
    }
}
