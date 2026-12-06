/* The job runner of a small admin daemon, in its own file: it runs what it is handed in a shell,
 * the last saved command too. The text comes from the network code in another file
 * (shell_vulnerable_across_net.c). */
#include <stdio.h>
#include <stdlib.h>

extern char *saved_command;

void run_report(char *command)
{
    system(command);  // expect: own-c-shell
}

void run_saved(void)
{
    char *command = saved_command;
    FILE *out = popen(command, "r");  // expect: own-c-shell
    pclose(out);
}

void log_line(const char *line)
{
    printf(line);  // expect: own-c-format
}
