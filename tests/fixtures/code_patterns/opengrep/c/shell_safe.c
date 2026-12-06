/* The same page, with only a number pasted in or the program run directly. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char cmd[64];
    const char *q = getenv("QUERY_STRING");
    snprintf(cmd, sizeof cmd, "ping -c %d localhost", atoi(q));
    system(cmd);
    system("uptime");
    system(getenv("HOME"));
    execlp("ping", "ping", "-c", "1", q, (char *)NULL);
    return 0;
}
