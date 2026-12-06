/* Network tools page, a CGI program. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char cmd[256];
    const char *q = getenv("QUERY_STRING");
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", q);
    system(cmd);  /* expect: sf-c-shell */
    char look[256];
    strcpy(look, "nslookup ");
    strcat(look, getenv("HTTP_X_HOST"));
    FILE *out = popen(look, "r");  /* expect: sf-c-shell */
    pclose(out);
    char trace[128];
    sprintf(trace, "traceroute %s", q);
    execl("/bin/sh", "sh", "-c", trace, (char *)NULL);  /* expect: sf-c-shell */
    return 0;
}
