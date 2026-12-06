/* Echoes the visitor's message to the page and the log. */
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>

int main(void) {
    const char *msg = getenv("QUERY_STRING");
    printf(msg);  /* expect: own-c-format */
    fprintf(stderr, msg);  /* expect: own-c-format */
    syslog(LOG_INFO, msg);  /* expect: own-c-format */
    char out[256];
    snprintf(out, sizeof out, msg);  /* expect: own-c-format */
    return 0;
}
