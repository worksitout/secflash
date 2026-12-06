/* Echoes the visitor's message as text inside a fixed format. */
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <libintl.h>

#define BANNER "Shop 1.0\n"
#define _(s) gettext(s)

int main(void) {
    const char *msg = getenv("QUERY_STRING");
    const char *hello = "Content-type: text/plain\n\n";
    printf("%s", msg);
    fprintf(stderr, "%s\n", msg);
    syslog(LOG_INFO, "%s", msg);
    printf(BANNER);
    printf(hello);
    printf(_("Welcome\n"));
    printf(msg ? "yes\n" : "no\n");
    return 0;
}

static void usage(void)
{
    fprintf(stdout, "usage: shop [--port n]\n\
        --port  the port to listen on\n");
}
