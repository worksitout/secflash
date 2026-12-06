/* A CGI program that hands the query to a helper in another file. */
#include <stdlib.h>
#include "tools.h"

int main(void) {
    const char *q = getenv("QUERY_STRING");
    run_tool(q);
    return 0;
}
