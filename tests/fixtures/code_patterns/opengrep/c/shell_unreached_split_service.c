/* The helper: runs what it is given in a shell. Opengrep 2.0.0 did not follow C data into
   another file in our run, so the line is not expected yet. */
#include <stdlib.h>

void run_tool(const char *s) {
    system(s);
}
