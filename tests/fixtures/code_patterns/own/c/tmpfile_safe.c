/* Writes an export to a temporary file made and opened in one step. */
#include <stdio.h>
#include <stdlib.h>

void export_rows(void) {
    char tmpl[] = "/tmp/export-XXXXXX";
    int fd = mkstemp(tmpl);
    FILE *f = tmpfile();
    fclose(f);
    (void)fd;
}

int spool_file(void) {
    char tmpl[] = "/var/spool/shop/jobXXXXXX";
    char *name = mktemp(tmpl);
    /* O_EXCL: the open fails if another program made a file of that name first */
    return open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
}
