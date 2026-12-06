/* Writes an export to a temporary file. */
#include <stdio.h>
#include <stdlib.h>

void export_rows(void) {
    char name[L_tmpnam];
    tmpnam(name);  /* expect: own-c-tmpfile */
    char tmpl[] = "/tmp/export-XXXXXX";
    mktemp(tmpl);  /* expect: own-c-tmpfile */
    FILE *f = fopen(name, "w");
    fclose(f);
}

#ifdef _WIN32
#define TEMP_NAME _tempnam
#else
#define TEMP_NAME tempnam
#endif

char *spool_name(void) {
    return TEMP_NAME("/var/spool/shop", "job");  /* expect: own-c-tmpfile */
}
