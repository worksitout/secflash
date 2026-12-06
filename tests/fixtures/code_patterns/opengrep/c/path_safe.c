/* File download keeping only the file's own name, or a number. */
#include <stdio.h>
#include <stdlib.h>
#include <libgen.h>

int main(void) {
    char path[256];
    char *name = basename(getenv("QUERY_STRING"));
    snprintf(path, sizeof path, "/var/shop/files/%s", name);
    FILE *f = fopen(path, "r");
    char note[64];
    snprintf(note, sizeof note, "/var/shop/notes/%d.txt", atoi(getenv("PATH_INFO")));
    FILE *g = fopen(note, "r");
    FILE *h = fopen("/var/shop/index.html", "r");
    fclose(f);
    fclose(g);
    fclose(h);
    return 0;
}
