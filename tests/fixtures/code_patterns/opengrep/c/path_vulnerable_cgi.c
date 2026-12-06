/* File download, a CGI program. */
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>

int main(void) {
    char path[256];
    snprintf(path, sizeof path, "/var/shop/files/%s", getenv("QUERY_STRING"));
    FILE *f = fopen(path, "r");  /* expect: sf-c-path */
    int fd = open(getenv("PATH_INFO"), O_RDONLY);  /* expect: sf-c-path */
    unlink(getenv("HTTP_X_OLD"));  /* expect: sf-c-path */
    fclose(f);
    close(fd);
    return 0;
}
