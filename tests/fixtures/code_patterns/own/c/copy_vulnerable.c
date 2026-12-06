/* Builds a greeting and a log line from what the visitor sent. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void greet(const char *user, const char *agent) {
    char line[64];
    char path[128];
    strcpy(line, user);  /* expect: own-c-copy */
    strcat(line, agent);  /* expect: own-c-copy */
    sprintf(path, "/var/log/shop/%s.log", user);  /* expect: own-c-copy */
    char word[16];
    scanf("%s", word);  /* expect: own-c-copy */
    sscanf(agent, "%[^/]/%d", word, &line[0]);  /* expect: own-c-copy */
    puts(line);
}

void tag(const char *name) {
    char long_name[256];
    char short_tag[16];
    char *out = short_tag;
    strncpy(long_name, name, sizeof long_name - 1);
    long_name[sizeof long_name - 1] = '\0';
    strcpy(out, long_name);  /* expect: own-c-copy */
}
