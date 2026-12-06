/* The same greeting with every copy given its size. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void greet(const char *user, const char *agent) {
    char line[64];
    char path[128];
    char small[16];
    snprintf(line, sizeof line, "%s%s", user, agent);
    strcpy(path, "/var/log/shop/");
    strcat(path, "today.log");
    sprintf(path, "/var/log/shop/%d.log", 42);
    sprintf(path, "/var/log/shop/%.20s.log", user);
    strcpy(line, small);
    char *copy = malloc(strlen(user) + 1);
    strcpy(copy, user);
    char word[16];
    scanf("%15s", word);
    sscanf(agent, "%15[^/]", word);
    sscanf(agent, "%15[^:]:%*s", word);
    free(copy);
}

void tag(const char *name) {
    char short_name[16];
    char *out = alloca(64);
    snprintf(short_name, sizeof short_name, "%s", name);
    strcpy(out, short_name);
}
