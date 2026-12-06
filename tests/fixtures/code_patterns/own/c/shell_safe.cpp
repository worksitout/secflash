// The same tools, running the program directly or with fixed text only.
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

void ping(const char *host, int count) {
    char cmd[64];
    snprintf(cmd, sizeof cmd, "ping -c %d localhost", count);
    system(cmd);
    execlp("ping", "ping", "-c", "1", host, (char *)NULL);
    system("uptime");
    std::string fixed = "df -h";
    system(fixed.c_str());
    FILE *out = popen("whoami", "r");
    pclose(out);
}
