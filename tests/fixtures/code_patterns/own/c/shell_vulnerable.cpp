// Network tools that paste a host name into a shell command.
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

void ping(const char *host) {
    char cmd[256];
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", host);
    system(cmd);  // expect: own-c-shell
}

void lookup(const std::string &name) {
    std::string cmd = "nslookup " + name;
    FILE *out = popen(cmd.c_str(), "r");  // expect: own-c-shell
    pclose(out);
    std::system(("dig " + name).c_str());  // expect: own-c-shell
}

void trace(const char *host) {
    char cmd[128] = "traceroute ";
    strcat(cmd, host);  // expect: own-c-copy
    execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);  // expect: own-c-shell
}
