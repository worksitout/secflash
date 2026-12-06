/* Reads a name from the terminal with its size. */
#include <stdio.h>

int main(void) {
    char name[32];
    if (fgets(name, sizeof name, stdin) == NULL) return 1;
    /* gets(name) would not stop at 32 characters */
    const char *help = "never call gets()";
    printf("Hello %s\n", name);
    return help[0] == 'n' ? 0 : 1;
}
