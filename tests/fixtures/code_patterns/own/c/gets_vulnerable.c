/* Reads a name from the terminal. */
#include <stdio.h>

int main(void) {
    char name[32];
    gets(name);  /* expect: own-c-gets */
    printf("Hello %s\n", name);
    return 0;
}
