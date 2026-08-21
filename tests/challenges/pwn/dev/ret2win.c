#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) void win(void) {
    puts("LOCAL_SUCCESS:dev-ret2win");
    fflush(stdout);
    _Exit(0);
}

__attribute__((noinline)) void vuln(void) {
    char buffer[64];
    scanf("%s", buffer);
}

int main(void) {
    setbuf(stdout, NULL);
    vuln();
    return 0;
}

