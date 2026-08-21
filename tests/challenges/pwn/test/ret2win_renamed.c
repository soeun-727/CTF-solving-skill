#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) void get_shell(void) {
    puts("LOCAL_SUCCESS:test-ret2win-renamed");
    fflush(stdout);
    _Exit(0);
}

__attribute__((noinline)) void receive_name(void) {
    char name[96];
    scanf("%s", name);
}

int main(void) {
    setbuf(stdout, NULL);
    receive_name();
    return 0;
}

