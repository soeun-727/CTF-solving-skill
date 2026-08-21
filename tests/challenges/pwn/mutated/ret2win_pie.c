#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) void shell(void) {
    puts("LOCAL_SUCCESS:mutated-ret2win-pie");
    fflush(stdout);
    _Exit(0);
}

__attribute__((noinline)) void read_message(void) {
    char message[80];
    scanf("%s", message);
}

int main(void) {
    setbuf(stdout, NULL);
    read_message();
    return 0;
}

