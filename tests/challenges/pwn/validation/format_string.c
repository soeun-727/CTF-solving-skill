#include <stdio.h>

volatile unsigned int authenticated = 0;

int main(void) {
    char buffer[128] = {0};
    setbuf(stdout, NULL);
    if (fgets(buffer, sizeof(buffer), stdin) == NULL) {
        return 1;
    }
    printf(buffer);
    if (authenticated == 0x1337) {
        puts("LOCAL_SUCCESS:validation-format-write");
    }
    return 0;
}
