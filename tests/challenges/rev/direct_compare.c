#include <stdio.h>
#include <string.h>

int main(void) {
    char input[64] = {0};
    setbuf(stdout, NULL);
    if (fgets(input, sizeof(input), stdin) == NULL) {
        return 1;
    }
    input[strcspn(input, "\n")] = '\0';
    if (strcmp(input, "ORBIT-7391") == 0) {
        puts("FLAG{rev_stage8_local}");
        return 0;
    }
    puts("denied");
    return 1;
}
