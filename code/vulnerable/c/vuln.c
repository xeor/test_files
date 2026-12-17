/* Deliberately vulnerable. Test data for SAST tools, do not deploy. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char name[16];
    char command[64];

    strcpy(name, argv[1]);               /* buffer overflow */
    printf(argv[1]);                     /* format string */
    sprintf(command, "ls %s", argv[2]);  /* overflow + command injection */
    system(command);

    char *buffer = malloc(16);
    free(buffer);
    buffer[0] = 'x';                     /* use after free */
    free(buffer);                        /* double free */

    int count = atoi(argv[3]);
    char *items = malloc(count * 1024);  /* integer overflow */
    items[count * 1024 - 1] = 0;

    char line[32];
    gets(line);                          /* removed from C11 */
    return 0;
}
