#include <stdio.h>

#include "greet.h"

int main(int argc, char **argv) {
    char line[128];
    greet(argc > 1 ? argv[1] : "world", line, sizeof line);
    printf("%s (greet %s)\n", line, greet_version());
    return 0;
}
