#include <stdio.h>

int hello_add(int a, int b) {
    return a + b;
}

void hello_print(void) {
    puts("Hello from a shared library");
}
