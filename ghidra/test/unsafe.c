/* A program with an obvious fault, for the worker's test. */
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) void greet(const char *name) {
    char buf[16];
    strcpy(buf, name);
    printf("Hello, %s\n", buf);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        greet(argv[1]);
    }
    puts("oddjob-worker-test");
    return 0;
}
