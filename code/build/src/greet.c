#include <stdio.h>

#include "greet.h"

#ifndef GREET_VERSION
#define GREET_VERSION "0.0.0"
#endif

const char *greet_version(void) { return GREET_VERSION; }

int greet(const char *name, char *out, unsigned long size) { return snprintf(out, size, "hello, %s", name); }
