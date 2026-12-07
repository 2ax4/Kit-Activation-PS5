#ifndef PERMDEVACT_SECURE_CLOCK_H
#define PERMDEVACT_SECURE_CLOCK_H

#include <stdint.h>

int secure_clock_read(uint64_t *unix_seconds);

#endif
