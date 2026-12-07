#ifndef PERMDEVACT_DEVACT_H
#define PERMDEVACT_DEVACT_H

#include <stdint.h>

enum { DEVACT_SECTOR = 0x09, DEVACT_DAYS = 500 };

int devact_build(uint64_t secure_unix_time, uint8_t data[32]);
uint32_t devact_expiry(const uint8_t data[32]);

#endif
