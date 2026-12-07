#ifndef PERMDEVACT_FLOYD_H
#define PERMDEVACT_FLOYD_H

#include "crypto.h"

#include <stdint.h>

typedef struct {
    uint8_t request_key[16];
    uint8_t response_key[16];
    uint8_t request_salt[4];
    uint8_t response_salt[4];
    uint64_t request_counter;
} FloydSession;

int floyd_open(const ConsoleKeys *keys, FloydSession *session);
int floyd_read_sector(FloydSession *session, uint8_t sector,
                      uint32_t nonce, uint8_t record[64]);
int floyd_write_sector(FloydSession *session, uint8_t sector,
                       uint32_t nonce, const uint8_t record[64]);

#endif
