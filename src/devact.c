#include "devact.h"

#include <limits.h>
#include <string.h>

enum { SECONDS_PER_DAY = 86400 };

static void put_le32(uint8_t out[4], uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

static uint32_t get_le32(const uint8_t in[4])
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

int devact_build(uint64_t secure_unix_time, uint8_t data[32])
{
    const uint64_t period = (uint64_t)DEVACT_DAYS * SECONDS_PER_DAY;
    if (data == NULL || secure_unix_time < UINT64_C(1325376000) + SECONDS_PER_DAY ||
        secure_unix_time > UINT32_MAX - period)
        return -1;

    memset(data, 0, 32);
    put_le32(data + 0, 1);                                /* valid */
    put_le32(data + 4, 1);                                /* active */
    put_le32(data + 8, (uint32_t)(secure_unix_time + period));
    put_le32(data + 12, 0);                               /* issue number */
    put_le32(data + 16, (uint32_t)(secure_unix_time - SECONDS_PER_DAY));
    put_le32(data + 20, 0);                               /* flags */
    put_le32(data + 24, 0);                               /* type */
    return 0;
}

uint32_t devact_expiry(const uint8_t data[32])
{
    return get_le32(data + 8);
}
