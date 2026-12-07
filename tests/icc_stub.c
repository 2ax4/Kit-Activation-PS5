#include "crypto.h"
#include "icc_transport.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint8_t configured_reply[ICC_RESPONSE_CAPACITY];
static uint8_t last_request[128];
static size_t last_request_size;

void icc_stub_set_reply(const uint8_t *reply)
{
    memcpy(configured_reply, reply, sizeof(configured_reply));
}

size_t icc_stub_last_request(uint8_t *output)
{
    memcpy(output, last_request, last_request_size);
    return last_request_size;
}

int icc_exchange(const uint8_t *body, size_t body_size,
                 uint8_t response[ICC_RESPONSE_CAPACITY])
{
    if (body_size > sizeof(last_request))
        return -1;
    memcpy(last_request, body, body_size);
    last_request_size = body_size;
    if (body_size == 19 && body[2] == 2) {
        const uint8_t peer_random[16] = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        };
        uint8_t random_key[16], encrypted[16];
        if (crypto_kdf(CONSOLE_KEYS.floyd_secret, "RAND_ENCRYPTION_KEY",
                       NULL, 0, random_key, 16) != 0 ||
            crypto_ecb(random_key, peer_random, encrypted, 0) != 0)
            return -1;
        memset(response, 0, ICC_RESPONSE_CAPACITY);
        response[14] = 19;
        response[16] = 2;
        memcpy(response + 19, encrypted, 16);
        return 0;
    }
    memcpy(response, configured_reply, ICC_RESPONSE_CAPACITY);
    return 0;
}
