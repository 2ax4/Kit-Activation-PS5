#include "floyd.h"
#include "icc_transport.h"

#include <stdlib.h>
#include <string.h>

enum { SNVS_SECTOR_BYTES = 64, FLOYD_HEADER_BYTES = 24, GCM_TAG_BYTES = 16 };

static void put_le16(uint8_t out[2], uint16_t value)
{
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
}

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

static void put_be64(uint8_t out[8], uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        out[i] = (uint8_t)(value >> (56 - 8 * i));
}

static int outer_reply_ok(const uint8_t reply[ICC_RESPONSE_CAPACITY],
                          uint8_t opcode, size_t packet_size)
{
    const size_t body_size = packet_size + 3;
    return reply[14] == (uint8_t)body_size && reply[15] == 0 &&
           reply[16] == opcode && reply[17] == 0 && reply[18] == 0;
}

int floyd_open(const ConsoleKeys *keys, FloydSession *session)
{
    uint8_t random_key[16], local_random[16], peer_random[16];
    uint8_t encrypted_random[16], context[32], derived[40];
    uint8_t body[19] = {17, 0, 2}, reply[ICC_RESPONSE_CAPACITY] = {0};
    int rc = -1;

    memset(session, 0, sizeof(*session));
    if (crypto_kdf(keys->floyd_secret, "RAND_ENCRYPTION_KEY", NULL, 0,
                   random_key, sizeof(random_key)) != 0)
        goto done;
    arc4random_buf(local_random, sizeof(local_random));
    if (crypto_ecb(random_key, local_random, encrypted_random, 0) != 0)
        goto done;
    memcpy(body + 3, encrypted_random, 16);
    if (icc_exchange(body, sizeof(body), reply) != 0 ||
        !outer_reply_ok(reply, 2, 16) ||
        crypto_ecb(random_key, reply + 19, peer_random, 1) != 0)
        goto done;
    memcpy(context, local_random, 16);
    memcpy(context + 16, peer_random, 16);
    if (crypto_kdf(keys->floyd_secret, "SESSION_KEY", context,
                   sizeof(context), derived, sizeof(derived)) != 0)
        goto done;
    memcpy(session->request_key, derived, 16);
    memcpy(session->response_key, derived + 16, 16);
    memcpy(session->request_salt, derived + 32, 4);
    memcpy(session->response_salt, derived + 36, 4);
    rc = 0;

done:
    crypto_zero(random_key, sizeof(random_key));
    crypto_zero(local_random, sizeof(local_random));
    crypto_zero(peer_random, sizeof(peer_random));
    crypto_zero(encrypted_random, sizeof(encrypted_random));
    crypto_zero(context, sizeof(context));
    crypto_zero(derived, sizeof(derived));
    crypto_zero(body, sizeof(body));
    crypto_zero(reply, sizeof(reply));
    if (rc != 0)
        crypto_zero(session, sizeof(*session));
    return rc;
}

static int floyd_request(FloydSession *session, uint8_t opcode,
                         const uint8_t *plain, size_t plain_size,
                         uint8_t *result, size_t result_size)
{
    uint8_t body[3 + FLOYD_HEADER_BYTES + 80 + GCM_TAG_BYTES] = {0};
    uint8_t reply[ICC_RESPONSE_CAPACITY] = {0};
    uint8_t nonce[12], response_nonce[12];
    const size_t packet_size = FLOYD_HEADER_BYTES + plain_size + GCM_TAG_BYTES;
    const size_t response_packet_size = FLOYD_HEADER_BYTES + result_size + GCM_TAG_BYTES;
    const uint8_t *response_packet = reply + 19;
    int rc = -1;

    if ((plain_size != 16 && plain_size != 80) ||
        (result_size != 16 && result_size != 80) ||
        session->request_counter == UINT64_MAX)
        return -1;
    put_le16(body, (uint16_t)(packet_size + 1));
    body[2] = opcode;
    body[3] = 8;
    put_be64(body + 11, session->request_counter);
    put_le32(body + 19, (uint32_t)plain_size);
    memcpy(nonce, session->request_salt, 4);
    memcpy(nonce + 4, body + 11, 8);
    if (crypto_gcm_encrypt(session->request_key, nonce, body + 3,
                           FLOYD_HEADER_BYTES, plain, plain_size,
                           body + 3 + FLOYD_HEADER_BYTES,
                           body + 3 + FLOYD_HEADER_BYTES + plain_size) != 0)
        goto done;
    if (icc_exchange(body, packet_size + 3, reply) != 0 ||
        !outer_reply_ok(reply, opcode, response_packet_size) ||
        response_packet[0] != 8 ||
        get_le32(response_packet + 16) != result_size ||
        get_le32(response_packet + 20) != 0)
        goto done;
    for (size_t i = 1; i < 8; ++i) {
        if (response_packet[i] != 0)
            goto done;
    }
    memcpy(response_nonce, session->response_salt, 4);
    memcpy(response_nonce + 4, response_packet + 8, 8);
    if (crypto_gcm_decrypt(session->response_key, response_nonce,
                           response_packet, FLOYD_HEADER_BYTES,
                           response_packet + FLOYD_HEADER_BYTES, result_size,
                           response_packet + FLOYD_HEADER_BYTES + result_size,
                           result) != 0)
        goto done;
    ++session->request_counter;
    rc = 0;

done:
    crypto_zero(body, sizeof(body));
    crypto_zero(reply, sizeof(reply));
    crypto_zero(nonce, sizeof(nonce));
    crypto_zero(response_nonce, sizeof(response_nonce));
    return rc;
}

static void build_sector_command(uint8_t *plain, uint8_t opcode,
                                 uint8_t sector, uint32_t nonce)
{
    plain[0] = opcode;
    put_le32(plain + 4, nonce);
    put_le16(plain + 8, (uint16_t)(sector * SNVS_SECTOR_BYTES));
    put_le16(plain + 10, SNVS_SECTOR_BYTES);
}

static int sector_reply_ok(const uint8_t *reply, uint8_t opcode,
                           uint8_t sector, uint32_t nonce)
{
    return reply[0] == opcode && reply[1] == 1 && reply[2] == 0 &&
           reply[3] == 0 && get_le32(reply + 4) == nonce &&
           reply[8] == (uint8_t)(sector * SNVS_SECTOR_BYTES) &&
           reply[9] == (uint8_t)((sector * SNVS_SECTOR_BYTES) >> 8) &&
           reply[10] == SNVS_SECTOR_BYTES && reply[11] == 0;
}

int floyd_read_sector(FloydSession *session, uint8_t sector,
                      uint32_t nonce, uint8_t record[64])
{
    uint8_t command[16] = {0}, reply[80] = {0};
    int rc;
    build_sector_command(command, 0x10, sector, nonce);
    command[15] = 4;
    rc = floyd_request(session, 0x10, command, sizeof(command),
                       reply, sizeof(reply));
    if (rc == 0 && (!sector_reply_ok(reply, 0x10, sector, nonce) ||
                    reply[76] != 0 || reply[77] != 0 ||
                    reply[78] != 0 || reply[79] != 4))
        rc = -1;
    if (rc == 0)
        memcpy(record, reply + 12, 64);
    crypto_zero(command, sizeof(command));
    crypto_zero(reply, sizeof(reply));
    return rc;
}

int floyd_write_sector(FloydSession *session, uint8_t sector,
                       uint32_t nonce, const uint8_t record[64])
{
    uint8_t command[80] = {0}, reply[16] = {0};
    int rc;
    build_sector_command(command, 0x20, sector, nonce);
    memcpy(command + 12, record, 64);
    command[79] = 4;
    rc = floyd_request(session, 0x20, command, sizeof(command),
                       reply, sizeof(reply));
    if (rc == 0 && (!sector_reply_ok(reply, 0x20, sector, nonce) ||
                    reply[12] != 0 || reply[13] != 0 ||
                    reply[14] != 0 || reply[15] != 4))
        rc = -1;
    crypto_zero(command, sizeof(command));
    crypto_zero(reply, sizeof(reply));
    return rc;
}
