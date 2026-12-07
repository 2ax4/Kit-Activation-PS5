#include "crypto.h"

#include <mbedtls/aes.h>
#include <mbedtls/gcm.h>
#include <mbedtls/sha256.h>

#include <string.h>

void crypto_zero(void *data, size_t size)
{
    volatile uint8_t *bytes = data;
    while (size--)
        *bytes++ = 0;
}

static int has_nonzero_byte(const uint8_t *data, size_t size)
{
    uint8_t value = 0;
    for (size_t i = 0; i < size; ++i)
        value |= data[i];
    return value != 0;
}

int crypto_keys_present(const ConsoleKeys *keys)
{
    return keys != NULL &&
           has_nonzero_byte(keys->floyd_secret, sizeof(keys->floyd_secret)) &&
           has_nonzero_byte(keys->snvs_xts_key, sizeof(keys->snvs_xts_key)) &&
           has_nonzero_byte(keys->snvs_hmac_key, sizeof(keys->snvs_hmac_key));
}

int crypto_ecb(const uint8_t key[16], const uint8_t input[16],
               uint8_t output[16], int decrypt)
{
    mbedtls_aes_context aes;
    int rc;
    mbedtls_aes_init(&aes);
    rc = decrypt ? mbedtls_aes_setkey_dec(&aes, key, 128) :
                   mbedtls_aes_setkey_enc(&aes, key, 128);
    if (rc == 0)
        rc = mbedtls_aes_crypt_ecb(&aes, decrypt ? MBEDTLS_AES_DECRYPT :
                                                 MBEDTLS_AES_ENCRYPT,
                                   input, output);
    mbedtls_aes_free(&aes);
    return rc;
}

static void shift_block(const uint8_t input[16], uint8_t output[16])
{
    uint8_t carry = 0;
    for (int i = 15; i >= 0; --i) {
        const uint8_t next = input[i] >> 7;
        output[i] = (uint8_t)((input[i] << 1) | carry);
        carry = next;
    }
    if (input[0] & 0x80)
        output[15] ^= 0x87;
}

static int aes_cmac(const uint8_t key[16], const uint8_t *message,
                    size_t length, uint8_t mac[16])
{
    uint8_t zero[16] = {0}, l[16], k1[16], k2[16], state[16] = {0};
    uint8_t block[16];
    size_t blocks = (length + 15) / 16;
    int rc = crypto_ecb(key, zero, l, 0);
    if (rc != 0)
        return rc;
    shift_block(l, k1);
    shift_block(k1, k2);
    if (blocks == 0)
        blocks = 1;
    for (size_t index = 0; index < blocks; ++index) {
        const size_t offset = index * 16;
        const size_t available = length > offset ? length - offset : 0;
        const size_t take = available < 16 ? available : 16;
        memset(block, 0, sizeof(block));
        if (take != 0)
            memcpy(block, message + offset, take);
        if (index + 1 == blocks) {
            if (take == 16) {
                for (size_t i = 0; i < 16; ++i)
                    block[i] ^= k1[i];
            } else {
                block[take] = 0x80;
                for (size_t i = 0; i < 16; ++i)
                    block[i] ^= k2[i];
            }
        }
        for (size_t i = 0; i < 16; ++i)
            block[i] ^= state[i];
        rc = crypto_ecb(key, block, state, 0);
        if (rc != 0)
            break;
    }
    if (rc == 0)
        memcpy(mac, state, 16);
    crypto_zero(l, sizeof(l));
    crypto_zero(k1, sizeof(k1));
    crypto_zero(k2, sizeof(k2));
    crypto_zero(state, sizeof(state));
    crypto_zero(block, sizeof(block));
    return rc;
}

static void store_be32(uint8_t output[4], uint32_t value)
{
    output[0] = (uint8_t)(value >> 24);
    output[1] = (uint8_t)(value >> 16);
    output[2] = (uint8_t)(value >> 8);
    output[3] = (uint8_t)value;
}

int crypto_kdf(const uint8_t key[16], const char *label,
               const uint8_t *context, size_t context_size,
               uint8_t *output, size_t output_size)
{
    uint8_t input[128], mac[16];
    const size_t label_size = strlen(label);
    const size_t input_size = 4 + label_size + 1 + context_size + 4;
    int rc = 0;
    if (output_size == 0 || output_size > 64 || input_size > sizeof(input) ||
        (context_size != 0 && context == NULL))
        return -1;
    memcpy(input + 4, label, label_size);
    input[4 + label_size] = 0;
    if (context_size)
        memcpy(input + 5 + label_size, context, context_size);
    store_be32(input + input_size - 4, (uint32_t)(output_size * 8));
    for (size_t offset = 0, counter = 1; offset < output_size;
         offset += 16, ++counter) {
        const size_t take = output_size - offset < 16 ? output_size - offset : 16;
        store_be32(input, (uint32_t)counter);
        rc = aes_cmac(key, input, input_size, mac);
        if (rc != 0)
            break;
        memcpy(output + offset, mac, take);
    }
    crypto_zero(input, sizeof(input));
    crypto_zero(mac, sizeof(mac));
    return rc;
}

int crypto_gcm_encrypt(const uint8_t key[16], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_size,
                       const uint8_t *plain, size_t plain_size,
                       uint8_t *cipher, uint8_t tag[16])
{
    mbedtls_gcm_context gcm;
    int rc;
    mbedtls_gcm_init(&gcm);
    rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (rc == 0)
        rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT,
                                       plain_size, nonce, 12, aad, aad_size,
                                       plain, cipher, 16, tag);
    mbedtls_gcm_free(&gcm);
    return rc;
}

int crypto_gcm_decrypt(const uint8_t key[16], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_size,
                       const uint8_t *cipher, size_t cipher_size,
                       const uint8_t tag[16], uint8_t *plain)
{
    mbedtls_gcm_context gcm;
    int rc;
    mbedtls_gcm_init(&gcm);
    rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (rc == 0)
        rc = mbedtls_gcm_auth_decrypt(&gcm, cipher_size, nonce, 12,
                                      aad, aad_size, tag, 16, cipher, plain);
    mbedtls_gcm_free(&gcm);
    return rc;
}

static int hmac_snvs(const uint8_t key[32], const uint8_t data[32],
                     uint8_t digest[32])
{
    uint8_t inner[64 + 32], outer[64 + 32], inner_digest[32];
    int rc;
    memset(inner, 0x36, 64);
    memset(outer, 0x5c, 64);
    for (size_t i = 0; i < 32; ++i) {
        inner[i] ^= key[31 - i];
        outer[i] ^= key[31 - i];
    }
    memcpy(inner + 64, data, 32);
    rc = mbedtls_sha256(inner, sizeof(inner), inner_digest, 0);
    if (rc == 0) {
        memcpy(outer + 64, inner_digest, 32);
        rc = mbedtls_sha256(outer, sizeof(outer), digest, 0);
    }
    crypto_zero(inner, sizeof(inner));
    crypto_zero(outer, sizeof(outer));
    crypto_zero(inner_digest, sizeof(inner_digest));
    return rc;
}

static int xts_crypt(const uint8_t key[32], uint8_t sector,
                     const uint8_t input[64], uint8_t output[64], int decrypt)
{
    mbedtls_aes_xts_context xts;
    uint8_t tweak[16] = {0};
    int rc;
    tweak[0] = sector;
    mbedtls_aes_xts_init(&xts);
    rc = decrypt ? mbedtls_aes_xts_setkey_dec(&xts, key, 256) :
                   mbedtls_aes_xts_setkey_enc(&xts, key, 256);
    if (rc == 0)
        rc = mbedtls_aes_crypt_xts(&xts, decrypt ? MBEDTLS_AES_DECRYPT :
                                                 MBEDTLS_AES_ENCRYPT,
                                   64, tweak, input, output);
    mbedtls_aes_xts_free(&xts);
    return rc;
}

int crypto_snvs_encode(const ConsoleKeys *keys, uint8_t sector,
                       const uint8_t data[32], uint8_t record[64])
{
    uint8_t plain[64];
    int rc;
    memcpy(plain, data, 32);
    rc = hmac_snvs(keys->snvs_hmac_key, data, plain + 32);
    if (rc == 0)
        rc = xts_crypt(keys->snvs_xts_key, sector, plain, record, 0);
    crypto_zero(plain, sizeof(plain));
    return rc;
}

int crypto_snvs_decode(const ConsoleKeys *keys, uint8_t sector,
                       const uint8_t record[64], uint8_t data[32])
{
    uint8_t plain[64], digest[32], mismatch = 0;
    int rc = xts_crypt(keys->snvs_xts_key, sector, record, plain, 1);
    if (rc == 0)
        rc = hmac_snvs(keys->snvs_hmac_key, plain, digest);
    if (rc == 0) {
        for (size_t i = 0; i < 32; ++i)
            mismatch |= digest[i] ^ plain[32 + i];
        if (mismatch == 0)
            memcpy(data, plain, 32);
        else
            rc = -1;
    }
    crypto_zero(plain, sizeof(plain));
    crypto_zero(digest, sizeof(digest));
    return rc;
}
