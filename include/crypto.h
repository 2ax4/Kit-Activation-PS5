#ifndef PERMDEVACT_CRYPTO_H
#define PERMDEVACT_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t floyd_secret[16];
    uint8_t snvs_xts_key[32];
    uint8_t snvs_hmac_key[32];
} ConsoleKeys;

extern const ConsoleKeys CONSOLE_KEYS;

int crypto_keys_present(const ConsoleKeys *keys);
int crypto_ecb(const uint8_t key[16], const uint8_t input[16],
               uint8_t output[16], int decrypt);
int crypto_kdf(const uint8_t key[16], const char *label,
               const uint8_t *context, size_t context_size,
               uint8_t *output, size_t output_size);
int crypto_gcm_encrypt(const uint8_t key[16], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_size,
                       const uint8_t *plain, size_t plain_size,
                       uint8_t *cipher, uint8_t tag[16]);
int crypto_gcm_decrypt(const uint8_t key[16], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_size,
                       const uint8_t *cipher, size_t cipher_size,
                       const uint8_t tag[16], uint8_t *plain);
int crypto_snvs_encode(const ConsoleKeys *keys, uint8_t sector,
                       const uint8_t data[32], uint8_t record[64]);
int crypto_snvs_decode(const ConsoleKeys *keys, uint8_t sector,
                       const uint8_t record[64], uint8_t data[32]);
void crypto_zero(void *data, size_t size);

#endif
