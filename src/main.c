/*
 * PermDevAct: refresh one PS5 2.50 devkit's activation for 500 days.
 * The known 0x01 prerequisite is updated when needed; 0x09 holds DevAct.
 */
#include "crypto.h"
#include "devact.h"
#include "floyd.h"
#include "secure_clock.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int sceKernelDebugOutText(int channel, const char *message);

static void log_line(const char *format, ...)
{
    char line[256];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    fputs(line, stdout);
    sceKernelDebugOutText(0, line);
}

static int record_is_empty(const uint8_t record[64])
{
    uint8_t difference = 0;
    for (size_t i = 0; i < 64; ++i)
        difference |= record[i] ^ 0xff;
    return difference == 0;
}

static int restore_manu_flags(FloydSession *session, uint32_t *nonce)
{
    static const uint8_t original[32] = {1, 0x41};
    static const uint8_t activated[32] = {1, 0x22};
    uint8_t current_record[64] = {0}, restored_record[64] = {0};
    uint8_t encoded[64] = {0};
    uint8_t current_data[32] = {0}, restored_data[32] = {0};
    int result = 1;

    if (floyd_read_sector(session, 0x01, (*nonce)++, current_record) != 0 ||
        record_is_empty(current_record) ||
        crypto_snvs_decode(&CONSOLE_KEYS, 0x01,
                           current_record, current_data) != 0) {
        log_line("[PermDevAct] ERROR: final manu read/authentication failed;"
                 " flags state unknown\n");
        goto done;
    }
    log_line("[PermDevAct] final manu before restore: flags=0x%02x"
             " mode=0x%02x\n", current_data[1], current_data[4]);
    if (memcmp(current_data, original, sizeof(original)) == 0) {
        log_line("[PermDevAct] manu flags already 0x41; no restore write\n");
        result = 0;
        goto done;
    }
    if (memcmp(current_data, activated, sizeof(activated)) != 0) {
        log_line("[PermDevAct] ERROR: unexpected authenticated manu state;"
                 " refusing restore write\n");
        goto done;
    }
    if (crypto_snvs_encode(&CONSOLE_KEYS, 0x01, original, encoded) != 0 ||
        floyd_write_sector(session, 0x01, (*nonce)++, encoded) != 0 ||
        floyd_read_sector(session, 0x01, (*nonce)++, restored_record) != 0 ||
        crypto_snvs_decode(&CONSOLE_KEYS, 0x01,
                           restored_record, restored_data) != 0 ||
        memcmp(restored_record, encoded, sizeof(restored_record)) != 0 ||
        memcmp(restored_data, original, sizeof(restored_data)) != 0) {
        log_line("[PermDevAct] ERROR: manu 0x22 to 0x41 restore failed"
                 " or did not verify\n");
        goto done;
    }
    log_line("[PermDevAct] manu flags restored 0x22 to 0x41"
             " and authenticated readback verified\n");
    result = 0;

done:
    crypto_zero(current_record, sizeof(current_record));
    crypto_zero(restored_record, sizeof(restored_record));
    crypto_zero(encoded, sizeof(encoded));
    crypto_zero(current_data, sizeof(current_data));
    crypto_zero(restored_data, sizeof(restored_data));
    return result;
}

int main(void)
{
    static const uint8_t known_manu_before[32] = {1, 0x41};
    static const uint8_t activated_manu[32] = {1, 0x22};
    FloydSession session;
    uint8_t manu_record[64] = {0}, manu_after[64] = {0};
    uint8_t manu_data[32] = {0}, manu_verified[32] = {0};
    uint8_t manu_encoded[64] = {0};
    uint8_t before[64] = {0}, after[64] = {0};
    uint8_t previous_data[32] = {0}, desired_data[32] = {0};
    uint8_t verified_data[32] = {0}, encoded[64] = {0};
    uint64_t now = 0;
    uint32_t nonce = 1;
    int result = 1;
    int manu_state_known = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&session, 0, sizeof(session));
    log_line("[PermDevAct] PS5 2.50, %d-day activation\n", DEVACT_DAYS);
    if (!crypto_keys_present(&CONSOLE_KEYS)) {
        log_line("[PermDevAct] STOP: replace the three key placeholders first\n");
        goto done;
    }
    if (secure_clock_read(&now) != 0 ||
        devact_build(now, desired_data) != 0) {
        log_line("[PermDevAct] STOP: secure clock or date is invalid\n");
        goto done;
    }
    log_line("[PermDevAct] secure Unix time=%" PRIu64
             " target expiry=%" PRIu32 "\n",
             now, devact_expiry(desired_data));
    if (floyd_open(&CONSOLE_KEYS, &session) != 0) {
        log_line("[PermDevAct] STOP: Floyd session failed\n");
        goto done;
    }
    if (floyd_read_sector(&session, 0x01, nonce++, manu_record) != 0 ||
        record_is_empty(manu_record) ||
        crypto_snvs_decode(&CONSOLE_KEYS, 0x01,
                           manu_record, manu_data) != 0) {
        log_line("[PermDevAct] STOP: sector 0x01 read/authentication failed\n");
        goto done;
    }
    if (memcmp(manu_data, known_manu_before, sizeof(manu_data)) != 0 &&
        memcmp(manu_data, activated_manu, sizeof(manu_data)) != 0) {
        log_line("[PermDevAct] STOP: unknown sector 0x01 state"
                 " (valid=%02x flags=%02x mode=%02x)\n",
                 manu_data[0], manu_data[1], manu_data[4]);
        goto done;
    }
    manu_state_known = 1;
    if (floyd_read_sector(&session, DEVACT_SECTOR, nonce++, before) != 0) {
        log_line("[PermDevAct] STOP: sector 0x09 pre-read failed\n");
        goto done;
    }
    if (!record_is_empty(before) &&
        crypto_snvs_decode(&CONSOLE_KEYS, DEVACT_SECTOR,
                           before, previous_data) != 0) {
        log_line("[PermDevAct] STOP: existing sector failed authentication\n");
        goto done;
    }
    if (!record_is_empty(before))
        log_line("[PermDevAct] current expiry=%" PRIu32 "\n",
                 devact_expiry(previous_data));
    if (memcmp(manu_data, activated_manu, sizeof(manu_data)) != 0) {
        if (crypto_snvs_encode(&CONSOLE_KEYS, 0x01,
                               activated_manu, manu_encoded) != 0 ||
            floyd_write_sector(&session, 0x01, nonce++, manu_encoded) != 0 ||
            floyd_read_sector(&session, 0x01, nonce++, manu_after) != 0 ||
            crypto_snvs_decode(&CONSOLE_KEYS, 0x01,
                               manu_after, manu_verified) != 0 ||
            memcmp(manu_after, manu_encoded, sizeof(manu_after)) != 0 ||
            memcmp(manu_verified, activated_manu,
                   sizeof(manu_verified)) != 0) {
            log_line("[PermDevAct] ERROR: sector 0x01 update failed"
                     " or did not verify\n");
            goto done;
        }
        log_line("[PermDevAct] sector 0x01 flags updated and verified\n");
    } else {
        log_line("[PermDevAct] sector 0x01 flags already match\n");
    }
    if (crypto_snvs_encode(&CONSOLE_KEYS, DEVACT_SECTOR,
                           desired_data, encoded) != 0 ||
        floyd_write_sector(&session, DEVACT_SECTOR, nonce++, encoded) != 0) {
        log_line("[PermDevAct] STOP: authenticated sector 0x09 write failed\n");
        goto done;
    }
    if (floyd_read_sector(&session, DEVACT_SECTOR, nonce++, after) != 0 ||
        crypto_snvs_decode(&CONSOLE_KEYS, DEVACT_SECTOR,
                           after, verified_data) != 0 ||
        memcmp(after, encoded, sizeof(after)) != 0 ||
        memcmp(verified_data, desired_data, sizeof(desired_data)) != 0) {
        log_line("[PermDevAct] ERROR: post-write verification failed\n");
        goto done;
    }
    result = 0;

done:
    if (manu_state_known && restore_manu_flags(&session, &nonce) != 0)
        result = 1;
    if (result == 0)
        log_line("[PermDevAct] verified: activation expires in %d days"
                 " (Unix time=%" PRIu32 "); manu flags=0x41\n",
                 DEVACT_DAYS, devact_expiry(verified_data));
    crypto_zero(&session, sizeof(session));
    crypto_zero(manu_record, sizeof(manu_record));
    crypto_zero(manu_after, sizeof(manu_after));
    crypto_zero(manu_data, sizeof(manu_data));
    crypto_zero(manu_verified, sizeof(manu_verified));
    crypto_zero(manu_encoded, sizeof(manu_encoded));
    crypto_zero(before, sizeof(before));
    crypto_zero(after, sizeof(after));
    crypto_zero(previous_data, sizeof(previous_data));
    crypto_zero(desired_data, sizeof(desired_data));
    crypto_zero(verified_data, sizeof(verified_data));
    crypto_zero(encoded, sizeof(encoded));
    return result;
}
