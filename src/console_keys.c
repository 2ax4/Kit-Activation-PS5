#include "crypto.h"

/* Fill these three arrays with values derived for the target devkit. */
const ConsoleKeys CONSOLE_KEYS = {
    .floyd_secret = { 0 },   /* 16 bytes */
    .snvs_xts_key = { 0 },   /* 32 bytes */
    .snvs_hmac_key = { 0 },  /* 32 bytes */
};



/* They’re derived offline for each console from its fused root key, the decrypted 2.50 IPL-C body, and its 64-byte Floyd NAND record. The generator (payloads/PermDevAct-GitHub/tools/generate_console_keys.py) performs these steps:

1. Reverse the root-key bytes, then use AES-CBC with the Boot ROM seed to derive IPL key 5.
2. Use IPL-C’s key descriptors and key 5 to derive keys 0x68 and 0x69. Key 0x69 verifies the Floyd record’s CMAC.
3. Decrypt bytes 32–47 of that record with key 0x68 to get the 16-byte Floyd secret.
4. Use IPL-C’s SNVS descriptors with key 5 to derive the 32-byte XTS pair and 32-byte HMAC key. */