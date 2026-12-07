"""Compare the ELF's crypto and 500-day record with known Python results."""

from __future__ import annotations

import ctypes
import hmac
import struct
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.cmac import CMAC


ROOT = Path(__file__).resolve().parents[1]


class Keys(ctypes.Structure):
    _fields_ = [("floyd_secret", ctypes.c_uint8 * 16),
                ("snvs_xts_key", ctypes.c_uint8 * 32),
                ("snvs_hmac_key", ctypes.c_uint8 * 32)]


def compile_library() -> ctypes.CDLL:
    output = ROOT / "tests" / "crypto_test.so"
    library = ROOT / "third_party" / "mbedtls"
    sources = [ROOT / "src" / "crypto.c", ROOT / "src" / "devact.c",
               ROOT / "src" / "console_keys.c"]
    sources += [library / "library" / f"{name}.c" for name in
                ("aes", "gcm", "sha256", "cipher", "cipher_wrap",
                 "block_cipher", "constant_time", "platform_util")]
    subprocess.run([
        "gcc", "-shared", "-fPIC", "-O2", "-std=c11",
        f"-I{ROOT / 'include'}", f"-I{library / 'include'}",
        f"-I{library / 'library'}",
        '-DMBEDTLS_CONFIG_FILE="permdevact_mbedtls_config.h"',
        "-o", str(output), *(str(path) for path in sources),
    ], check=True, capture_output=True)
    return ctypes.CDLL(str(output))


def kdf(key: bytes, label: bytes, context: bytes, length: int) -> bytes:
    result = bytearray()
    for counter in range(1, (length + 15) // 16 + 1):
        mac = CMAC(algorithms.AES(key))
        mac.update(struct.pack(">I", counter) + label + b"\0" + context +
                   struct.pack(">I", length * 8))
        result += mac.finalize()
    return bytes(result[:length])


def main() -> None:
    lib = compile_library()
    keys = Keys()
    keys.floyd_secret[:] = range(1, 17)
    keys.snvs_xts_key[:] = range(1, 33)
    keys.snvs_hmac_key[:] = range(33, 65)
    assert lib.crypto_keys_present(ctypes.byref(keys)) == 1
    secret = bytes(keys.floyd_secret)
    pair = bytes(keys.snvs_xts_key)
    auth = bytes(keys.snvs_hmac_key)

    for label, context, length in ((b"RAND_ENCRYPTION_KEY", b"", 16),
                                   (b"SESSION_KEY", bytes(range(32)), 40)):
        output = (ctypes.c_uint8 * length)()
        context_arg = (ctypes.c_uint8 * len(context)).from_buffer_copy(context)
        rc = lib.crypto_kdf(keys.floyd_secret, label, context_arg,
                            len(context), output, length)
        assert rc == 0 and bytes(output) == kdf(secret, label, context, length)

    plain = struct.pack("<IIIIIII4x", 1, 1, 1900000000,
                        0, 1800000000, 0, 0)
    expected_tag = hmac.digest(auth[::-1], plain, "sha256")
    encrypt = Cipher(algorithms.AES(pair), modes.XTS((9).to_bytes(16, "little"))).encryptor()
    stored = encrypt.update(plain + expected_tag) + encrypt.finalize()
    record = (ctypes.c_uint8 * 64)()
    assert lib.crypto_snvs_encode(ctypes.byref(keys), 9, plain, record) == 0
    assert bytes(record) == stored
    decoded = (ctypes.c_uint8 * 32)()
    assert lib.crypto_snvs_decode(ctypes.byref(keys), 9, stored, decoded) == 0
    assert bytes(decoded) == plain
    tampered = bytearray(stored)
    tampered[0] ^= 1
    assert lib.crypto_snvs_decode(ctypes.byref(keys), 9,
                                  bytes(tampered), decoded) != 0
    decrypt = Cipher(algorithms.AES(pair), modes.XTS((9).to_bytes(16, "little"))).decryptor()
    assert decrypt.update(stored) == plain + expected_tag

    now = 1796653455
    activation = (ctypes.c_uint8 * 32)()
    assert lib.devact_build(now, activation) == 0
    assert bytes(activation) == struct.pack(
        "<IIIIIII4x", 1, 1, now + 500 * 86400, 0, now - 86400, 0, 0)
    assert lib.devact_build(0, activation) != 0
    assert lib.devact_build(0xFFFFFFFF, activation) != 0

    key = (ctypes.c_uint8 * 16)()
    nonce = (ctypes.c_uint8 * 12)()
    data = (ctypes.c_uint8 * 16)()
    encrypted = (ctypes.c_uint8 * 16)()
    tag = (ctypes.c_uint8 * 16)()
    assert lib.crypto_gcm_encrypt(key, nonce, None, 0, data, 16,
                                  encrypted, tag) == 0
    assert bytes(encrypted) + bytes(tag) == AESGCM(bytes(key)).encrypt(
        bytes(nonce), bytes(data), b"")
    print("crypto vectors, synthetic SNVS record, and 500-day layout: PASS")


if __name__ == "__main__":
    main()
