"""Exercise the complete challenge, read, and write packet format offline."""

from __future__ import annotations

import ctypes
import struct
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from test_crypto import Keys, ROOT, kdf


class Session(ctypes.Structure):
    _fields_ = [("request_key", ctypes.c_uint8 * 16),
                ("response_key", ctypes.c_uint8 * 16),
                ("request_salt", ctypes.c_uint8 * 4),
                ("response_salt", ctypes.c_uint8 * 4),
                ("request_counter", ctypes.c_uint64)]


def compile_library() -> ctypes.CDLL:
    output = ROOT / "tests" / "protocol_test.so"
    library = ROOT / "third_party" / "mbedtls"
    sources = [ROOT / "src" / f"{name}.c" for name in
               ("floyd", "crypto", "console_keys")]
    sources.append(ROOT / "tests" / "icc_stub.c")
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


def captured_request(lib: ctypes.CDLL) -> bytes:
    buffer = (ctypes.c_uint8 * 128)()
    lib.icc_stub_last_request.restype = ctypes.c_size_t
    length = lib.icc_stub_last_request(buffer)
    return bytes(buffer[:length])


def reply(opcode: int, plain: bytes, session: Session, counter: int) -> bytes:
    header = b"\x08" + bytes(7) + counter.to_bytes(8, "big") + struct.pack(
        "<II", len(plain), 0)
    nonce = bytes(session.response_salt) + counter.to_bytes(8, "big")
    packet = header + AESGCM(bytes(session.response_key)).encrypt(
        nonce, plain, header)
    response = bytearray(256)
    response[14:19] = struct.pack("<HB2x", len(packet) + 3, opcode)
    response[19:19 + len(packet)] = packet
    return bytes(response)


def expected_request(opcode: int, plain: bytes, session: Session,
                     counter: int) -> bytes:
    counter_be = counter.to_bytes(8, "big")
    header = b"\x08" + bytes(7) + counter_be + struct.pack("<II", len(plain), 0)
    packet = header + AESGCM(bytes(session.request_key)).encrypt(
        bytes(session.request_salt) + counter_be, plain, header)
    return struct.pack("<HB", len(packet) + 1, opcode) + packet


def main() -> None:
    lib = compile_library()
    keys = Keys.in_dll(lib, "CONSOLE_KEYS")
    session = Session()
    assert lib.floyd_open(ctypes.byref(keys), ctypes.byref(session)) == 0
    secret = bytes(keys.floyd_secret)
    random_key = kdf(secret, b"RAND_ENCRYPTION_KEY", b"", 16)
    challenge = captured_request(lib)
    assert challenge[:3] == b"\x11\0\x02"
    aes = Cipher(algorithms.AES(random_key), modes.ECB()).decryptor()
    local_random = aes.update(challenge[3:19])
    expected = kdf(secret, b"SESSION_KEY", local_random + bytes(range(16)), 40)
    assert bytes(session.request_key) + bytes(session.response_key) + \
           bytes(session.request_salt) + bytes(session.response_salt) == expected

    sector = 9
    record = bytes(range(64))
    read_plain = (b"\x10\x01\0\0" + struct.pack("<IHH", 1, sector * 64, 64) +
                  record + b"\0\0\0\x04")
    response = reply(0x10, read_plain, session, 0)
    lib.icc_stub_set_reply(response)
    received = (ctypes.c_uint8 * 64)()
    assert lib.floyd_read_sector(ctypes.byref(session), sector, 1, received) == 0
    assert bytes(received) == record and session.request_counter == 1
    read_command = b"\x10\0\0\0" + struct.pack("<IHH", 1, sector * 64, 64) + \
                   b"\0\0\0\x04"
    assert captured_request(lib) == expected_request(0x10, read_command, session, 0)

    write_plain = (b"\x20\x01\0\0" + struct.pack("<IHH", 2, sector * 64, 64) +
                   b"\0\0\0\x04")
    response = reply(0x20, write_plain, session, 1)
    lib.icc_stub_set_reply(response)
    assert lib.floyd_write_sector(ctypes.byref(session), sector, 2, record) == 0
    assert session.request_counter == 2
    write_command = (b"\x20\0\0\0" + struct.pack("<IHH", 2, sector * 64, 64) +
                     record + b"\0\0\0\x04")
    assert captured_request(lib) == expected_request(0x20, write_command, session, 1)
    bad = bytearray(reply(0x20, write_plain, session, 2))
    bad[74] ^= 1  # authenticated packet tag
    lib.icc_stub_set_reply(bytes(bad))
    assert lib.floyd_write_sector(ctypes.byref(session), sector, 2, record) != 0
    print("Floyd challenge, authenticated read, and write framing: PASS")


if __name__ == "__main__":
    main()
