"""Generate the three 2.50 devkit keys used by PermDevAct, offline.

Inputs are console-specific and remain on the local PC. The script writes the
key arrays to an ignored private source file and never prints key bytes.
"""

from __future__ import annotations

import argparse
import hmac
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC


BOOTROM_ID5_SEED = bytes.fromhex(
    "085aaf95ffd183f58d034caa416d7904"
    "40315956be8fef843006250d144c9c46"
)


def aes_cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return cipher.update(data) + cipher.finalize()


def descriptor(body: bytes, offset: int) -> tuple[int, ...]:
    if len(body) < offset + 52:
        raise ValueError("IPL-C body is incomplete")
    return struct.unpack_from("<2I2BH10I", body, offset)


def ipl_key(body: bytes, key5: bytes, key_id: int) -> bytes:
    record = descriptor(body, {0x68: 0x64138, 0x69: 0x6416C}[key_id])
    if (record[1], record[6], record[10]) != (key_id, 5, 32):
        raise ValueError(f"IPL-C key {key_id:#x} descriptor differs")
    seed = body[record[11]:record[11] + 32]
    iv = body[record[12]:record[12] + 16]
    if len(seed) != 32 or len(iv) != 16:
        raise ValueError("IPL-C key seed is incomplete")
    return aes_cbc(key5, iv, seed)


def snvs_keys(body: bytes, key5: bytes) -> tuple[bytes, bytes]:
    xts = descriptor(body, 0x64630)
    auth = descriptor(body, 0x64664)
    if (xts[1], xts[6], xts[7], xts[8], xts[10]) != (0x13, 5, 0, 1, 16):
        raise ValueError("IPL-C XTS descriptor differs")
    if (auth[1], auth[6], auth[7], auth[8], auth[10]) != (0x15, 5, 1, 1, 32):
        raise ValueError("IPL-C authentication descriptor differs")
    seed0 = body[xts[11]:xts[11] + 16]
    seed1 = body[xts[13]:xts[13] + 16]
    auth_seed = body[auth[11]:auth[11] + 32]
    auth_iv = body[auth[12]:auth[12] + 16]
    if any(len(part) != size for part, size in
           ((seed0, 16), (seed1, 16), (auth_seed, 32), (auth_iv, 16))):
        raise ValueError("IPL-C SNVS seed is incomplete")
    encrypt = Cipher(algorithms.AES(key5), modes.ECB()).encryptor()
    pair = encrypt.update(seed0 + seed1) + encrypt.finalize()
    return pair, aes_cbc(key5, auth_iv, auth_seed)


def verify_sector(path: Path, sector: int, pair: bytes, auth_key: bytes) -> None:
    record = path.read_bytes()
    if len(record) != 64:
        raise ValueError("sector record must be 64 bytes")
    decrypt = Cipher(algorithms.AES(pair),
                     modes.XTS(sector.to_bytes(16, "little"))).decryptor()
    plain = decrypt.update(record) + decrypt.finalize()
    if not hmac.compare_digest(
        hmac.digest(auth_key[::-1], plain[:32], "sha256"), plain[32:]
    ):
        raise ValueError(f"sector {sector:#04x} did not authenticate")


def c_array(data: bytes) -> str:
    return "{ " + ", ".join(f"0x{value:02x}" for value in data) + " }"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root-keys", type=Path, required=True)
    parser.add_argument("--ipl-body", type=Path, required=True)
    parser.add_argument("--floyd-record", type=Path, required=True)
    parser.add_argument("--verify-sector01", type=Path)
    parser.add_argument("--verify-sector09", type=Path)
    parser.add_argument("--output", type=Path,
                        default=Path(__file__).resolve().parents[1] /
                                "src" / "console_keys.private.c")
    args = parser.parse_args()

    root = bytes.fromhex(json.loads(args.root_keys.read_text(encoding="utf-8"))
                         ["per_console_key"])[::-1]
    body = args.ipl_body.read_bytes()
    record = args.floyd_record.read_bytes()
    if (len(root) not in (16, 24, 32) or len(record) != 64 or
            record[:32] != bytes(32)):
        raise ValueError("root key or Floyd record layout differs")
    key5 = aes_cbc(root, bytes(16), BOOTROM_ID5_SEED)
    key68 = ipl_key(body, key5, 0x68)
    key69 = ipl_key(body, key5, 0x69)
    mac = CMAC(algorithms.AES(key69))
    mac.update(record[:48])
    if not hmac.compare_digest(mac.finalize(), record[48:]):
        raise ValueError("Floyd record failed its IPL-C CMAC")
    decrypt = Cipher(algorithms.AES(key68), modes.ECB()).decryptor()
    floyd_secret = decrypt.update(record[32:48]) + decrypt.finalize()
    pair, auth_key = snvs_keys(body, key5)
    if args.verify_sector01:
        verify_sector(args.verify_sector01, 0x01, pair, auth_key)
    if args.verify_sector09:
        verify_sector(args.verify_sector09, 0x09, pair, auth_key)

    source = (
        '#include "crypto.h"\n\n'
        '/* Private to this devkit. Do not publish this populated file. */\n'
        'const ConsoleKeys CONSOLE_KEYS = {\n'
        f'    .floyd_secret = {c_array(floyd_secret)},\n'
        f'    .snvs_xts_key = {c_array(pair)},\n'
        f'    .snvs_hmac_key = {c_array(auth_key)},\n'
        '};\n'
    )
    args.output.write_text(source, encoding="ascii")
    print("console keys verified and source generated; key bytes not displayed")


if __name__ == "__main__":
    main()
