#!/usr/bin/env python3
"""Generate and verify Pwn Adventure 3 Pirate DLC unlock keys.

The implementation mirrors KeyVerifier::VerifyKey from GameLogic.dll.
External writeups are useful route hints, but the constants and byte layout
below are taken from the local IDA/PDB view of this checkout.
"""

from __future__ import annotations

import argparse
import math
import random
import secrets
from dataclasses import dataclass


ALPHABET = "0123456789ABCDEFHJKLMNPQRTUVWXYZ"
XOR_CONST = 0xAEB7037B
MAGIC = b"PWNADV3\x00"

# GameLogic.dll KeyVerifier::VerifyKey writes these three dwords into the
# 12-byte modulus buffer in little-endian order.
N = 0x03C9921AC0185B3AAAE37E1B
P = 33759901540733
Q = 34719860683127
E = 0x10001


def private_exponent() -> int:
    assert P * Q == N
    return pow(E, -1, math.lcm(P - 1, Q - 1))


D = private_exponent()


@dataclass(frozen=True)
class KeyParts:
    key: str
    compact_key: str
    decoded: bytes
    cipher: bytes
    plaintext: bytes
    high30: int
    extra_dword: int


def normalize_key(key: str) -> list[int] | None:
    values: list[int] = []
    for ch in key:
        if ch in " -":
            continue
        ch = ch.upper()
        idx = ALPHABET.find(ch)
        if idx < 0:
            return None
        values.append(idx)
        if len(values) > 25:
            return None
    if len(values) != 25:
        return None
    if (sum(values[:24]) & 0x1F) != values[24]:
        return None
    return values


def b32_encode(decoded: bytes) -> list[int]:
    if len(decoded) != 15:
        raise ValueError("decoded payload must be exactly 15 bytes")
    encoded = [0] * 24
    bit_index = 0
    for byte in decoded:
        for bit in range(8):
            if byte & (1 << bit):
                encoded[(bit_index + bit) // 5] |= 1 << ((bit_index + bit) % 5)
        bit_index += 8
    return encoded


def b32_decode(values24: list[int]) -> bytes:
    if len(values24) != 24:
        raise ValueError("encoded payload must contain exactly 24 values")
    decoded = bytearray(15)
    bit_index = 0
    for value in values24:
        for bit in range(5):
            if value & (1 << bit):
                decoded[(bit_index + bit) // 8] |= 1 << ((bit_index + bit) % 8)
        bit_index += 5
    return bytes(decoded)


def format_key(compact: str) -> str:
    if len(compact) != 25:
        raise ValueError("compact key must contain 25 characters")
    return "-".join(compact[i : i + 5] for i in range(0, 25, 5))


def build_key_from_high30(high30: int) -> KeyParts:
    if not 0 <= high30 < (1 << 30):
        raise ValueError("high30 must be a 30-bit integer")

    # VerifyKey reconstructs the expected low dword as:
    #   (decoded[11:15] ^ 0xAEB7037B) >> 2
    # The low two bits of decoded[11:15] overlap with the RSA ciphertext and
    # are discarded by the shift, so we choose the upper 30 bits first.
    expected_low = high30 ^ (XOR_CONST >> 2)
    plaintext = expected_low.to_bytes(4, "little") + MAGIC
    plaintext_int = int.from_bytes(plaintext, "little")
    assert plaintext_int < N

    cipher_int = pow(plaintext_int, D, N)
    cipher = cipher_int.to_bytes(12, "little")

    extra_dword = (high30 << 2) | (cipher[11] & 0x03)
    extra = extra_dword.to_bytes(4, "little")

    decoded = bytearray(cipher)
    decoded[11] = (cipher[11] & 0x03) | (extra[0] & 0xFC)
    decoded.extend(extra[1:])
    assert len(decoded) == 15

    encoded_values = b32_encode(bytes(decoded))
    checksum = sum(encoded_values) & 0x1F
    compact = "".join(ALPHABET[v] for v in encoded_values) + ALPHABET[checksum]
    key = format_key(compact)

    parts = KeyParts(
        key=key,
        compact_key=compact,
        decoded=bytes(decoded),
        cipher=cipher,
        plaintext=plaintext,
        high30=high30,
        extra_dword=extra_dword,
    )
    if not verify_key(parts.key):
        raise AssertionError("generated key failed local VerifyKey mirror")
    return parts


def generate_key(rng: random.Random | None = None, attempts: int = 32) -> KeyParts:
    for _ in range(attempts):
        if rng is None:
            high30 = secrets.randbits(30)
        else:
            high30 = rng.getrandbits(30)
        try:
            return build_key_from_high30(high30)
        except AssertionError:
            continue
    raise RuntimeError("failed to generate a locally valid key")


def verify_key(key: str) -> bool:
    values = normalize_key(key)
    if values is None:
        return False

    decoded = b32_decode(values[:24])
    cipher = bytearray(decoded[:12])
    cipher[11] &= 0x03

    extra_dword = int.from_bytes(decoded[11:15], "little")
    expected_low = (extra_dword ^ XOR_CONST) >> 2
    expected = expected_low.to_bytes(4, "little") + MAGIC

    result_int = pow(int.from_bytes(cipher, "little"), E, N)
    result = result_int.to_bytes(12, "little")
    return result == expected


def run_self_test() -> None:
    vectors = [
        0,
        1,
        0x1234567,
        0x15555555,
        0x2AAAAAAA,
        (1 << 30) - 1,
    ]
    for high30 in vectors:
        parts = build_key_from_high30(high30)
        assert verify_key(parts.key), parts.key
        assert b32_decode(normalize_key(parts.key)[:24]) == parts.decoded  # type: ignore[index]
    rng = random.Random(0xD1C)
    for _ in range(100):
        parts = generate_key(rng)
        assert verify_key(parts.key), parts.key


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=1, help="number of keys to generate")
    parser.add_argument("--seed", type=lambda s: int(s, 0), help="deterministic RNG seed")
    parser.add_argument("--verify", help="verify an existing key instead of generating")
    parser.add_argument("--details", action="store_true", help="print decoded internals")
    parser.add_argument("--self-test", action="store_true", help="run local invariant tests")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.self_test:
        run_self_test()
        print("self-test ok")
        if not args.verify and args.count == 1 and args.seed is None and not args.details:
            return 0

    if args.verify:
        ok = verify_key(args.verify)
        print("valid" if ok else "invalid")
        return 0 if ok else 1

    rng = random.Random(args.seed) if args.seed is not None else None
    for _ in range(args.count):
        parts = generate_key(rng)
        print(parts.key)
        if args.details:
            print(f"  compact={parts.compact_key}")
            print(f"  decoded={parts.decoded.hex()}")
            print(f"  cipher={parts.cipher.hex()}")
            print(f"  plaintext={parts.plaintext.hex()}")
            print(f"  high30=0x{parts.high30:08x}")
            print(f"  extra_dword=0x{parts.extra_dword:08x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
