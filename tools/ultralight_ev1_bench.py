#!/usr/bin/env python3
"""Reversible MIFARE Ultralight EV1 tests."""
from ecdsa import SECP128r1, VerifyingKey, BadSignatureError

if __package__:
    from .ultralight_bench import UltralightBench, require
else:
    from ultralight_bench import UltralightBench, require


class EV1(UltralightBench):
    name = "EV1"
    prefix = b"EV1W:"
    auth_field = "PWD_AUTH"
    auth_check = "PWD_AUTH, PACK and page read"
    # EV1 UID signature verification key, uncompressed SEC1. See ULTRALIGHT_EV1.md.
    PUBLIC = bytes.fromhex("0490933bdcd6e99b4e255e3da55389a827564e11718e017292faf23226a96614b8")
    # version, signature, three (24-bit count, tearing flag) pairs, pages 0 through CFG1
    MEM = 52
    START = MEM + 16
    CONTROL = bytes.fromhex("0103900a34")

    def identity(self, version, uid, signature):
        require(len(version) == 8 and version[:3] == b"\x00\x04\x03" and version[3] in (1, 2)
                and version[4:6] == b"\x01\x00" and version[6] in (11, 14) and version[7] == 3,
                "Unknown Ultralight EV1 version")
        require(len(uid) == 7 and uid[0] == 4 and len(signature) == 32, "Invalid UID or signature")
        try:
            VerifyingKey.from_string(self.PUBLIC, curve=SECP128r1).verify_digest(signature, uid)
        except BadSignatureError as exc:
            raise RuntimeError("EV1 originality signature mismatch") from exc
        return 48 if version[6] == 11 else 128

    def validate(self, image):
        p = image[self.MEM:]
        uid = p[:3] + p[4:8]
        size = self.identity(image[:8], uid, image[8:40])
        require(len(p) == (72 if size == 48 else 156), "Invalid image length")
        require((0x88 ^ p[0] ^ p[1] ^ p[2]) == p[3] and (p[4] ^ p[5] ^ p[6] ^ p[7]) == p[8],
                "Invalid UID check bytes")
        return uid, size

    def check_test(self, image):
        uid, size = self.validate(image)
        p = image[self.MEM:]
        require(image[43:52:4] == b"\xbd"*3, "Check counter tearing flags")
        require(p[10:12] == bytes(2) and (size == 48 or p[-12:-9] == bytes(3))
                and p[-5:-3] == b"\xff\x00", "Locked or restricted tag")
        if p[12:16] == bytes(4):
            return uid, size, None  # blank OTP, test the last page only
        require(p[12:16] == bytes([0xE1, 0x10, size//8, 0]), "Nonstandard OTP or CC")
        user = p[16:16+size]
        pos = 5 if size == 128 and user.startswith(self.CONTROL) else 0
        end = pos + 2 + user[pos+1]
        require(user[pos] == 3 and end <= size, "Unsupported NDEF layout")
        # An interrupted update can temporarily clear length, so check trailing bytes
        # only on the original backup, never on an intermediate recovery image.
        tail = user[end:].lstrip(b"\x00")
        require(not tail or tail.startswith(b"\xfe"), "Unknown trailing data")
        return uid, size, pos


if __name__ == "__main__":
    EV1().run()
