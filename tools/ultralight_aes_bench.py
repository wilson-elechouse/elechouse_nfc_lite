#!/usr/bin/env python3
"""Reversible MIFARE Ultralight AES tests. Requires pyserial and ecdsa."""
from ecdsa import NIST192p, VerifyingKey, BadSignatureError

if __package__:
    from .ultralight_bench import UltralightBench, require
else:
    from ultralight_bench import UltralightBench, require


class UltralightAES(UltralightBench):
    name = "Ultralight AES"
    prefix = b"UAES:"
    auth_field = "AES_AUTH"
    auth_check = "AES mutual authentication and all 144 user bytes"
    # NXP AN13452 section 6.1.2, uncompressed secp192r1 verification key
    PUBLIC = bytes.fromhex("0453bf8c49b7bd9fe3207a91513b9c1d238ecab07186b77210"
                           "4ab535f7d3ae63cf7c7f3dd0d169da3e99e43c6399621a86")
    MEM = 65  # GET_VERSION, 48-byte signature, three 24-bit counters
    START = MEM + 16
    CONTROL = bytes.fromhex("0103a00c34")

    def identity(self, version, uid, signature):
        require(len(version) == 8 and version[:3] == bytes([0, 4, 3]) and version[3] in (1, 2)
                and version[4:] == bytes([4, 0, 15, 3]), "Unknown Ultralight AES version")
        require(len(uid) == 7 and uid[0] == 4 and len(signature) == 48, "Invalid UID or signature")
        try:
            VerifyingKey.from_string(self.PUBLIC, curve=NIST192p).verify_digest(signature, uid)
        except BadSignatureError as exc:
            raise RuntimeError("Ultralight AES signature mismatch") from exc
        return 144

    def validate(self, image):
        require(len(image) == 257, "Invalid AES snapshot length")
        p = image[self.MEM:]
        uid = p[:3] + p[4:8]
        size = self.identity(image[:8], uid, image[8:56])
        require((0x88 ^ p[0] ^ p[1] ^ p[2]) == p[3] and (p[4] ^ p[5] ^ p[6] ^ p[7]) == p[8],
                "Invalid UID check bytes")
        return uid, size

    def check_test(self, image):
        uid, size = self.validate(image)
        p = image[self.MEM:]
        require(p[10:12] == bytes(2) and p[160:163] == bytes(3) and p[164] == 0
                and p[167:169] == bytes([60, 140]) and p[170:172] == bytes(2) and p[180] == 0,
                "Locks, protected pages, messaging, random ID or authentication limit enabled")
        if p[12:16] == bytes(4):
            return uid, size, None
        require(p[12:16] == bytes.fromhex("e1101200"), "Nonstandard OTP or CC")
        user = p[16:160]
        pos = 5 if user.startswith(self.CONTROL) else 0
        end = pos + 2 + user[pos+1]
        require(user[pos] == 3 and end <= size, "Unsupported NDEF layout")
        tail = user[end:].lstrip(b"\x00")
        require(not tail or tail.startswith(b"\xfe"), "Unknown trailing data")
        return uid, size, pos


if __name__ == "__main__":
    UltralightAES().run()
