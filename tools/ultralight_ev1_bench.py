#!/usr/bin/env python3
"""Reversible MIFARE Ultralight EV1 tests. Keep the snapshot and journal private."""
import argparse
from pathlib import Path
import secrets
import sys

import serial
from ecdsa import SECP128r1, VerifyingKey, BadSignatureError

if __package__:
    from .ntag21x_bench import command, digest, require, store_new
else:
    from ntag21x_bench import command, digest, require, store_new

# EV1 UID signature verification key, uncompressed SEC1. See ULTRALIGHT_EV1.md.
PUBLIC = bytes.fromhex("0490933bdcd6e99b4e255e3da55389a827564e11718e017292faf23226a96614b8")
# version, signature, three (24-bit count, tearing flag) pairs, pages 0 through CFG1
MEM = 52
START = MEM + 16
CONTROL = bytes.fromhex("0103900a34")


def identity(version, uid, signature):
    require(len(version) == 8 and version[:3] == b"\x00\x04\x03" and version[3] in (1, 2)
            and version[4:6] == b"\x01\x00" and version[6] in (11, 14) and version[7] == 3,
            "Unknown Ultralight EV1 version")
    require(len(uid) == 7 and uid[0] == 4 and len(signature) == 32, "Invalid UID or signature")
    try:
        VerifyingKey.from_string(PUBLIC, curve=SECP128r1).verify_digest(signature, uid)
    except BadSignatureError as exc:
        raise RuntimeError("EV1 originality signature mismatch") from exc
    return 48 if version[6] == 11 else 128


def validate(image):
    p = image[MEM:]
    uid = p[:3] + p[4:8]
    size = identity(image[:8], uid, image[8:40])
    require(len(p) == (72 if size == 48 else 156), "Invalid image length")
    require((0x88 ^ p[0] ^ p[1] ^ p[2]) == p[3] and (p[4] ^ p[5] ^ p[6] ^ p[7]) == p[8],
            "Invalid UID check bytes")
    return uid, size


def check_test(image):
    uid, size = validate(image)
    p = image[MEM:]
    require(image[43:52:4] == b"\xbd"*3, "Check counter tearing flags")
    require(p[10:12] == bytes(2) and (size == 48 or p[-12:-9] == bytes(3))
            and p[-5:-3] == b"\xff\x00", "Locked or restricted tag")
    if p[12:16] == bytes(4):
        return uid, size, None  # blank OTP, test the last page only
    require(p[12:16] == bytes([0xE1, 0x10, size//8, 0]), "Nonstandard OTP or CC")
    user = p[16:16+size]
    pos = 5 if size == 128 and user.startswith(CONTROL) else 0
    end = pos + 2 + user[pos+1]
    require(user[pos] == 3 and end <= size, "Unsupported NDEF layout")
    # An interrupted update can temporarily clear length, so check trailing bytes
    # only on the original backup, never on an intermediate recovery image.
    tail = user[end:].lstrip(b"\x00")
    require(not tail or tail.startswith(b"\xfe"), "Unknown trailing data")
    return uid, size, pos


def read(port, compare=False):
    result = command(port, b"b" if compare else b"v")
    image = bytes.fromhex(result["DATA"])
    validate(image)
    if compare:
        require(result.get("READ_MATCH") == "1", "Missing READ comparison")
    return image


def verify(port, base):
    require(read(port) == base, "Card, counters or memory changed")
    print(f"PASS {len(base)} bytes match")


def backup(port, path):
    image = read(port, True)
    verify(port, image)
    store_new(path, image)
    print(f"PASS EV1 signature, READ vs FAST_READ and two captures, {len(image)} bytes")


def send(port, before, action, value):
    uid, size = validate(before)
    require(len(value) <= size, "Payload exceeds user memory")
    body = bytes([action]) + uid + digest(before) + bytes([len(value)]) + value
    response = command(port, b"EV1W:" + body + digest(body)[:8])
    require(response.get("MATCH") == "1", "Missing verification")
    if action == 1:
        require(response.get("NDEF") == str(len(value)), "Unexpected NDEF length")
    if action == 3:
        require(response.get("PWD_AUTH") == "1", "Authentication failed")


def samples(size, pos):
    yield f"page {3+size//4}", 0, secrets.token_bytes(4)
    if pos is None:
        return
    token = secrets.token_hex(4).encode("ascii")
    for label, kind, data in [
            ("UTF-8 text", b"T", b"\x02zh" + "\u6d4b\u8bd5".encode() + b" " + token),
            ("HTTPS URI", b"U", b"\x04example.org/" + token)]:
        yield label, 1, b"\xd1\x01" + bytes([len(data)]) + kind + data
    # Exact fit. Two TLV bytes, then three short-record bytes and binary data.
    n = size - pos - 5
    yield "full CC", 1, bytes([0xD5, 0, n]) + secrets.token_bytes(n)


def changed(base, size, pos, action, value):
    end = START + size
    if action == 0:
        require(len(value) == 4, "Expected one page")
        return base[:end-4] + value + base[end:]
    require(action == 1 and pos is not None and 0 < len(value) <= size-pos-2,
            "NDEF exceeds advertised area")
    start = START + pos
    tlv = bytes([3, len(value)]) + value
    if start + len(tlv) < end:
        tlv += b"\xfe"
    return base[:start] + tlv + base[start+len(tlv):]


def stages(before, after, size, pos, action):
    yield before
    if action == 1:
        state = bytearray(before)
        length = START + pos + 1
        if state[length]:
            state[length] = 0
            yield bytes(state)
        for i in range(START, START+size, 4):
            if i != length - length % 4 and state[i:i+4] != after[i:i+4]:
                state[i:i+4] = after[i:i+4]
                yield bytes(state)
    yield after


def restore(port, pending, base):
    _, size, pos = check_test(base)
    entry = pending.read_bytes()
    n = len(base)
    require(len(entry) > n+33 and entry[:n] == base and digest(entry[:-32]) == entry[-32:],
            "Invalid journal")
    action = entry[n]
    target = changed(base, size, pos, action, entry[n+1:-32])
    now = read(port)
    if now != base:
        known = any(now in stages(partial, base, size, pos, action)
                    for partial in stages(base, target, size, pos, action))
        require(known, "Unrelated change, refusing to overwrite")
        end = START + size
        if action == 0:
            send(port, now, 0, base[end-4:end])
        else:
            send(port, now, 2, base[START:end])
        verify(port, base)
    pending.unlink()


def test(port, pending, base):
    _, size, pos = check_test(base)
    require(not pending.exists(), "Resolve the previous journal with restore first")
    verify(port, base)
    for name, action, value in samples(size, pos):
        target = changed(base, size, pos, action, value)
        require(target != base, "Test value identical to original")
        print(f"Testing {name}, {len(value)} bytes", flush=True)
        entry = base + bytes([action]) + value
        store_new(pending, entry + digest(entry))
        try:
            send(port, base, action, value)
            require(read(port) == target, "Reselection or comparison failed")
        finally:
            restore(port, pending, base)
        print(f"PASS {name}, {len(value)} bytes, readback, reselect and restore", flush=True)
    if pos is None:
        print("Blank OTP, skipped NDEF tests")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port")
    parser.add_argument("action", choices=["probe", "inspect", "backup", "verify",
                                           "auth", "test", "restore"])
    parser.add_argument("path", type=Path, nargs="?")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--transport", action="store_true")
    args = parser.parse_args()
    if (args.action in ("test", "restore")) != args.write:
        parser.error("Only test and restore require and accept --write")
    if (args.action == "auth") != args.transport:
        parser.error("Only auth requires and accepts --transport")
    if (args.action in ("probe", "inspect")) != (args.path is None):
        parser.error("Provide a snapshot path for backup, verify, auth, test or restore")
    with serial.Serial(port=None, baudrate=115200, timeout=1, write_timeout=3) as port:
        port.dtr, port.rts, port.port = True, False, args.port
        port.open()
        if args.action == "probe":
            print(command(port, b"p")["UART"])
        elif args.action == "inspect":
            fields = command(port, b"i")
            identity(*(bytes.fromhex(fields[k]) for k in ("VERSION", "UID", "SIG")))
            for k, v in fields.items():
                if k != "SIG":
                    print(k + "=" + v)
            print("PASS EV1 originality signature")
        elif args.action == "backup":
            backup(port, args.path)
        else:
            base = args.path.read_bytes()
            validate(base)
            pending = args.path.with_name(args.path.name + ".pending")
            if args.action == "verify":
                verify(port, base)
            elif args.action == "auth":
                check_test(base)
                verify(port, base)
                send(port, base, 3, b"")
                verify(port, base)
                print("PASS transport PWD_AUTH, PACK and page read")
            elif args.action == "test":
                test(port, pending, base)
            else:
                restore(port, pending, base)
                print("PASS recovery verified")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        sys.exit(str(exc))
