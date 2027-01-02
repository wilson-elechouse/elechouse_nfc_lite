#!/usr/bin/env python3
"""Single-card NTAG21x bench. Requires pyserial and ecdsa with SECP128r1."""
import argparse
import hashlib
import os
from pathlib import Path
import secrets
import sys
import time

import serial
from ecdsa import SECP128r1, VerifyingKey, BadSignatureError

# NXP NTAG21x (2013) originality verification key, uncompressed SEC1.
PUBLIC = bytes.fromhex("04494e1a386d3d3cfe3dc10e5de68a499b1c202db5b132393e89ed19fe5be8bc61")


def signature_ok(uid, sig):
    if len(uid) != 7 or len(sig) != 32:
        return False
    try:
        return VerifyingKey.from_string(PUBLIC, curve=SECP128r1).verify_digest(sig, uid)
    except BadSignatureError:
        return False


# Snapshot = version + signature + pages 0 through CFG1. No password pages.
MEM = 40
START = MEM + 16
CC_BYTES = {213: 144, 215: 496, 216: 872}
CONTROL = bytes.fromhex("0103a00c34")
MODELS = {15: (213, 43), 17: (215, 133), 19: (216, 229)}
LAST_USER = {model: pages - 4 for model, pages in MODELS.values()}
PACKETS = {213: (b"WRITE:", 1), 215: (b"T215!:", 2), 216: (b"T216!:", 2)}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(port, packet):
    port.reset_input_buffer()
    if len(packet) > 200:
        # Leave time for a small USB CDC receive queue to drain.
        for offset in range(0, len(packet), 64):
            port.write(packet[offset:offset+64])
            time.sleep(0.02)
    else:
        port.write(packet)
    until = time.monotonic() + 180
    fields = {}
    while time.monotonic() < until:
        raw = port.readline()
        if not raw:
            continue
        key, _, value = raw.decode("ascii").strip().partition("=")
        if key == "DONE":
            require(value == "1", "Operation failed: " + str(fields.get("FAILED", "check reader")))
            return fields
        if key == "GAIN":
            print("GAIN=" + value)
        if key in ("DATA", "UID", "SIG", "MATCH"):
            require(key not in fields, "Duplicate response")
        fields[key] = value
    raise RuntimeError("USB timeout. Keep any pending file for recovery.")


def geometry(image):
    require(len(image) >= 56 and image[:6] == bytes.fromhex("000404020100")
            and image[6] in MODELS and image[7] == 3, "Unknown version")
    model, pages = MODELS[image[6]]
    require(len(image) == MEM + 4*pages, "Unexpected snapshot length")
    p = image[MEM:]
    uid = p[:3] + p[4:8]
    require(uid[0] == 4 and (0x88 ^ p[0] ^ p[1] ^ p[2]) == p[3]
            and (p[4] ^ p[5] ^ p[6] ^ p[7]) == p[8], "Invalid UID check bytes")
    require(not ((p[-8] & 0xC0) or (p[-4] & 0x10)), "Mirror or automatic counter enabled")
    return model, uid


def validate(image):
    model, uid = geometry(image)
    require(signature_ok(uid, image[8:40]), "Originality signature mismatch")
    return model, uid


def public215(image):
    """Public Type 2 memory only. The signature result is a separate test."""
    model, uid = geometry(image)
    require(model == 215, "Expected a 504-byte NTAG215 layout")
    require(image[MEM+10:START] == bytes.fromhex("0000e1103e00") and
            image[-12:-9] == bytes(3) and image[-5:-3] == b"\xff\x00",
            "Public Type 2 testing requires unrestricted user pages and the standard CC")
    return model, uid


def report_originality(image):
    model, uid = geometry(image)
    valid = signature_ok(uid, image[8:40])
    print(f"Reported NTAG{model}, NXP signature: {'verified' if valid else 'NOT VERIFIED'}",
          flush=True)


def read(port, compare=False, profile=validate):
    result = command(port, b"b" if compare else b"v")
    data = bytes.fromhex(result["DATA"])
    profile(data)
    if compare:
        require(result.get("READ_MATCH") == "1", "Missing independent READ comparison")
    return data


def store_new(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    require(path.read_bytes() == data, "Local verification failed")


def backup(port, path, profile=validate):
    image = read(port, True, profile)
    require(image == read(port, profile=profile), "Two snapshots differ")
    report_originality(image)
    store_new(path, image)
    print(f"PASS READ vs FAST_READ and two captures, {len(image)} bytes")


def verify(port, expected, profile=validate):
    require(read(port, profile=profile) == expected, "Card or snapshot changed")
    print(f"PASS {len(expected)} bytes match")


def check_test(image, allow_tail=False, profile=validate):
    model, uid = profile(image)
    require(model in PACKETS, "Unsupported model for write tests")
    p = image[MEM:]
    capacity = CC_BYTES[model]
    require(p[10:16] == bytes([0, 0, 0xE1, 0x10, capacity // 8, 0]) and
            p[-12:-9] == bytes(3) and p[-5:-3] == b"\xff\x00",
            "Restricted or nonstandard configuration")
    user = image[START:START+capacity]
    pos = 5 if model == 213 and user.startswith(CONTROL) else 0
    require(user[pos] == 3, "Unknown NDEF layout")
    length, header = user[pos+1], 2
    if length == 255:
        length, header = int.from_bytes(user[pos+2:pos+4], "big"), 4
        require(length >= 255, "Invalid extended TLV")
    end = pos + header + length
    require(end <= capacity, "NDEF extends past the CC data area")
    tail = user[end:].lstrip(b"\0")
    require(not tail or tail[0] == 0xFE or allow_tail,
            "Unexpected bytes after NDEF. Preserve the backup and review before --replace-tail.")
    return uid, pos


def digest(data):
    return hashlib.sha256(data).digest()


def send(port, before, action, payload, profile=validate):
    model, uid = profile(before)
    require(model in PACKETS and len(payload) <= len(before)-12-START, "Invalid transfer")
    require(action != 3 or profile is validate, "No authentication in the public memory test")
    prefix, width = PACKETS[model]
    body = bytes([action]) + uid + digest(before) + len(payload).to_bytes(width, "little") + payload
    fields = command(port, prefix + body + digest(body)[:8])
    require(fields.get("MATCH") == "1", "Missing readback confirmation")
    if action in (1, 4):
        require(fields.get("NDEF") == str(len(payload)), "Unexpected NDEF length")
    if action == 3:
        require(fields.get("PWD_AUTH") == "1", "Authentication failed")


def samples(model=213):
    token = secrets.token_hex(4).encode("ascii")
    yield f"page {LAST_USER[model]}", 0, secrets.token_bytes(4)
    for name, kind, data in [
            ("UTF-8 text", b"T", b"\x02zh" + "\u6d4b\u8bd5".encode("utf-8") + b" " + token),
            ("HTTPS URI", b"U", b"\x04example.org/" + token)]:
        yield name, 1, b"\xd1\x01" + bytes([len(data)]) + kind + data
    if model == 213:
        yield "binary", 1, b"\xd5\x00\x64" + secrets.token_bytes(100)
    else:
        # Short NDEF records on both sides of the Type 2 TLV boundary.
        for n in (251, 252):
            yield "binary TLV", 1, bytes([0xD5, 0, n]) + secrets.token_bytes(n)
        # Fill the CC data area with a four-byte TLV header and a long NDEF record.
        payload = CC_BYTES[model] - 4 - 6
        yield "full CC", 1, b"\xc5\x00" + payload.to_bytes(4, "big") + secrets.token_bytes(payload)


def changed(base, pos, action, value):
    model, _ = geometry(base)
    end = len(base)-12
    if action == 0:
        require(len(value) == 4, "Page must be four bytes")
        return base[:end-4] + value + base[end:]
    require(action in (1, 4) and 0 < len(value) <= CC_BYTES[model], "Invalid NDEF test value")
    start = START + pos
    length = bytes([len(value)]) if len(value) < 255 else b"\xff" + len(value).to_bytes(2, "big")
    tlv = b"\x03" + length + value
    require(pos + len(tlv) <= CC_BYTES[model], "NDEF exceeds advertised area")
    if pos + len(tlv) < CC_BYTES[model]:
        tlv += b"\xfe"
    return base[:start] + tlv + base[start+len(tlv):]


def stages(before, after, pos, action):
    # Enumerate the exact page order used by update(), including a cleared length.
    yield before
    if action == 0:
        yield after
        return
    state = bytearray(before)
    length = START + pos + 1
    commit = length - length % 4
    if state[length]:
        state[length] = 0
        yield bytes(state)
    for i in range(START, len(before)-12, 4):
        if i != commit and state[i:i+4] != after[i:i+4]:
            state[i:i+4] = after[i:i+4]
            yield bytes(state)
    yield after


def restore(port, path, base, profile=validate):
    _, pos = check_test(base, True, profile)
    entry = path.read_bytes()
    require(len(entry) > len(base)+33 and entry[:len(base)] == base and
            digest(entry[:-32]) == entry[-32:], "Invalid recovery journal")
    action = entry[len(base)]
    target = changed(base, pos, action, entry[len(base)+1:-32])
    now = read(port, profile=profile)
    if now != base:
        known = any(now in stages(partial, base, pos, action)
                    for partial in stages(base, target, pos, action))
        require(known, "Unrelated change, refusing to overwrite")
        if action == 0:
            send(port, now, 0, base[-16:-12], profile)
        else:
            send(port, now, 2, base[START:-12], profile)
        verify(port, base, profile)
    path.unlink()


def test(port, path, base, replace_tail=False, profile=validate):
    _, pos = check_test(base, replace_tail, profile)
    model, _ = profile(base)
    pending = path.with_name(path.name + ".pending")
    require(not pending.exists(), "Check the previous journal with restore")
    verify(port, base, profile)
    for name, action, value in samples(model):
        print(f"Testing {name}, {len(value)} bytes", flush=True)
        if action == 1 and replace_tail:
            action = 4
        target = changed(base, pos, action, value)
        require(target != base, "Test value identical to original")
        entry = base + bytes([action]) + value
        store_new(pending, entry + digest(entry))
        try:
            send(port, base, action, value, profile)
            require(read(port, profile=profile) == target, "RF reselect and comparison failed")
        finally:
            restore(port, pending, base, profile)
        print(f"PASS {name}, {len(value)} bytes, readback, reselect and restore", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port")
    parser.add_argument("action", choices=["probe", "inspect", "sweep", "backup", "verify",
                                          "test", "restore", "auth"])
    parser.add_argument("path", type=Path, nargs="?")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--transport", action="store_true")
    parser.add_argument("--public-215", action="store_true",
                        help="Test public 504-byte Type 2 memory and report originality separately")
    parser.add_argument("--replace-tail", action="store_true")
    args = parser.parse_args()
    if args.public_215 and args.action not in ("backup", "verify", "test", "restore"):
        parser.error("--public-215 applies only to storage operations")
    profile = public215 if args.public_215 else validate
    if args.replace_tail and args.action != "test":
        parser.error("--replace-tail only applies to the reversible test")
    if (args.action in ("test", "restore")) != args.write:
        parser.error("Only test and restore require and accept --write")
    if (args.action == "auth") != args.transport:
        parser.error("Only auth requires and accepts --transport")
    if (args.action in ("probe", "sweep", "inspect")) != (args.path is None):
        parser.error("Specify a snapshot path for backup, verify, test, auth or restore")
    with serial.Serial(port=None, baudrate=115200, timeout=1, write_timeout=3) as port:
        port.dtr, port.rts, port.port = True, False, args.port
        port.open()
        if args.action == "probe":
            print(command(port, b"p")["UART"])
        elif args.action == "sweep":
            command(port, b"s")
        elif args.action == "inspect":
            fields = command(port, b"i")
            for key, value in fields.items():
                if key != "SIG":
                    print(key + "=" + value)
            require(signature_ok(bytes.fromhex(fields["UID"]), bytes.fromhex(fields["SIG"])),
                    "Signature mismatch")
            print("PASS NXP originality signature")
        elif args.action == "backup":
            backup(port, args.path, profile)
        else:
            base = args.path.read_bytes()
            profile(base)
            report_originality(base)
            if args.action == "verify":
                verify(port, base, profile)
            elif args.action == "auth":
                check_test(base, True)
                verify(port, base)
                send(port, base, 3, b"")
                verify(port, base)
                print("PASS transport PWD_AUTH, PACK and page read")
            elif args.action == "restore":
                restore(port, args.path.with_name(args.path.name + ".pending"), base, profile)
                print("PASS recovery verified")
            else:
                test(port, args.path, base, args.replace_tail, profile)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        sys.exit(str(exc))
