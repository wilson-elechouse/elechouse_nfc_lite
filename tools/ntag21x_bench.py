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
START, END = MEM + 16, MEM + 160
CONTROL = bytes.fromhex("0103a00c34")
MODELS = {15: (213, 43), 17: (215, 133), 19: (216, 229)}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(port, packet):
    port.reset_input_buffer()
    port.write(packet)
    until = time.monotonic() + 60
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


def validate(image):
    require(len(image) >= 56 and image[:6] == bytes.fromhex("000404020100")
            and image[6] in MODELS and image[7] == 3, "Unknown version")
    model, pages = MODELS[image[6]]
    require(len(image) == MEM + 4*pages, "Unexpected snapshot length")
    p = image[MEM:]
    uid = p[:3] + p[4:8]
    require(uid[0] == 4 and (0x88 ^ p[0] ^ p[1] ^ p[2]) == p[3]
            and (p[4] ^ p[5] ^ p[6] ^ p[7]) == p[8], "Invalid UID check bytes")
    require(signature_ok(uid, image[8:40]), "Originality signature mismatch")
    require(not ((p[-8] & 0xC0) or (p[-4] & 0x10)), "Mirror or automatic counter enabled")
    return model, uid


def read(port, compare=False):
    result = command(port, b"b" if compare else b"v")
    data = bytes.fromhex(result["DATA"])
    validate(data)
    if compare:
        require(result.get("READ_MATCH") == "1", "Missing independent READ comparison")
    return data


def store_new(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    require(path.read_bytes() == data, "Local verification failed")


def backup(port, path):
    image = read(port, True)
    require(image == read(port), "Two snapshots differ")
    store_new(path, image)
    print(f"PASS NTAG{validate(image)[0]}, READ vs FAST_READ, signature and two captures, {len(image)} bytes")


def verify(port, expected):
    require(read(port) == expected, "Card or snapshot changed")
    print(f"PASS {len(expected)} bytes match")


def check_test(image, allow_tail=False):
    model, uid = validate(image)
    require(model == 213, "Write tests require NTAG213")
    p = image[MEM:]
    require(p[10:16] == bytes.fromhex("0000e1101200") and p[160:163] == bytes(3) and
            p[167:169] == b"\xff\x00", "Restricted or nonstandard configuration")
    user = image[START:END]
    pos = 5 if user.startswith(CONTROL) else 0
    require(user[pos] == 3 and user[pos+1] <= 142-pos, "Unknown NDEF layout")
    tail = user[pos+2+user[pos+1]:].lstrip(b"\0")
    require(not tail or tail[0] == 0xFE or allow_tail,
            "Unexpected bytes after NDEF. Preserve the backup and review before --replace-tail.")
    return uid, pos


def digest(data):
    return hashlib.sha256(data).digest()


def send(port, before, action, payload):
    _, uid = validate(before)
    body = bytes([action]) + uid + digest(before) + bytes([len(payload)]) + payload
    fields = command(port, b"WRITE:" + body + digest(body)[:8])
    require(fields.get("MATCH") == "1", "Missing readback confirmation")
    if action in (1, 4):
        require(fields.get("NDEF") == str(len(payload)), "Unexpected NDEF length")
    if action == 3:
        require(fields.get("PWD_AUTH") == "1", "Authentication failed")


def samples():
    token = secrets.token_hex(4).encode("ascii")
    yield "page 39", 0, secrets.token_bytes(4)
    for name, kind, data in [
            ("UTF-8 text", b"T", b"\x02zh" + "\u6d4b\u8bd5".encode("utf-8") + b" " + token),
            ("HTTPS URI", b"U", b"\x04example.org/" + token),
            ("binary", b"", secrets.token_bytes(100))]:
        header = b"\xd1\x01" if kind else b"\xd5\x00"
        yield name, 1, header + bytes([len(data)]) + kind + data


def changed(base, pos, action, value):
    if action == 0:
        require(len(value) == 4, "Page must be four bytes")
        return base[:END-4] + value + base[END:]
    require(action in (1, 4) and 0 < len(value) <= 141-pos, "Invalid NDEF test value")
    start = START + pos
    tlv = b"\x03" + bytes([len(value)]) + value + b"\xfe"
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
    for i in range(START, END, 4):
        if i != commit and state[i:i+4] != after[i:i+4]:
            state[i:i+4] = after[i:i+4]
            yield bytes(state)
    yield after


def restore(port, path, base):
    _, pos = check_test(base, True)
    entry = path.read_bytes()
    require(len(entry) > len(base)+33 and entry[:len(base)] == base and
            digest(entry[:-32]) == entry[-32:], "Invalid recovery journal")
    action = entry[len(base)]
    target = changed(base, pos, action, entry[len(base)+1:-32])
    now = read(port)
    if now != base:
        known = any(now in stages(partial, base, pos, action)
                    for partial in stages(base, target, pos, action))
        require(known, "Unrelated change, refusing to overwrite")
        if action == 0:
            send(port, now, 0, base[END-4:END])
        else:
            send(port, now, 2, base[START:END])
        verify(port, base)
    path.unlink()


def test(port, path, base, replace_tail=False):
    _, pos = check_test(base, replace_tail)
    pending = path.with_name(path.name + ".pending")
    require(not pending.exists(), "Check the previous journal with restore")
    verify(port, base)
    for name, action, value in samples():
        if action == 1 and replace_tail:
            action = 4
        target = changed(base, pos, action, value)
        require(target != base, "Test value identical to original")
        entry = base + bytes([action]) + value
        store_new(pending, entry + digest(entry))
        try:
            send(port, base, action, value)
            require(read(port) == target, "RF reselect and comparison failed")
        finally:
            restore(port, pending, base)
        print(f"PASS {name}, {len(value)} bytes, readback, reselect and restore", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port")
    parser.add_argument("action", choices=["probe", "inspect", "sweep", "backup", "verify",
                                          "test", "restore", "auth"])
    parser.add_argument("path", type=Path, nargs="?")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--transport", action="store_true")
    parser.add_argument("--replace-tail", action="store_true")
    args = parser.parse_args()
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
            backup(port, args.path)
        else:
            base = args.path.read_bytes()
            validate(base)
            if args.action == "verify":
                verify(port, base)
            elif args.action == "auth":
                check_test(base, True)
                verify(port, base)
                send(port, base, 3, b"")
                verify(port, base)
                print("PASS transport PWD_AUTH, PACK and page read")
            elif args.action == "restore":
                restore(port, args.path.with_name(args.path.name + ".pending"), base)
                print("PASS recovery verified")
            else:
                test(port, args.path, base, args.replace_tail)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        sys.exit(str(exc))
