#!/usr/bin/env python3
"""USB bench for one NTAG 424 DNA. Requires pyserial and cryptography."""
import argparse
import hashlib
import os
from pathlib import Path
import secrets
import sys
import time

import serial
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils


def verify_signature(uid, signature):
    """NXP AN12196 section 5.2. ECDSA input is the UID itself, without hashing."""
    if len(uid) != 7 or len(signature) != 56:
        return False
    point = bytes.fromhex("04"
                          "8A9B380AF2EE1B98DC417FECC263F8449C7625CECE82D9B916C992DA"
                          "209D68422B81EC20B65A66B5102A61596AF3379200599316A00A1410")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP224R1(), point)
    der = utils.encode_dss_signature(int.from_bytes(signature[:28], "big"),
                                     int.from_bytes(signature[28:], "big"))
    # Prehashed only carries the width. Left-padding preserves the UID integer.
    try:
        key.verify(der, uid.rjust(28, b"\0"), ec.ECDSA(utils.Prehashed(hashes.SHA224())))
        return True
    except InvalidSignature:
        return False


PLAIN, FULL = 398, 526
NDEF, PRIVATE = 142, 398
SIZES = {2: 32, 3: 16}
OFFSETS = {2: NDEF, 3: PRIVATE}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def command(port, payload):
    port.reset_input_buffer()
    port.write(payload)
    stop = time.monotonic() + 35
    fields = {}
    while time.monotonic() < stop:
        raw = port.readline()
        if not raw:
            continue
        line = raw.decode("ascii").strip()
        key, _, value = line.partition("=")
        if key == "DONE":
            require(value == "1", "Reader failed: " + str(fields.get("FAILED", fields.get("STATUS", ""))))
            return fields
        if key in ("DATA", "SIG", "UID", "MATCH"):
            require(key not in fields, "Duplicate response")
        fields[key] = value
    raise RuntimeError("Reader timeout. Check any pending test before writing.")


def inspect(port, verbose=True):
    fields = command(port, b"i")
    if verbose:
        for k, v in fields.items():
            if k != "SIG":
                print(k + "=" + v)
    uid = bytes.fromhex(fields["UID"])
    if len(uid) == 7:
        require(verify_signature(uid, bytes.fromhex(fields["SIG"])), "Originality signature failed")
        if verbose:
            print("PASS originality signature")
    return uid


def check(image):
    require(len(image) in (PLAIN, FULL), "Wrong image length")
    uid = image[14:21]
    require(uid[0] == 4 and verify_signature(uid, image[54:110]), "Invalid UID or signature")
    require(image[:2] == b"\x04\x04" and image[3] == 0x30 and image[5:7] == b"\x11\x05",
            "Unsupported version")
    require(image[29] == 0 and image[36] == 0, "Requires static, plain CC and NDEF")
    return uid


def read(port, uid=None):
    packet = b"b" if uid is None else b"B" + uid + secrets.token_bytes(16)
    fields = command(port, packet)
    data = bytes.fromhex(fields["DATA"])
    found = check(data)
    if uid is not None:
        require(found == uid and len(data) == FULL and fields.get("EV2") == "1", "EV2 or UID mismatch")
    else:
        require(len(data) == PLAIN, "Wrong plain image length")
    return data


def store_new(path, data):
    with path.open("xb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    require(path.read_bytes() == data, "Snapshot verification failed")


def backup(port, path, transport):
    uid = None
    if transport:
        uid = inspect(port, False)
        require(len(uid) == 7, "Requires a fixed UID")
    first = read(port, uid)
    require(first == read(port, uid), "Snapshot reads differ")
    store_new(path, first)
    print(f"PASS double read, signature, native/ISO agreement, {len(first)} bytes saved")
    if transport:
        print("PASS EV2First and 128-byte authenticated file read")


def current(port, original):
    uid = check(original)
    return read(port, uid if len(original) == FULL else None)


def verify(port, original):
    require(current(port, original) == original, "Image changed or wrong card")
    print(f"PASS {len(original)} bytes match")


def samples(full):
    token = secrets.token_hex(4).encode("ascii")
    for name, kind, payload in [
            ("UTF-8 text", b"T", b"\x02zh" + "测试".encode("utf-8") + b" " + token),
            ("URI", b"U", b"\x04example.org/" + token),
            ("random bytes", b"\x00", secrets.token_bytes(24))]:
        # Unknown TNF has zero type length. Well-known T/U use a one-byte type.
        header = b"\xd5\x00" if kind == b"\x00" else b"\xd1\x01"
        record = header + bytes([len(payload)]) + kind.strip(b"\x00") + payload
        yield name, 2, (len(record).to_bytes(2, "big") + record).ljust(32, b"\0")
    if full:
        yield "AES Full", 3, secrets.token_bytes(16)


def changed(original, file, value):
    require(file in SIZES and len(value) == SIZES[file], "Invalid test data")
    require(file == 2 or len(original) == FULL, "Missing protected file")
    start = OFFSETS[file]
    return original[:start] + value + original[start + len(value):]


def write(port, before, file, value):
    uid = check(before)
    # On file 2 the reader compares only the public part. No authentication needed.
    expected = before if file == 3 else before[:PLAIN]
    body = (bytes([file]) + uid + secrets.token_bytes(16) +
            hashlib.sha256(expected).digest() + value.ljust(32, b"\0"))
    require(len(body) == 88, "Bad packet")
    packet = b"WRITE:" + body + hashlib.sha256(body).digest()[:8]
    require(command(port, packet).get("MATCH") == "1", "On-card comparison failed")


def restore(port, original, pending):
    entry = pending.read_bytes()
    require(entry[:len(original)] == original and len(entry) > len(original), "Wrong journal")
    file = entry[len(original)]
    target = changed(original, file, entry[len(original)+1:])
    now = current(port, original)
    if now != original:
        require(now == target, "Unrelated data changed, refusing to overwrite")
        start = OFFSETS[file]
        write(port, now, file, original[start:start+SIZES[file]])
        verify(port, original)
    pending.unlink()


def change(port, path, original, recover=False):
    check(original)
    pending = path.with_name(path.name + ".pending")
    if recover:
        restore(port, original, pending)
        print("PASS recovered")
        return
    require(not pending.exists(), "Check pending test with restore")
    require(original[35:42] == bytes.fromhex("0000E0EE000100") and
            original[117:125] == bytes.fromhex("0406E10401000000") and
            int.from_bytes(original[NDEF:NDEF+2], "big") <= 254, "Unknown NDEF configuration")
    verify(port, original)
    for name, file, value in samples(len(original) == FULL):
        target = changed(original, file, value)
        require(target != original, "Sample equals original")
        store_new(pending, original + bytes([file]) + value)
        try:
            write(port, original, file, value)
            require(current(port, original) == target, "Read after RF reset failed")
        finally:
            restore(port, original, pending)
        print(f"PASS {name}, immediate read, RF reselect, restore and verify", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port")
    parser.add_argument("action", choices=["probe", "inspect", "backup", "verify", "test", "restore"])
    parser.add_argument("path", nargs="?", type=Path)
    parser.add_argument("--transport", action="store_true", help="Include file 3 using factory Key 3")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if (args.action in ("test", "restore")) != args.write:
        parser.error("Only test and restore require and accept --write")
    if (args.action in ("probe", "inspect")) != (args.path is None):
        parser.error("Specify a snapshot path for backup, verify, test and restore")
    if args.transport and args.action != "backup":
        parser.error("--transport is only for backup. Later commands follow the snapshot type.")
    with serial.Serial(port=None, baudrate=115200, timeout=1, write_timeout=3) as port:
        port.dtr, port.rts, port.port = True, False, args.port
        port.open()
        if args.action == "probe":
            print(command(port, b"p")["UART"])
        elif args.action == "inspect":
            inspect(port)
        elif args.action == "backup":
            backup(port, args.path, args.transport)
        elif args.action == "verify":
            verify(port, args.path.read_bytes())
        else:
            change(port, args.path, args.path.read_bytes(), args.action == "restore")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        sys.exit(str(exc))
