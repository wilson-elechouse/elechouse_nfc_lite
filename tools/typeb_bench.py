#!/usr/bin/env python3
"""USB bench for the ELECHOUSE NFC Lite module and one ST SRT512 card. Requires pyserial."""
import argparse
import os
from pathlib import Path
import secrets
import sys
import time

import serial

PREFIX = bytes.fromhex("D00231")
BLANK = b"\xff" * 20 + b"\xfe" + b"\xff" * 47
OFFSET = 8 + 7 * 4


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(port, packet, timeout=45):
    port.reset_input_buffer()
    port.write(packet)
    deadline = time.monotonic() + timeout
    result = {}
    while time.monotonic() < deadline:
        raw = port.readline()
        if not raw:
            continue
        line = raw.decode("ascii").strip()
        key, _, value = line.partition("=")
        result.setdefault(key, []).append(value)
        if key != "IMAGE":
            print(line, flush=True)
        if key == "DONE":
            require(value == "1", "Operation failed. Check the tag and the pending file.")
            return result
    raise RuntimeError("Timed out. Inspect the tag before retrying.")


def one(result, name):
    values = result.get(name, [])
    require(len(values) == 1, "Missing or repeated field " + name)
    return values[0]


def read_card(port):
    result = command(port, b"b")
    require(one(result, "TYPE") == "SRT512", "Unsupported tag")
    uid = bytes.fromhex(one(result, "UID"))
    data = bytes.fromhex(one(result, "IMAGE"))
    require(len(uid) == 8 and uid.startswith(PREFIX) and len(data) == 68, "Invalid image")
    require(one(result, "BLANK") == str(int(data == BLANK)), "Blank check mismatch")
    return uid + data


def store_new(path, data):
    with path.open("xb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    require(path.read_bytes() == data, "File verification failed")


def backup(port, path):
    original = read_card(port)
    require(original == read_card(port), "Card changed during backup")
    store_new(path, original)
    print("PASS two matching reads, saved 8-byte UID and 68-byte image")


def verify(port, original):
    require(read_card(port) == original, "UID or memory mismatch")
    print("PASS UID, blocks 0 to 15 and system block match")


def samples():
    values = []
    while len(values) < 3:
        word = secrets.token_bytes(4)
        if word != b"\xff" * 4 and word not in values:
            values.append(word)
    return values


def change(port, path, recovering=False):
    original = path.read_bytes()
    require(len(original) == 76 and original.startswith(PREFIX) and original[8:] == BLANK,
            "Requires a matching factory-blank SRT512 backup")
    pending = path.with_name(path.name + ".pending")
    if recovering:
        record = pending.read_bytes()
        require(len(record) == 88 and record[:76] == original, "Wrong pending file")
        now = read_card(port)
        if now != original:
            value = now[OFFSET:OFFSET + 4]
            known = [record[i:i + 4] for i in (76, 80, 84)]
            require(value in known and now == original[:OFFSET] + value + original[OFFSET + 4:],
                    "Changes unrelated to the interrupted test")
            result = command(port, b"REST:" + original + value)
            require(one(result, "RESTORED") == "1", "Restore incomplete")
    else:
        require(not pending.exists(), "Run restore to check the previous test first")
        require(read_card(port) == original, "Wrong UID or a changed card")
        values = samples()
        record = original + b"".join(values)
        store_new(pending, record)
        result = command(port, b"TEST:" + record)
        expected = [word.hex().upper() for word in values]
        require(result.get("TX") == result.get("RX") == expected, "Readback mismatch")
        require(result.get("RESTORED") == ["1", "2", "3"], "Restore checks incomplete")
    verify(port, original)
    pending.unlink()
    print("PASS factory-blank state verified")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("port")
    p.add_argument("action", choices=["probe", "inspect", "sweep", "backup", "verify", "test", "restore"])
    p.add_argument("file", nargs="?", type=Path)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    if (args.action in ("test", "restore")) != args.write:
        p.error("Only test and restore require and accept --write")
    if (args.action in ("probe", "inspect", "sweep")) != (args.file is None):
        p.error("Specify a backup path for backup, verify, test or restore")
    with serial.Serial(port=None, baudrate=115200, timeout=1, write_timeout=3) as port:
        port.dtr = True
        port.rts = False
        port.port = args.port
        port.open()
        if args.action == "probe":
            command(port, b"p")
        elif args.action == "inspect":
            command(port, b"i")
        elif args.action == "sweep":
            command(port, b"s")
        elif args.action == "backup":
            backup(port, args.file)
        elif args.action == "verify":
            verify(port, args.file.read_bytes())
        else:
            change(port, args.file, args.action == "restore")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as exc:
        sys.exit(str(exc))
