#!/usr/bin/env python3
"""Single-card FeliCa Lite-S tests. Restoring data also advances WCNT."""
import argparse
import hmac
from pathlib import Path
import secrets
import sys

import serial

if __package__:
    from .ntag21x_bench import command, digest, require, store_new
else:
    from ntag21x_bench import command, digest, require, store_new

SIZE = 400
START, END, MC, WCNT = 16, 240, 336, 352
LAST = END - 16


def count(image):
    return int.from_bytes(image[WCNT:WCNT+3], "little")


def ceiling(image):
    return 0xFFFFFF if image[MC+2] == 255 else 0xFFFE00


def with_count(image, n):
    return image[:WCNT] + n.to_bytes(3, "little") + image[WCNT+3:]


def validate(image):
    require(len(image) == SIZE and image[9] == 0xF1 and image[:16] == image[272:288]
            and image[304:306] == b"\x88\xb4", "Wrong card or invalid Lite-S snapshot")
    require(image[384] == 0, "Card failed its startup CRC check")


def match_data(base, now):
    validate(base)
    validate(now)
    require(with_count(base, count(now)) == now and count(base) <= count(now) <= ceiling(base),
            "Different card, changed data or unexpected WCNT rollback")


def attribute(base):
    a = base[START:START+16]
    require(a[0] >> 4 == 1 and 1 <= a[1] <= 4 and a[2] == 1 and a[3] == 0
            and 1 <= a[4] <= 13 and a[9:13] == bytes([0, 1, 0, 0])
            and a[13] <= 16*a[4] and sum(a[:14]) == int.from_bytes(a[14:], "big"),
            "Busy, read-only or invalid Type 3 NDEF attribute")
    return a[13], a[4]*16


def check_test(base):
    validate(base)
    mc = base[MC:MC+16]
    require(mc[2] in (0, 255) and mc[3] in (0, 1), "Unrecognized memory configuration")
    length, capacity = attribute(base) if mc[3] else (0, 0)
    mask = (1 << (capacity//16+1))-1 if capacity else 0
    if length <= 192:
        mask |= 1 << 13

    def bits(i):
        return int.from_bytes(mc[i:i+2], "little")

    require(bits(0) & mask == mask and not ((bits(6) | bits(8) | bits(10)) & mask),
            "Write-protected or authentication-required test blocks")
    return length, capacity


def read(port, cmd=b"v"):
    fields = command(port, cmd)
    image = bytes.fromhex(fields["DATA"])
    validate(image)
    if cmd == b"b":
        require(fields.get("READ_MATCH") == "1", "Missing independent block comparison")
    return image


def backup(port, path):
    image = read(port, b"b")
    require(image == read(port), "Two captures differ")
    store_new(path, image)
    print(f"PASS single and grouped reads, two captures, {len(image)} bytes, WCNT={count(image):06X}")


def verify(port, base, cmd=b"v"):
    now = read(port, cmd)
    match_data(base, now)
    print(f"PASS 397 bytes match, WCNT={count(now):06X}, delta={count(now)-count(base)}")
    return now


def samples(base):
    length, capacity = check_test(base)
    if length <= 192:
        yield "block 13", 0, secrets.token_bytes(16)
    if not capacity:
        return
    token = secrets.token_hex(4).encode("ascii")
    for label, kind, data in [
            ("UTF-8 text", b"T", b"\x02zh" + "\u6d4b\u8bd5".encode() + b" " + token),
            ("HTTPS URI", b"U", b"\x04example.org/" + token)]:
        msg = b"\xd1\x01" + bytes([len(data)]) + kind + data
        if len(msg) <= capacity:
            yield label, 1, msg
    n = capacity-3
    yield "full NDEF", 1, bytes([0xD5, 0, n]) + secrets.token_bytes(n)


def checksum(a):
    return a[:14] + sum(a[:14]).to_bytes(2, "big")


def target(before, action, value):
    length, capacity = check_test(before)
    if action == 0:
        require(len(value) == 16 and length <= 192, "Block 13 is in use")
        return before[:LAST] + value + before[END:]
    require(action == 1 and 0 < len(value) <= capacity, "Invalid NDEF size")
    a = before[START:START+13] + bytes([len(value)])
    return before[:START] + checksum(a) + value + before[START+16+len(value):]


def stages(before, after, action):
    # Mirror update() including the Type 3 write-in-progress flag and WCNT.
    yield before
    if before[START:END] == after[START:END]:
        return
    state = bytearray(before)

    def put(i, data):
        state[i:i+16] = data
        n = min(count(state)+1, ceiling(state))
        state[WCNT:WCNT+3] = n.to_bytes(3, "little")
        return bytes(state)

    if action == 0:
        yield put(LAST, after[LAST:END])
        return
    if state[START+9] == 0:
        a = bytearray(state[START:START+16])
        a[9] = 15
        yield put(START, checksum(a))
    for i in range(START+16, END, 16):
        if state[i:i+16] != after[i:i+16]:
            yield put(i, after[i:i+16])
    yield put(START, after[START:START+16])


def send(port, before, action, value):
    require(len(value) <= 224, "Payload too large")
    body = bytes([action]) + before[:8] + digest(before) + bytes([len(value)]) + value
    fields = command(port, b"FLSW:" + body + digest(body)[:8])
    require(fields.get("MATCH") == "1", "No write verification")
    if action == 1:
        require(fields.get("NDEF") == str(len(value)), "NDEF length mismatch")
    return fields


def mac_check(port, base, fast=False):
    """Check challenge responses without a CK. This never verifies a card key."""
    cmd = b"z" if fast else b"v"
    require(read(port, cmd) == base, "Make a fresh backup before the challenge test")
    challenges = secrets.token_bytes(32)
    require(challenges[:16] != challenges[16:], "Repeated challenge")
    try:
        fields = send(port, base, 4 if fast else 3, challenges)
        require(fields.get("MAC_VECTORS") == "1" and fields.get("MAC_RESPONSES") == "1"
                and fields.get("CK_VERIFIED") == "0", "Missing challenge diagnostic")
    finally:
        require(read(port, cmd) == base, "Image or WCNT changed after field cycle")
    print(f"PASS {424 if fast else 212} setting, MAC and MAC_A responses, 2 challenges, "
          f"20 reads, 400 bytes unchanged, WCNT={count(base):06X}")
    print("No card key supplied. Card authentication was not performed.")


def load_ck(path):
    raw = path.read_bytes()
    if len(raw) == 16:
        return raw
    try:
        key = bytes.fromhex(raw.decode("ascii").strip())
    except ValueError:
        raise RuntimeError("Expected a 16-byte CK or 32 hex digits") from None
    require(len(key) == 16, "Invalid CK length")
    return key


def proof_verifier(ck):
    # The CK never leaves the host. Input CK and RC use card byte order.
    try:
        from Crypto.Cipher import DES3
    except ImportError:
        raise RuntimeError("Install pycryptodome for host authentication") from None

    def words(data):
        return b"".join(data[i:i+8][::-1] for i in range(0, len(data), 8))

    try:
        key = DES3.adjust_key_parity(words(ck))
    except ValueError:
        raise RuntimeError("Host authentication requires a non-degenerate 16-byte CK") from None

    def verify_proof(base, rc, proof):
        require(len(rc) == 16 and len(proof) == 48 and proof[40:] == bytes(8),
                "Invalid MAC_A proof layout")
        sk = DES3.new(key, DES3.MODE_CBC, bytes(8)).encrypt(words(rc))
        header = bytes.fromhex("82 00 87 00 91 00 ff ff")
        cipher = DES3.new(sk, DES3.MODE_CBC, words(rc[:8]))
        expected = cipher.encrypt(words(header + proof[:32]))[-8:][::-1]
        require(hmac.compare_digest(expected, proof[32:40]), "MAC_A verification failed")
        require(proof[:32] == base[256:272] + base[320:336], "Unexpected ID or CKV")

    return verify_proof


def authenticate(port, base, ck):
    check = proof_verifier(ck)
    require(read(port) == base, "Expected the trusted card snapshot")
    rc = secrets.token_bytes(16)
    try:
        fields = send(port, base, 5, rc)
        require(fields.get("CK_VERIFIED") == "0", "Unexpected verifier")
        check(base, rc, bytes.fromhex(fields["PROOF"]))
    finally:
        require(read(port) == base, "Image or WCNT changed after field cycle")
    print("PASS host MAC_A authentication of ID and CKV, 400 bytes unchanged")


def restore(port, pending, base):
    entry = pending.read_bytes()
    require(len(entry) > SIZE+33 and digest(entry[:-32]) == entry[-32:], "Invalid journal")
    before, action = entry[:SIZE], entry[SIZE]
    match_data(base, before)
    goal = target(before, action, entry[SIZE+1:-32])
    now = read(port)
    known = any(now in stages(partial, before, action) for partial in stages(before, goal, action))
    require(known, "Unknown intermediate data or write count, refusing to overwrite")
    expected = list(stages(now, before, action))[-1]
    if now != expected:
        if action == 0:
            send(port, now, 0, base[LAST:END])
        else:
            send(port, now, 2, base[START:END])
        require(read(port) == expected, "Recovery readback or WCNT mismatch")
    match_data(base, expected)
    pending.unlink()
    print(f"PASS recovery verified, WCNT={count(expected):06X}")
    return expected


def test(port, pending, base):
    require(not pending.exists(), "Resolve the previous journal first")
    plan = list(samples(base))
    before = verify(port, base)
    require(before == base, "Make a fresh backup before another write run")
    # Reserve enough increments for one complete restore of each round.
    budget = 0
    for _, action, value in plan:
        goal = target(base, action, value)
        require(goal != base, "Test value identical to original")
        budget += len(list(stages(base, goal, action))) + len(list(stages(goal, base, action))) - 2
    require(count(base)+budget < ceiling(base), "Insufficient WCNT headroom")
    for label, action, value in plan:
        goal = target(before, action, value)
        expected = list(stages(before, goal, action))[-1]
        print(f"Testing {label}, {len(value)} bytes", flush=True)
        entry = before + bytes([action]) + value
        store_new(pending, entry + digest(entry))
        try:
            send(port, before, action, value)
            require(read(port) == expected, "RF reselection, data or WCNT mismatch")
        finally:
            before = restore(port, pending, base)
        print(f"PASS {label}, {len(value)} bytes, readback, reselect and restore", flush=True)
    require(count(before)-count(base) == budget, "Unexpected write count")
    print(f"PASS WCNT delta={budget}, all other bytes unchanged")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port")
    parser.add_argument("action", choices=["probe", "inspect", "type3", "backup", "verify",
                                           "verify424", "test", "restore", "vectors", "mac", "mac424", "auth"])
    parser.add_argument("--key-file", type=Path, help="Known local 16-byte CK for auth only")
    parser.add_argument("path", type=Path, nargs="?")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--accept-wcnt", action="store_true")
    args = parser.parse_args()
    if (args.action == "auth") != (args.key_file is not None):
        parser.error("Only auth requires and accepts --key-file")
    writing = args.action in ("test", "restore")
    if writing != args.write or writing != args.accept_wcnt:
        parser.error("Only test and restore require and accept --write --accept-wcnt")
    if (args.action in ("probe", "inspect", "type3", "vectors")) != (args.path is None):
        parser.error("Only probe, inspect, type3 and vectors take no snapshot path")
    with serial.Serial(port=None, baudrate=115200, timeout=1, write_timeout=3) as port:
        port.dtr, port.rts, port.port = True, False, args.port
        port.open()
        if args.path is None:
            cmd = {"probe": b"p", "inspect": b"i", "type3": b"t", "vectors": b"m"}[args.action]
            for k, v in command(port, cmd).items():
                print(f"{k}={v}")
        elif args.action == "backup":
            backup(port, args.path)
        else:
            base = args.path.read_bytes()
            validate(base)
            pending = args.path.with_name(args.path.name + ".pending")
            if args.action in ("verify", "verify424"):
                verify(port, base, b"z" if args.action == "verify424" else b"v")
            elif args.action in ("mac", "mac424"):
                require(not pending.exists(), "Resolve the previous journal first")
                mac_check(port, base, args.action == "mac424")
            elif args.action == "auth":
                require(not pending.exists(), "Resolve the previous journal first")
                authenticate(port, base, load_ck(args.key_file))
            elif args.action == "test":
                test(port, pending, base)
            else:
                restore(port, pending, base)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        sys.exit(str(exc))
