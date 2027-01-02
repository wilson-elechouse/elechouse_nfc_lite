#!/usr/bin/env python3
"""ICODE SLIX only. Keep the snapshot and journal private, outside the repository."""
import argparse
from pathlib import Path
import secrets
import sys
import serial

if __package__:
    from .ntag21x_bench import command, digest, require, store_new
else:
    from ntag21x_bench import command, digest, require, store_new

SIZE, START, END = 153, 40, 152
META = {4: 11, 5: 10, 6: 152}
EMPTY = bytes.fromhex("0300fe00")
FORMAT = bytes.fromhex("e1400d01") + EMPTY


def validate(a):
    require(len(a) == SIZE and a[:3] == bytes.fromhex("e00401") and a[3] & 24 == 16
            and a[8] in (7, 15) and a[152] in (0, 1), "Invalid SLIX snapshot")


def ndef(a):
    u = a[START:END]
    require(u[0] == 225 and u[1] == 64 and 1 <= u[2] <= 14 and u[4] == 3,
            "Unsupported or read-only Type 5 layout")
    capacity = min(108, 8*u[2])-2
    require(u[5] <= capacity and (u[5] == capacity or u[6+u[5]] == 254), "Invalid NDEF length or terminator")
    return u[5], capacity


def read(port, mode=b"v"):
    fields = command(port, mode)
    image = bytes.fromhex(fields["DATA"])
    validate(image)
    if mode == b"b":
        require(fields.get("READ_MATCH") == "1", "Single and multiple reads did not match")
    return image


def report(a):
    print(f"SLIX 28 x 4, AFI={a[11]:02X}, DSFID={a[10]:02X}, "
          f"locked={sum(bool(v) for v in a[12:40])}, EAS={'reply' if a[152] else 'silent'}")
    try:
        length, capacity = ndef(a)
        print(f"NDEF length={length}, capacity={capacity}")
    except RuntimeError:
        print("No supported writable NDEF layout")


def backup(port, path):
    image = read(port, b"b")
    require(image == read(port), "Snapshot mismatch")
    store_new(path, image)
    report(image)
    print("PASS 153-byte backup, all individual and grouped reads agree")


def verify(port, base, mode=b"v"):
    require(read(port, mode) == base, "Different card, memory, metadata, locks or EAS response")
    print("PASS snapshot matches all 153 bytes", flush=True)


def patch(a, i, value):
    return a[:i] + value + a[i+len(value):]


def target(base, action, value):
    validate(base)
    if action == 0:
        require(len(value) == 4 and not base[39], "Block 27 unavailable")
        return patch(base, 148, value)
    if action in (1, 3):
        if action == 3:
            require(not value, "Unexpected format payload")
            if any(base[START:END]):
                ndef(base)
            result = patch(base, START, FORMAT)
        else:
            _, capacity = ndef(base)
            require(len(value) <= capacity, "Message too large")
            tlv = bytes([len(value)]) + value + (b"\xfe" if len(value) < capacity else b"")
            result = patch(base, START+5, tlv)
        require(not base[13] and all(not base[12+i] or
                base[40+4*i:44+4*i] == result[40+4*i:44+4*i] for i in range(28)),
                "Locked NDEF blocks")
        return result
    require(action in META and len(value) == 1 and (action != 6 or value[0] <= 1),
            "Invalid metadata action")
    return patch(base, META[action], value)


def stages(before, goal, action):
    # Match the firmware's update order, including a temporary empty TLV.
    yield before
    if goal == before:
        return
    if action == 0 or action in META:
        yield goal
        return
    state = before
    for step, pos in enumerate([44, *range(48, END, 4), 44, 40]):
        block = EMPTY if step == 0 else goal[pos:pos+4]
        if state[pos:pos+4] != block:
            state = patch(state, pos, block)
            yield state


def send(port, before, action, value):
    require(len(value) <= 112, "Invalid payload size")
    body = bytes([action]) + before[:8] + digest(before) + bytes([len(value)]) + value
    fields = command(port, b"SLIX:" + body + digest(body)[:8])
    require(fields.get("MATCH") == "1", "Missing write confirmation")
    if action in (1, 3):
        require(fields.get("NDEF") == str(len(value)), "NDEF readback failed")


def plan(base):
    validate(base)
    require(not any(base[12:40]), "The complete suite needs all user blocks writable")
    length, capacity = ndef(base) if any(base[START:END]) else (0, 0)
    if length <= 102:
        yield "block 27", [(0, secrets.token_bytes(4))]

    def binary(size):
        return bytes([0xD5, 0, size-3]) + secrets.token_bytes(size-3)

    if capacity:
        yield "existing NDEF full", [(1, binary(capacity))]
    yield "format and full NDEF", [(3, b""), (1, binary(102))]
    token = secrets.token_hex(4).encode("ascii")
    for name, kind, payload in [("UTF-8 text", b"T", b"\x02zh" + "\u6d4b\u8bd5".encode() + b" " + token),
                                ("HTTPS URI", b"U", b"\x04example.org/" + token)]:
        record = b"\xd1\x01" + bytes([len(payload)]) + kind + payload
        prefix = [(3, b"")] if capacity < len(record) else []
        yield name, prefix + [(1, record)]
    yield "AFI", [(4, bytes([0x91 if base[11] != 0x91 else 0x92]))]
    yield "DSFID", [(5, bytes([base[10] ^ 1]))]
    yield "EAS", [(6, bytes([base[152] ^ 1]))]


def journal(base, steps):
    body = digest(base) + b"".join(bytes([act, len(v)]) + v for act, v in steps)
    return body + digest(body)


def decode(base, entry):
    require(len(entry) >= 66 and digest(entry[:-32]) == entry[-32:] and entry[:32] == digest(base),
            "Invalid journal or wrong backup")
    buf = entry[32:-32]
    steps = []
    while buf:
        require(len(buf) >= 2 and len(buf) >= buf[1]+2, "Invalid journal length")
        steps.append((buf[0], buf[2:buf[1]+2]))
        buf = buf[buf[1]+2:]
    require(len(steps) == 1 or [act for act, _ in steps] == [3, 1], "Unexpected journal steps")
    return steps


def restore(port, pending, base):
    steps = decode(base, pending.read_bytes())
    act = steps[0][0]
    state = base
    forward = []
    for action, value in steps:
        goal = target(state, action, value)
        forward.extend(stages(state, goal, action))
        state = goal
    now = read(port)
    require(any(now in stages(partial, base, act) for partial in forward),
            "Unknown intermediate image, refusing to overwrite")
    if now != base:
        if act == 0:
            send(port, now, act, base[148:152])
        elif act in META:
            send(port, now, act, bytes([base[META[act]]]))
        else:
            send(port, now, 2, base[START:END])
    require(read(port) == base, "Recovery verification failed")
    pending.unlink()
    print("PASS restored all 153 bytes", flush=True)


def diagnostics(port, base):
    verify(port, base)
    fields = command(port, b"d")
    for key in ("INVENTORY_READ", "RANDOM", "UID_MASK", "AFI_FILTER", "SELECT_RESET_QUIET", "BOUNDS"):
        require(fields.get(key) == "1", key + " failed")
    if "REJECT_SIZE" in fields:
        require(int(fields["REJECT_SIZE"]) == ndef(base)[1]+1, "Capacity check failed")
    verify(port, base)
    print("PASS inventory read, random challenge, mask, AFI filter, select/reset/quiet, "
          "bounds, rejected length=" + fields.get("REJECT_SIZE", "n/a"))


def test(port, pending, base):
    require(not pending.exists(), "Recover the pending journal first")
    rounds = list(plan(base))
    verify(port, base, b"b")
    for label, steps in rounds:
        print("Testing " + label, flush=True)
        require(read(port) == base, "Card changed between rounds")
        before = base
        store_new(pending, journal(base, steps))
        try:
            for action, value in steps:
                goal = target(before, action, value)
                if goal != before:
                    send(port, before, action, value)
                require(read(port) == goal, "Reselection mismatch")
                before = goal
                if action in (1, 3):
                    length, capacity = ndef(goal)
                    print(f"NDEF length={length}, capacity={capacity}", flush=True)
                if action == 4:
                    require(command(port, b"d").get("AFI_FILTER") == "1", "AFI filter failed")
                if action == 6:
                    print(f"EAS response={goal[152]}", flush=True)
        finally:
            restore(port, pending, base)
        print("PASS " + label, flush=True)
    verify(port, base, b"b")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("port")
    p.add_argument("action", choices=("probe", "inspect", "backup", "verify", "diagnostics", "test", "restore"))
    p.add_argument("path", nargs="?", type=Path)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    if (args.action in ("test", "restore")) != args.write:
        p.error("Only test and restore require and accept --write")
    if (args.action in ("probe", "inspect")) != (args.path is None):
        p.error("Only probe and inspect take no file")
    with serial.Serial(port=None, baudrate=115200, timeout=1, write_timeout=3) as port:
        port.dtr, port.rts, port.port = True, False, args.port
        port.open()
        if args.path is None:
            for k, v in command(port, b"p" if args.action == "probe" else b"i").items():
                print(f"{k}={v}")
        elif args.action == "backup":
            backup(port, args.path)
        else:
            base = args.path.read_bytes()
            validate(base)
            pending = args.path.with_name(args.path.name + ".pending")
            if args.action in ("test", "restore"):
                (test if args.action == "test" else restore)(port, pending, base)
            else:
                (verify if args.action == "verify" else diagnostics)(port, base)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        sys.exit(str(error))
