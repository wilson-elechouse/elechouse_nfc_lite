"""Shared host-side protocol, journal and CLI for the two Ultralight examples."""
import argparse
from pathlib import Path
import secrets
import sys

import serial

if __package__:
    from .ntag21x_bench import command, digest, require, store_new
else:
    from ntag21x_bench import command, digest, require, store_new


class UltralightBench:
    def run(self):
        try:
            self.main()
        except (OSError, ValueError, KeyError, RuntimeError) as exc:
            sys.exit(str(exc))

    def read(self, port, compare=False):
        result = command(port, b"b" if compare else b"v")
        image = bytes.fromhex(result["DATA"])
        self.validate(image)
        if compare:
            require(result.get("READ_MATCH") == "1", "Missing READ comparison")
        return image

    def verify(self, port, base):
        require(self.read(port) == base, "Card, counters or memory changed")
        print(f"PASS {len(base)} bytes match")

    def backup(self, port, path):
        image = self.read(port, True)
        self.verify(port, image)
        store_new(path, image)
        print(f"PASS {self.name} signature, READ vs FAST_READ and two captures, {len(image)} bytes")

    def send(self, port, before, action, value):
        uid, size = self.validate(before)
        require(len(value) <= size, "Payload exceeds user memory")
        body = bytes([action]) + uid + digest(before) + bytes([len(value)]) + value
        response = command(port, self.prefix + body + digest(body)[:8])
        require(response.get("MATCH") == "1", "Missing verification")
        if action == 1:
            require(response.get("NDEF") == str(len(value)), "Unexpected NDEF length")
        if action == 3:
            require(response.get(self.auth_field) == "1", "Authentication failed")

    def samples(self, size, pos):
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

    def changed(self, base, size, pos, action, value):
        end = self.START + size
        if action == 0:
            require(len(value) == 4, "Expected one page")
            return base[:end-4] + value + base[end:]
        require(action == 1 and pos is not None and 0 < len(value) <= size-pos-2,
                "NDEF exceeds advertised area")
        start = self.START + pos
        tlv = bytes([3, len(value)]) + value
        if start + len(tlv) < end:
            tlv += b"\xfe"
        return base[:start] + tlv + base[start+len(tlv):]

    def stages(self, before, after, size, pos, action):
        yield before
        if action == 1:
            state = bytearray(before)
            length = self.START + pos + 1
            if state[length]:
                state[length] = 0
                yield bytes(state)
            for i in range(self.START, self.START+size, 4):
                if i != length - (length - self.START) % 4 and state[i:i+4] != after[i:i+4]:
                    state[i:i+4] = after[i:i+4]
                    yield bytes(state)
        yield after

    def restore(self, port, pending, base):
        _, size, pos = self.check_test(base)
        entry = pending.read_bytes()
        n = len(base)
        require(len(entry) > n+33 and entry[:n] == base and digest(entry[:-32]) == entry[-32:],
                "Invalid journal")
        action = entry[n]
        target = self.changed(base, size, pos, action, entry[n+1:-32])
        now = self.read(port)
        if now != base:
            known = any(now in self.stages(partial, base, size, pos, action)
                        for partial in self.stages(base, target, size, pos, action))
            require(known, "Unrelated change, refusing to overwrite")
            end = self.START + size
            if action == 0:
                self.send(port, now, 0, base[end-4:end])
            else:
                self.send(port, now, 2, base[self.START:end])
            self.verify(port, base)
        pending.unlink()

    def test(self, port, pending, base):
        _, size, pos = self.check_test(base)
        require(not pending.exists(), "Resolve the previous journal with restore first")
        self.verify(port, base)
        for name, action, value in self.samples(size, pos):
            target = self.changed(base, size, pos, action, value)
            require(target != base, "Test value identical to original")
            print(f"Testing {name}, {len(value)} bytes", flush=True)
            entry = base + bytes([action]) + value
            store_new(pending, entry + digest(entry))
            try:
                self.send(port, base, action, value)
                require(self.read(port) == target, "Reselection or comparison failed")
            finally:
                self.restore(port, pending, base)
            print(f"PASS {name}, {len(value)} bytes, readback, reselect and restore", flush=True)
        if pos is None:
            print("Blank OTP, skipped NDEF tests")

    def main(self):
        parser = argparse.ArgumentParser(description=self.name + " reversible tests")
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
                self.identity(*(bytes.fromhex(fields[k]) for k in ("VERSION", "UID", "SIG")))
                for k, v in fields.items():
                    if k != "SIG":
                        print(k + "=" + v)
                print(f"PASS {self.name} originality signature")
            elif args.action == "backup":
                self.backup(port, args.path)
            else:
                base = args.path.read_bytes()
                self.validate(base)
                pending = args.path.with_name(args.path.name + ".pending")
                if args.action == "verify":
                    self.verify(port, base)
                elif args.action == "auth":
                    self.check_test(base)
                    self.verify(port, base)
                    self.send(port, base, 3, b"")
                    self.verify(port, base)
                    print(f"PASS transport {self.auth_check}")
                elif args.action == "test":
                    self.test(port, pending, base)
                else:
                    self.restore(port, pending, base)
                    print("PASS recovery verified")
