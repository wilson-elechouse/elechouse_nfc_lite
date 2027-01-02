"""Offline EV1 snapshots, USB framing and recovery tests with synthetic data."""
from contextlib import redirect_stdout, redirect_stderr
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ecdsa import SigningKey, SECP128r1

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from ultralight_ev1_bench import EV1
from ultralight_bench import digest, store_new

b = EV1()


class Reader:
    def __init__(self, image, profile=b):
        self.profile = profile
        self.state = image
        self.writes = 0
        self.interrupt = False

    def reset_input_buffer(self):
        self.lines = []

    def write(self, packet):
        b = self.profile
        if packet in (b"b", b"v"):
            self.lines = ["DATA="+self.state.hex(), "READ_MATCH=1"]
        else:
            assert packet[:5] == (b"EV1W:" if isinstance(b, EV1) else b"UAES:")
            body = packet[5:-8]
            assert digest(body)[:8] == packet[-8:]
            uid, size = b.validate(self.state)
            assert body[1:8] == uid and body[8:40] == digest(self.state)
            action, data = body[0], body[41:]
            assert body[40] == len(data) <= size
            pos = 5 if self.state[b.START:].startswith(b.CONTROL) else 0
            end = b.START+size
            if action == 3:
                self.lines.append("PWD_AUTH=1" if isinstance(b, EV1) else "AES_AUTH=1")
            else:
                self.writes += 1
                if action == 2:
                    assert len(data) == size
                    target = self.state[:b.START] + data + self.state[end:]
                elif action == 0:
                    assert len(data) == 4
                    target = self.state[:end-4] + data + self.state[end:]
                else:
                    assert action == 1
                    buf = bytearray(self.state)
                    offset = b.START+pos
                    buf[offset:offset+2] = bytes([3, len(data)])
                    buf[offset+2:offset+2+len(data)] = data
                    if offset+2+len(data) < end:
                        buf[offset+2+len(data)] = 254
                    target = bytes(buf)
                    if self.interrupt:
                        self.state = list(b.stages(self.state, target, size, pos, 1))[2]
                        self.lines.append("DONE=0")
                        return
                    self.lines.append(f"NDEF={len(data)}")
                self.state = target
            self.lines.append("MATCH=1")
        self.lines.append("DONE=1")

    def readline(self):
        return self.lines.pop(0).encode()


class EV1Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.backup = Path(temp.name)/"test.snapshot"
        self.pending = self.backup.with_name("test.snapshot.pending")
        self.key = SigningKey.generate(curve=SECP128r1)
        key_patch = patch.object(b, "PUBLIC", self.key.verifying_key.to_string("uncompressed"))
        key_patch.start()
        self.addCleanup(key_patch.stop)
        output = redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def image(self, size=48, subtype=1, control=b""):
        memory = bytearray(72 if size == 48 else 156)
        memory[:16] = bytes.fromhex("0406078d0102030404480000e1100600")
        uid = bytes(memory[:3]+memory[4:8])
        memory[14] = size//8
        memory[16:19+len(control)] = control + b"\x03\x00\xfe"
        memory[-5] = 255
        if size == 128:
            memory[-9] = 189
        version = bytes([0, 4, 3, subtype, 1, 0, 11 if size == 48 else 14, 3])
        return version + self.key.sign_digest(uid) + b"\x01\x02\x03\xbd"*3 + memory

    def test_round_trip(self):
        for size, control in [(48, b""), (128, b""), (128, b.CONTROL)]:
            for subtype in (1, 2):
                base = self.image(size, subtype, control)
                reader = Reader(base)
                b.send(reader, base, 3, b"")
                b.test(reader, self.pending, base)
                self.assertEqual(reader.state, base)
                self.assertEqual(reader.writes, 8)
                self.assertFalse(self.pending.exists())
                _, _, pos = b.check_test(base)
                message = list(b.samples(size, pos))[-1][2]
                self.assertEqual(len(message), size-2-len(control))
                with self.assertRaises(RuntimeError):
                    b.changed(base, size, pos, 1, message+b"x")

    def test_blank_otp(self):
        base = bytearray(self.image())
        base[b.START-4:b.START] = bytes(4)
        reader = Reader(bytes(base))
        b.test(reader, self.pending, bytes(base))
        self.assertEqual(reader.writes, 2)
        self.assertEqual(reader.state, bytes(base))

    def test_backup_and_guards(self):
        base = self.image(128)
        b.backup(Reader(base), self.backup)
        with self.assertRaises(FileExistsError):
            b.backup(Reader(base), self.backup)
        for index in (2, 3, 6, 8, 43, 47, 51, 52, 55, 62, 63, 66, 68, -12, -11, -10, -5, -4):
            corrupt = bytearray(base)
            corrupt[index] ^= 1
            with self.assertRaises(RuntimeError, msg=str(index)):
                b.check_test(bytes(corrupt))
        with self.assertRaises(RuntimeError):
            b.validate(base[:-1])

    def test_interrupted_write(self):
        base = self.image()
        reader = Reader(base)
        reader.interrupt = True
        with self.assertRaises(RuntimeError):
            b.test(reader, self.pending, base)
        self.assertEqual(reader.state, base)
        self.assertFalse(self.pending.exists())

    def test_interrupted_recovery_and_changed_counter(self):
        base = self.image(128, 2, b.CONTROL)
        _, action, data = list(b.samples(128, 5))[-1]
        entry = base + bytes([action]) + data
        store_new(self.pending, entry + digest(entry))
        target = b.changed(base, 128, 5, 1, data)
        partial = list(b.stages(target, base, 128, 5, 1))[10]
        reader = Reader(partial[:40]+b"\xff"+partial[41:])
        with self.assertRaises(RuntimeError):
            b.restore(reader, self.pending, base)
        self.assertTrue(self.pending.exists())
        self.assertEqual(reader.writes, 0)
        reader.state = partial
        b.restore(reader, self.pending, base)
        self.assertEqual(reader.state, base)
        self.assertFalse(self.pending.exists())

    def test_opt_in(self):
        for action in ("test", "restore", "auth"):
            with patch.object(sys, "argv", ["tool", "COM8", action, "file"]), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    b.main()


if __name__ == "__main__":
    unittest.main()
