"""Offline USB, signature and recovery tests. No production UID or signature."""
from contextlib import redirect_stdout, redirect_stderr
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ecdsa import SigningKey, SECP128r1

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ntag21x_bench as b


class Reader:
    def __init__(self, image):
        self.state = image
        self.writes = 0
        self.stop_after = 0

    def reset_input_buffer(self):
        self.lines = []

    def write(self, packet):
        if packet in (b"v", b"b"):
            self.lines = ["DATA=" + self.state.hex(), "READ_MATCH=1"]
        else:
            assert packet.startswith(b"WRITE:")
            body = packet[6:-8]
            assert b.digest(body)[:8] == packet[-8:]
            assert b.validate(self.state)[1] == body[1:8]
            assert body[8:40] == b.digest(self.state)
            action, value = body[0], body[41:]
            assert len(value) == body[40]
            if action == 3:
                self.lines.append("PWD_AUTH=1")
            else:
                self.writes += 1
                pos = 5 if self.state[b.START:].startswith(b.CONTROL) else 0
                if action == 2:
                    target = self.state[:b.START] + value + self.state[b.END:]
                else:
                    target = b.changed(self.state, pos, action, value)
                if action in (1, 4):
                    self.lines.append(f"NDEF={len(value)}")
                if self.stop_after and action in (1, 4):
                    self.state = list(b.stages(self.state, target, pos, action))[self.stop_after]
                    self.stop_after = 0
                    self.lines.append("DONE=0")
                    return
                self.state = target
            self.lines.append("MATCH=1")
        self.lines.append("DONE=1")

    def readline(self):
        return self.lines.pop(0).encode()


class BenchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "tag.snapshot"
        self.pending = self.path.with_name(self.path.name + ".pending")
        key = SigningKey.generate(curve=SECP128r1)
        override = patch.object(b, "PUBLIC", key.verifying_key.to_string("uncompressed"))
        override.start()
        self.addCleanup(override.stop)
        uid = bytes([4, 6, 7, 1, 2, 3, 4])
        pages = bytearray(172)
        pages[:16] = bytes.fromhex("0406078d0102030404480000e1101200")
        pages[16:24] = b.CONTROL + b"\x03\x00\xfe"
        pages[167] = 255
        self.base = bytes.fromhex("0004040201000f03") + key.sign_digest(uid) + pages
        self.reader = Reader(self.base)
        self.out = redirect_stdout(io.StringIO())
        self.out.__enter__()
        self.addCleanup(self.out.__exit__, None, None, None)

    def test_backup_and_test(self):
        b.backup(self.reader, self.path)
        self.assertEqual(self.path.read_bytes(), self.base)
        with self.assertRaises(FileExistsError):
            b.backup(self.reader, self.path)
        b.test(self.reader, self.path, self.base)
        self.assertEqual(self.reader.state, self.base)
        self.assertEqual(self.reader.writes, 8)
        self.assertFalse(self.pending.exists())

    def test_nonstandard_tail(self):
        data = bytearray(self.base)
        data[b.START:b.START+8] = b"\x03\x00abcdef"
        self.reader.state = base = bytes(data)
        with self.assertRaises(RuntimeError):
            b.test(self.reader, self.path, base)
        self.assertEqual(self.reader.writes, 0)
        b.test(self.reader, self.path, base, True)
        self.assertEqual(self.reader.state, base)

    def test_partial_reply(self):
        self.reader.stop_after = 2
        with self.assertRaises(RuntimeError):
            b.test(self.reader, self.path, self.base)
        self.assertEqual(self.reader.state, self.base)
        self.assertFalse(self.pending.exists())

    def test_interrupted_restore_and_unrelated_change(self):
        name, action, value = list(b.samples())[-1]
        record = self.base + bytes([action]) + value
        b.store_new(self.pending, record + b.digest(record))
        target = b.changed(self.base, 5, action, value)
        partial = list(b.stages(target, self.base, 5, action))[6]
        self.reader.state = partial[:-1] + b"\x01"
        with self.assertRaises(RuntimeError):
            b.restore(self.reader, self.pending, self.base)
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.reader.writes, 0)
        self.reader.state = partial
        b.restore(self.reader, self.pending, self.base)
        self.assertEqual(self.reader.state, self.base)
        self.assertFalse(self.pending.exists())

    def test_uid_signature_config_and_lock_guards(self):
        for index, bit in [(8, 1), (40, 1), (50, 16), (200, 1), (204, 128),
                           (207, 128), (208, 16), (208, 1)]:
            bad = bytearray(self.base)
            bad[index] ^= bit
            with self.assertRaises(RuntimeError):
                b.check_test(bytes(bad))
        self.assertEqual(self.reader.writes, 0)

    def test_opt_in(self):
        for name in ("auth", "test", "restore"):
            with patch.object(sys, "argv", ["tool", "COM8", name, "save"]), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    b.main()


if __name__ == "__main__":
    unittest.main()
