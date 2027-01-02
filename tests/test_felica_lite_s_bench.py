"""Synthetic FeliCa Lite-S images and USB replies. No serial port is opened."""
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import felica_lite_s_bench as b


def image():
    data = bytearray(b.SIZE)
    data[:8] = bytes(range(8))
    data[9] = 0xF1
    data[272:288] = data[:16]
    data[304:306] = b"\x88\xb4"
    data[336:340] = b"\xff\xff\xff\x01"
    data[16:32] = b.checksum(bytes.fromhex("100401000d000000000001000003"))
    data[32:35] = b"\xd0\0\0"
    return b.with_count(bytes(data), 0xFFFE00)


def flip(data, index, mask=1):
    return data[:index] + bytes([data[index] ^ mask]) + data[index+1:]


class LiteSTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "tag.snapshot"
        self.pending = Path(temp.name) / "tag.snapshot.pending"
        self.base = self.now = image()
        self.sent = 0
        output = redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)
        command = patch.object(b, "command", self.command)
        command.start()
        self.addCleanup(command.stop)

    def command(self, port, request):
        if request in (b"b", b"v", b"z"):
            return {"DATA": self.now.hex(), "READ_MATCH": "1"}
        self.assertTrue(request.startswith(b"FLSW:"))
        body = request[5:-8]
        self.assertEqual(b.digest(body)[:8], request[-8:])
        self.assertEqual(body[1:41], self.now[:8] + b.digest(self.now))
        self.assertEqual(body[41], len(body)-42)
        action, value = body[0], body[42:]
        self.sent += 1
        if action == 2:
            self.assertEqual(value, self.base[16:240])
            goal = self.base
        else:
            goal = b.target(self.now, action, value)
        self.now = list(b.stages(self.now, goal, action))[-1]
        return {"MATCH": "1", "NDEF": str(len(value))}

    def test_round_trip(self):
        b.backup(None, self.path)
        self.assertEqual(self.base, self.path.read_bytes())
        with self.assertRaises(FileExistsError):
            b.backup(None, self.path)
        b.test(None, self.pending, self.base)
        self.assertEqual(self.sent, 8)
        self.assertFalse(self.pending.exists())
        self.assertEqual(b.verify(None, self.base, b"z"), b.with_count(self.base, 0xFFFE30))
        with self.assertRaises(RuntimeError):
            b.test(None, self.pending, self.base)

    def test_snapshot_and_permissions(self):
        self.assertEqual(b.check_test(self.base), (3, 208))
        for index in (0, 9, 19, 25, 26, 29, 31, 272, 305, 336, 342, 344, 346, 384):
            with self.subTest(index=index), self.assertRaises(RuntimeError):
                b.check_test(flip(self.base, index))
        for index in (20, 230, 241, 355, 399):
            with self.assertRaises(RuntimeError):
                b.match_data(self.base, flip(self.base, index))
        with self.assertRaises(RuntimeError):
            b.match_data(self.base, b.with_count(self.base, 2))
        with self.assertRaises(RuntimeError):
            b.validate(self.base[:-1])

    def test_capacity_and_non_type3(self):
        plain = flip(self.base, b.MC+3)
        self.assertEqual([label for label, _, _ in b.samples(plain)], ["block 13"])
        with self.assertRaises(RuntimeError):
            b.target(plain, 1, bytes(3))
        with self.assertRaises(RuntimeError):
            b.target(self.base, 1, bytes(209))
        full = b.target(self.base, 1, bytes(208))
        self.assertEqual(b.attribute(full), (208, 208))
        with self.assertRaises(RuntimeError):
            b.target(full, 0, bytes(16))

    def test_counter_headroom(self):
        for mc in (0, 255):
            original = flip(self.base, b.MC+2, mc)
            self.now = b.with_count(original, b.ceiling(original)-47)
            with self.assertRaisesRegex(RuntimeError, "headroom"):
                b.test(None, self.pending, self.now)
        self.assertEqual(self.sent, 0)

    def journal(self, value):
        entry = self.base + bytes([1]) + value
        b.store_new(self.pending, entry + b.digest(entry))

    def test_every_interruption_point(self):
        message = bytes(range(208))
        goal = b.target(self.base, 1, message)
        path = list(b.stages(self.base, goal, 1))
        self.assertEqual(len(path), 16)
        self.assertTrue(all(s[25] == 15 for s in path[1:-1]))
        for partial in path:
            for intermediate in b.stages(partial, self.base, 2):
                self.journal(message)
                self.now = intermediate
                b.restore(None, self.pending, self.base)
                b.match_data(self.base, self.now)
                self.assertFalse(self.pending.exists())

    def test_unrelated_changes(self):
        self.journal(bytes(range(48)))
        other_card = flip(flip(self.base, 0), 272)
        for changed in (other_card, flip(self.base, 230), b.with_count(self.base, 0xFFFE25)):
            self.now = changed
            with self.assertRaisesRegex(RuntimeError, "Unknown intermediate"):
                b.restore(None, self.pending, self.base)
        self.pending.write_bytes(flip(self.pending.read_bytes(), 403))
        with self.assertRaisesRegex(RuntimeError, "Invalid journal"):
            b.restore(None, self.pending, self.base)
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.sent, 0)

    def test_write_opt_in(self):
        for action in ("test", "restore"):
            for flags in ([], ["--write"], ["--accept-wcnt"]):
                with patch.object(sys, "argv", ["bench", "COM8", action, "tag"] + flags), \
                        redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit_code:
                    b.main()
                self.assertEqual(exit_code.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
