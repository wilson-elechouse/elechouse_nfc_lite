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
        self.packet = b""

    def reset_input_buffer(self):
        assert not self.packet
        self.lines = []

    def write(self, packet):
        if packet in (b"v", b"b"):
            self.lines = ["DATA=" + self.state.hex(), "READ_MATCH=1"]
        else:
            self.packet += packet
            packet = self.packet
            model, uid = b.geometry(self.state)
            assert packet.startswith({213: b"WRITE:", 215: b"T215!:", 216: b"T216!:"}[model])
            large = model != 213
            header = 42 if large else 41
            n = int.from_bytes(packet[46:6+header], "little")
            if len(packet) < 6 + header + n + 8:
                return
            self.packet = b""
            body = packet[6:-8]
            assert b.digest(body)[:8] == packet[-8:]
            assert uid == body[1:8]
            assert body[8:40] == b.digest(self.state)
            action, value = body[0], body[header:]
            assert len(value) == n
            if action == 3:
                self.lines.append("PWD_AUTH=1")
            else:
                self.writes += 1
                pos = 5 if self.state[b.START:].startswith(b.CONTROL) else 0
                if action == 2:
                    target = self.state[:b.START] + value + self.state[-12:]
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
        memory = bytearray(532)
        memory[:16] = pages[:16]
        memory[14] = 0x3E
        memory[16:19] = bytes([3, 0, 0xFE])
        memory[512:520] = b"outside!"
        memory[527] = 255
        self.big = bytes.fromhex("0004040201001103") + key.sign_digest(uid) + memory
        memory = bytearray(916)
        memory[:16] = pages[:16]
        memory[14] = 0x6D
        memory[16:19] = bytes([3, 0, 0xFE])
        memory[888:904] = b"outside the CC!!"
        memory[911] = 255
        self.largest = bytes.fromhex("0004040201001303") + key.sign_digest(uid) + memory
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

    @patch("ntag21x_bench.time.sleep")
    def test_215_round_trip(self, sleep):
        reader = Reader(self.big)
        b.backup(reader, self.path)
        b.test(reader, self.path, self.big)
        self.assertEqual(reader.writes, 12)
        self.assertEqual(reader.state, self.big)
        self.assertFalse(self.pending.exists())
        sleep.assert_called()

    def test_215_tlv_boundaries(self):
        for n, header in [(254, "03fe"), (255, "03ff00ff"), (492, "03ff01ec")]:
            target = b.changed(self.big, 0, 1, bytes([0x89])*n)
            self.assertTrue(target[b.START:].startswith(bytes.fromhex(header)))
            self.assertEqual(target[-20:], self.big[-20:])
            b.check_test(target)
        with self.assertRaises(RuntimeError):
            b.changed(self.big, 0, 1, bytes(493))
        for length in (254, 493):
            bad = bytearray(self.big)
            bad[b.START:b.START+4] = b"\3\xff" + length.to_bytes(2, "big")
            with self.assertRaises(RuntimeError):
                b.check_test(bytes(bad))

    @patch("ntag21x_bench.time.sleep")
    def test_215_recovery(self, _):
        reader = Reader(self.big)
        name, action, value = list(b.samples(215))[-1]
        record = self.big + bytes([action]) + value
        b.store_new(self.pending, record + b.digest(record))
        target = b.changed(self.big, 0, action, value)
        intermediate = list(b.stages(self.big, target, 0, action))[90]
        reader.state = intermediate[:-13] + b"\xff" + intermediate[-12:]
        with self.assertRaises(RuntimeError):
            b.restore(reader, self.pending, self.big)
        self.assertEqual(reader.writes, 0)
        reader.state = intermediate
        b.restore(reader, self.pending, self.big)
        self.assertEqual(reader.state, self.big)
        self.assertFalse(self.pending.exists())

    @patch("ntag21x_bench.time.sleep")
    def test_216_round_trip(self, sleep):
        base = self.largest
        self.assertEqual(len(base), 956)
        self.assertEqual(b.validate(base)[0], 216)
        reader = Reader(base)
        b.backup(reader, self.path)
        b.send(reader, base, 3, b"")
        b.test(reader, self.path, base)
        self.assertEqual(reader.writes, 12)
        self.assertEqual(reader.state, base)
        self.assertFalse(self.pending.exists())
        sleep.assert_called()

    def test_216_boundaries(self):
        base = self.largest
        cases = list(b.samples(216))
        self.assertEqual(cases[0][:2], ("page 225", 0))
        page = b.changed(base, 0, 0, b"test")
        offset = b.MEM + 4 * 225
        self.assertEqual(page, base[:offset] + b"test" + base[offset+4:])
        for (_, action, value), n, header in zip(cases[-3:], (254, 255, 868),
                                                 ("03fe", "03ff00ff", "03ff0364")):
            self.assertEqual(len(value), n)
            target = b.changed(base, 0, action, value)
            self.assertTrue(target[b.START:].startswith(bytes.fromhex(header) + value))
            self.assertEqual(target[-28:], base[-28:])
            b.check_test(target)
        with self.assertRaises(RuntimeError):
            b.changed(base, 0, 1, bytes(869))
        with self.assertRaises(RuntimeError):
            b.send(Reader(base), base, 2, bytes(889))
        with self.assertRaises(RuntimeError):
            b.public215(base)
        for offset in (8, 54, 944, 945, 951, 952):
            bad = bytearray(base)
            bad[offset] ^= 1
            with self.assertRaises(RuntimeError):
                b.check_test(bytes(bad))

    @patch("ntag21x_bench.time.sleep")
    def test_216_interrupted_restore(self, _):
        base = self.largest
        _, action, value = list(b.samples(216))[-1]
        entry = base + bytes([action]) + value
        b.store_new(self.pending, entry + b.digest(entry))
        target = b.changed(base, 0, action, value)
        partial = list(b.stages(target, base, 0, action))[180]
        reader = Reader(partial[:-28] + b"?" + partial[-27:])
        with self.assertRaises(RuntimeError):
            b.restore(reader, self.pending, base)
        self.assertTrue(self.pending.exists())
        self.assertEqual(reader.writes, 0)
        reader.state = partial
        b.restore(reader, self.pending, base)
        self.assertEqual(reader.state, base)
        self.assertFalse(self.pending.exists())

    def test_public_profile_scope(self):
        bad = bytearray(self.big)
        bad[20] ^= 1
        with self.assertRaises(RuntimeError):
            b.validate(bytes(bad))
        with self.assertRaises(RuntimeError):
            b.public215(self.base)
        with self.assertRaises(RuntimeError):
            b.send(self.reader, self.big, 3, b"", b.public215)
        with self.assertRaises(RuntimeError):
            b.verify(Reader(bytes(bad)), self.big, b.public215)
        for offset in (50, 54, 560, 567, 568):
            image = bytearray(self.big)
            image[offset] ^= 1
            with self.assertRaises(RuntimeError):
                b.public215(bytes(image))
        with patch.object(sys, "argv", ["tool", "COM8", "auth", "save", "--transport",
                                        "--public-215"]), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                b.main()


if __name__ == "__main__":
    unittest.main()
