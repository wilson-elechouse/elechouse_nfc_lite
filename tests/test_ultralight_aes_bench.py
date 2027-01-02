"""Public NXP example and synthetic Ultralight AES memory, USB and recovery tests."""
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

from ecdsa import NIST192p, SigningKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from ultralight_aes_bench import UltralightAES
from ultralight_bench import digest, store_new
from test_ultralight_ev1_bench import Reader


class AESTests(unittest.TestCase):
    def setUp(self):
        self.bench = UltralightAES()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "aes.snapshot"
        self.pending = self.path.with_name("aes.snapshot.pending")
        output = redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def image(self, subtype=1, control=b""):
        key = SigningKey.generate(curve=NIST192p)
        self.bench.PUBLIC = key.verifying_key.to_string("uncompressed")
        p = bytearray(192)
        p[:16] = bytes.fromhex("0406078d0102030404480000e1101200")
        p[16:19+len(control)] = control + bytes([3, 0, 254])
        p[167:170] = bytes([60, 140, 5])
        version = bytes([0, 4, 3, subtype, 4, 0, 15, 3])
        sig = key.sign_digest(bytes(p[:3]+p[4:8]))
        return version + sig + bytes(range(9)) + p

    def test_nxp_an13452(self):
        self.bench.identity(bytes.fromhex("0004030104000f03"), bytes.fromhex("042f6892457080"),
                            bytes.fromhex("1824472a4cc927c7ca423f2b75e8e15c"
                                          "d26f682d3d633b3e032879b11d2e7c0e"
                                          "5bdc720d7d4f3ab04dec7229ec213c89"))

    def test_round_trip(self):
        b = self.bench
        for subtype, prefix in [(1, b""), (2, b.CONTROL)]:
            base = self.image(subtype, prefix)
            reader = Reader(base, b)
            b.send(reader, base, 3, b"")
            b.test(reader, self.pending, base)
            self.assertEqual(reader.writes, 8)
            self.assertFalse(self.pending.exists())
            self.assertEqual(reader.state, base)
            pos = len(prefix)
            msg = list(b.samples(144, pos))[-1][2]
            self.assertEqual(len(msg), 142-pos)
            with self.assertRaises(RuntimeError):
                b.changed(base, 144, pos, 1, msg+b"x")

    def test_restrictions(self):
        b = self.bench
        base = self.image()
        for idx in [2, 4, 6, 8, 65, 75, 76, 79, 81, 225, 226, 227, 229, 232, 233, 235, 236, 245]:
            bad = bytearray(base)
            bad[idx] ^= 1
            with self.assertRaises(RuntimeError, msg=str(idx)):
                b.check_test(bytes(bad))
        with self.assertRaises(RuntimeError):
            b.validate(base[:-1])
        blank = base[:77]+bytes(4)+base[81:]
        reader = Reader(blank, b)
        b.test(reader, self.pending, blank)
        self.assertEqual(reader.state, blank)
        self.assertEqual(reader.writes, 2)

    def test_recovery_uses_page_relative_offsets(self):
        b = self.bench
        base = self.image()
        _, action, data = list(b.samples(144, 0))[-1]
        entry = base + bytes([action]) + data
        store_new(self.pending, entry + digest(entry))
        target = b.changed(base, 144, 0, action, data)
        partial = list(b.stages(base, target, 144, 0, action))[25]
        self.assertEqual(partial[b.START:b.START+4], base[b.START:b.START+4])
        bad = partial[:56] + b"\xff" + partial[57:]
        reader = Reader(bad, b)
        with self.assertRaises(RuntimeError):
            b.restore(reader, self.pending, base)
        self.assertEqual(reader.writes, 0)
        self.assertTrue(self.pending.exists())
        reader.state = partial
        b.restore(reader, self.pending, base)
        self.assertEqual(reader.state, base)
        self.assertFalse(self.pending.exists())

    def test_interrupted_write(self):
        b = self.bench
        base = self.image()
        reader = Reader(base, b)
        reader.interrupt = True
        with self.assertRaises(RuntimeError):
            b.test(reader, self.pending, base)
        self.assertEqual(reader.state, base)
        self.assertFalse(self.pending.exists())


if __name__ == "__main__":
    unittest.main()
