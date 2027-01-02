"""Host checks for the NTAG 424 DNA bench, with the public AN12196 example."""
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ntag424_bench as bench

uid = bytes.fromhex("04518DFAA96180")
sig = bytes.fromhex("D1940D17CFEDA4BFF80359AB975F9F6514313E8F90C1D3CAAF5941AD"
                    "744A1CDF9A83F883CAFE0FE95D1939B1B7E47113993324473B785D21")


def example():
    image = bytearray(526)
    image[:14] = bytes.fromhex("0404023000110504040201021105")
    image[14:21] = uid
    image[35:42] = bytes.fromhex("0000e0ee000100")
    image[54:110] = sig
    image[117:125] = bytes.fromhex("0406e10401000000")
    image[399] = 0x91
    return bytes(image)


class Reader:
    def __init__(self):
        self.image = example()
        self.writes = 0
        self.drop = False

    def reset_input_buffer(self):
        self.lines = []

    def write(self, packet):
        if packet.startswith(b"WRITE:"):
            body = packet[6:-8]
            assert hashlib.sha256(body).digest()[:8] == packet[-8:]
            file = body[0]
            expected = self.image[:398] if file == 2 else self.image
            assert body[1:8] == uid and hashlib.sha256(expected).digest() == body[24:56]
            value = body[56:56 + bench.SIZES[file]]
            self.image = bench.changed(self.image, file, value)
            self.writes += 1
            if self.drop:
                self.drop = False
                self.lines.append("DONE=0")
                return
            self.lines.append("MATCH=1")
        elif packet == b"i":
            self.lines += ["UID=" + uid.hex(), "SIG=" + sig.hex()]
        elif packet == b"b":
            self.lines.append("DATA=" + self.image[:398].hex())
        else:
            assert packet[:8] == b"B" + uid and len(packet) == 24
            self.lines += ["EV2=1", "DATA=" + self.image.hex()]
        self.lines.append("DONE=1")

    def readline(self):
        return self.lines.pop(0).encode()


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "example.snapshot"
        self.pending = self.path.with_name("example.snapshot.pending")
        self.port = Reader()
        self.out = redirect_stdout(io.StringIO())
        self.out.__enter__()
        self.addCleanup(self.out.__exit__, None, None, None)

    def test_nxp_signature(self):
        self.assertTrue(bench.verify_signature(uid, sig))
        self.assertFalse(bench.verify_signature(uid, sig[::-1]))
        self.assertFalse(bench.verify_signature(uid[::-1], sig))

    def test_two_modes(self):
        for full in (False, True):
            self.port.writes = 0
            bench.backup(self.port, self.path, full)
            with self.assertRaises(FileExistsError):
                bench.backup(self.port, self.path, full)
            bench.change(self.port, self.path, self.path.read_bytes())
            self.assertEqual(self.port.image, example())
            self.assertEqual(self.port.writes, 8 if full else 6)
            self.assertFalse(self.pending.exists())
            self.path.unlink()

    def test_interrupted_response(self):
        self.port.drop = True
        with self.assertRaises(RuntimeError):
            bench.change(self.port, self.path, example())
        self.assertEqual(self.port.image, example())
        self.assertEqual(self.port.writes, 2)
        self.assertFalse(self.pending.exists())

    def test_recovery(self):
        base = example()
        value = bytes(range(16))
        self.pending.write_bytes(base + b"\3" + value)
        self.port.image = bench.changed(base, 3, value)
        with self.assertRaises(RuntimeError):
            bench.change(self.port, self.path, base)
        bench.change(self.port, self.path, base, True)
        self.assertEqual(self.port.image, base)
        self.assertFalse(self.pending.exists())

    def test_wrong_image_and_sdm(self):
        base = example()
        self.port.image = base[:-1] + b"\1"
        with self.assertRaises(RuntimeError):
            bench.change(self.port, self.path, base)
        self.pending.write_bytes(base + b"\3" + bytes(range(16)))
        with self.assertRaises(RuntimeError):
            bench.change(self.port, self.path, base, True)
        self.assertTrue(self.pending.exists())
        for index in (14, 36, 54):
            bad = bytearray(base)
            bad[index] ^= 0x40
            with self.assertRaises(RuntimeError):
                bench.check(bad)
        self.assertEqual(self.port.writes, 0)

    def test_write_opt_in(self):
        with patch.object(sys, "argv", ["tool", "COM8", "test", "backup"]), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                bench.main()


if __name__ == "__main__":
    unittest.main()
