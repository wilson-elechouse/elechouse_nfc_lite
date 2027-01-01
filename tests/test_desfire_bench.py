"""Exercise the DESFire USB client without any physical card."""
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import io
import sys
import unittest
from unittest.mock import patch

from Crypto.Cipher import DES
from Crypto.Util.strxor import strxor

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import desfire_bench as app


class Device:
    uid = bytes(range(7))
    card_nonce = bytes(range(8))
    cipher = DES.new(bytes(8), DES.MODE_ECB)

    def __init__(self):
        self.commands = []
        self.memory = 1024
        self.checksums = ["AAAA", "AAAA"]
        self.cleanup_failed = False

    def reset_input_buffer(self):
        self.lines = []

    def write(self, data):
        self.commands.append(data)
        if data == b"h":
            self.lines += ["UID=" + self.uid.hex(), "DESFire=1 8K=1",
                           "FREE=" + str(self.memory), "APPS=123456", "FILE=01",
                           "CRC32=" + self.checksums.pop(0), "DONE=1"]
        elif data == b"TEST:" + self.uid:
            self.lines += ["TX=01", "RX=01", "TX=02", "RX=02", "TX=03", "RX=03",
                           "VERIFIED=1", "CHALLENGE=" + self.cipher.encrypt(self.card_nonce).hex()]
        else:
            assert len(data) == 24
            reader_nonce = self.cipher.encrypt(data[:8])
            card_rotated = strxor(self.cipher.encrypt(data[8:16]), data[:8])
            assert card_rotated == self.card_nonce[1:] + self.card_nonce[:1]
            assert self.cipher.decrypt(data[16:]) == reader_nonce[1:] + reader_nonce[:1]
            self.lines += (["CLEANUP_REQUIRED=1", "DONE=0"] if self.cleanup_failed
                           else ["DIRECTORY_OK=1", "DONE=1"])

    def readline(self):
        return (self.lines.pop(0) + "\n").encode()


class BenchTests(unittest.TestCase):
    def setUp(self):
        self.port = Device()
        self.proof = app.proof_function()
        self.out = io.StringIO()

    def run_test(self, uid=Device.uid):
        with redirect_stdout(self.out):
            app.write_test(self.port, uid, self.proof)

    def test_round_trip(self):
        self.run_test()
        self.assertIn("PASS", self.out.getvalue())
        self.assertNotIn("CHALLENGE", self.out.getvalue())

    def test_wrong_card(self):
        with self.assertRaisesRegex(RuntimeError, "UID"):
            self.run_test(bytes(7))
        self.assertEqual(self.port.commands, [b"h"])

    def test_full_card(self):
        self.port.memory = 64
        with self.assertRaisesRegex(RuntimeError, "free bytes"):
            self.run_test()
        self.assertEqual(self.port.commands, [b"h"])

    def test_changed_data(self):
        self.port.checksums[1] = "BBBB"
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            self.run_test()

    def test_cleanup_failure(self):
        self.port.cleanup_failed = True
        with self.assertRaisesRegex(RuntimeError, "cleanup"):
            self.run_test()
        self.assertEqual(len(self.port.commands), 3)

    def test_requires_opt_in(self):
        with patch.object(sys, "argv", ["client", "COM1", "test", "--uid", Device.uid.hex()]), \
                patch.object(app.serial, "Serial") as serial, redirect_stderr(self.out):
            with self.assertRaises(SystemExit):
                app.main()
            serial.assert_not_called()


if __name__ == "__main__":
    unittest.main()
