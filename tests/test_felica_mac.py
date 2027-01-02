"""Host MAC_A verification with a synthetic card. No physical tag or secret material."""
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import felica_lite_s_bench as b
from test_felica_lite_s_bench import image, flip


class MacTests(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(16))
        self.rc = bytes.fromhex("f1875a01f9b29e4c06a1cec4165585cf")
        self.base = image()
        self.base = self.base[:256] + bytes(range(16, 32)) + self.base[272:]
        self.reply = self.base[256:272] + bytes(16) + bytes.fromhex("7b57c2ff3352c54e") + bytes(8)
        self.calls = []
        self.fields = dict(MATCH="1", MAC_VECTORS="1", MAC_RESPONSES="1", CK_VERIFIED="0")
        self.now = self.base
        def command(port, packet):
            if packet in (b"v", b"z"):
                return {"DATA": self.now.hex()}
            self.assertEqual(packet[:5], b"FLSW:")
            self.assertEqual(packet[6:46], self.base[:8] + b.digest(self.base))
            self.assertEqual(packet[-8:], b.digest(packet[5:-8])[:8])
            self.assertEqual(packet[46], len(packet[47:-8]))
            self.calls.append((packet[5], packet[47:-8]))
            return self.fields

        mock = patch.object(b, "command", command)
        mock.start()
        self.addCleanup(mock.stop)
        output = redirect_stdout(io.StringIO())
        self.console = output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_diagnostic(self):
        b.mac_check(None, self.base)
        b.mac_check(None, self.base, True)
        self.assertEqual([op for op, rc in self.calls], [3, 4])
        self.assertEqual(len(set(rc[i:i+16] for op, rc in self.calls for i in (0, 16))), 4)
        self.assertIn("not performed", self.console.getvalue())
        self.fields["CK_VERIFIED"] = "1"
        with self.assertRaisesRegex(RuntimeError, "diagnostic"):
            b.mac_check(None, self.base)

    def test_diagnostic_requires_exact_image_and_fresh_randomness(self):
        with patch.object(b.secrets, "token_bytes", return_value=bytes(32)):
            with self.assertRaisesRegex(RuntimeError, "Repeated"):
                b.mac_check(None, self.base)
        self.now = flip(self.base, b.WCNT)
        with self.assertRaises(RuntimeError):
            b.mac_check(None, self.base)
        self.assertFalse(self.calls)

    def test_host_proof_and_packet(self):
        self.fields["PROOF"] = self.reply.hex()
        with patch.object(b.secrets, "token_bytes", return_value=self.rc):
            b.authenticate(None, self.base, self.key)
        self.assertEqual(self.calls, [(5, self.rc)])
        self.assertNotIn(self.reply.hex(), self.console.getvalue())
        self.assertNotIn(self.key.hex(), self.console.getvalue())

    def test_proof_rejection(self):
        verify = b.proof_verifier(self.key)
        verify(self.base, self.rc, self.reply)
        for i in (0, 15, 16, 31, 32, 39, 40, 47):
            with self.subTest(i=i), self.assertRaises(RuntimeError):
                verify(self.base, self.rc, flip(self.reply, i))
        with self.assertRaisesRegex(RuntimeError, "verification failed"):
            verify(self.base, flip(self.rc, 8), self.reply)
        with self.assertRaisesRegex(RuntimeError, "ID or CKV"):
            verify(flip(self.base, 320), self.rc, self.reply)
        with self.assertRaisesRegex(RuntimeError, "verification failed"):
            b.proof_verifier(flip(self.key, 9, 128))(self.base, self.rc, self.reply)
        with self.assertRaises(RuntimeError):
            verify(self.base, self.rc, self.reply[:-1])

    def test_key_handling(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "test.key"
            for raw in (self.key, self.key.hex().encode() + b"\r\n"):
                p.write_bytes(raw)
                self.assertEqual(b.load_ck(p), self.key)
            p.write_bytes(b"not a CK")
            with self.assertRaises(RuntimeError):
                b.load_ck(p)
        for argv in (["auth", "backup"], ["mac", "backup", "--key-file", "x"],
                     ["auth", "backup", "--key-file", "x", "--write"]):
            with patch.object(sys, "argv", ["tool", "COM8"] + argv), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as exit_code:
                b.main()
            self.assertEqual(exit_code.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
