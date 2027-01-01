"""Exercise the host-side guardrails without a reader or credentials."""
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import dna_bench as app


class Port:
    def __init__(self):
        self.uid = bytes.fromhex("E004011800000001")
        self.mode = "81"
        self.pending = []
        self.ops = []
        self.data = bytes(252)
        self.slot = "81"
        self.lock61 = False

    def reset_input_buffer(self):
        self.pending.clear()

    def write(self, command):
        op = chr(command[0])
        self.ops.append(op)
        if op == "i":
            block_count = 62 if self.mode == "C1" else 63
            self.pending = [
                "UID=" + self.uid.hex().upper(),
                "INFO=0F,00,00,64,4,01", "COUNTER=0,00",
                "STATUS=" + ("00"*61+"010000" if self.lock61 else "00"*64), "SIG=" + "00"*32,
                "DATA=" + self.data[:4*block_count].hex().upper(),
            ]
            for slot in range(3):
                self.pending.append(f"STATE={slot},{self.mode},{self.slot},03,62,30")
        else:
            if len(command) != 40 or command[1:9] != self.uid:
                raise ValueError("wire layout or UID mismatch")
            if op=="!":
                assert command[-4:-1]==bytes([0xA9,0x35,0xD1])
                if command[-1]==61:
                    self.lock61=True
            if op == "L":
                self.slot = "E7"
            if op == "E":
                self.mode = "C1"
            if op == "M":
                self.pending.append("SECURE=00000000")
            if op == "D":
                self.pending.append("public62=0 tag=0F")
        self.pending.append("DONE=1")

    def readline(self):
        return (self.pending.pop(0) + "\n").encode()


class TestBench(unittest.TestCase):
    def test_flow(self):
        device = Port()
        with tempfile.TemporaryDirectory() as folder, patch.object(app.time, "sleep"), \
                patch.object(app.serial, "Serial") as serial, redirect_stdout(io.StringIO()):
            serial.return_value.__enter__.return_value = device

            def run(action, *extra):
                with patch.object(sys, "argv", ["test", "mock", action, folder, *extra]):
                    app.main()

            run("backup")
            with self.assertRaises(FileExistsError):
                run("backup")
            with self.assertRaises(SystemExit):
                run("block4")
            with self.assertRaises(SystemExit):
                run("stage", "--write", "--commit-uid", "FFFF")
            self.assertEqual(set(device.ops), {"i"})
            for command in ("block4", "ndef", "system"):
                run(command, "--write")
            for command in ("stage", "activate", "tag", "mutual", "boundary", "protect"):
                run(command, "--write", "--commit-uid", device.uid.hex())
            run("protected", "--write")
            run("verify")
            self.assertIn("W", device.ops)
            for command in ("features", "quiet", "mask", "identity"):
                run(command)
            for command in ("multi", "eas", "counter"):
                run(command, "--write")
            for command in ("lock61", "lock-afi", "lock-eas", "lock-dsfid"):
                with self.assertRaises(SystemExit):
                    run(command, "--write")
                with self.assertRaises(SystemExit):
                    run(command, "--commit-uid", device.uid.hex())
            self.assertNotIn("!", device.ops)
            snap = Path(folder, "before.snapshot").read_bytes()
            run("lock61", "--write", "--commit-uid", device.uid.hex())
            self.assertEqual(snap, Path(folder, "before.snapshot").read_bytes())
            run("verify")
            with self.assertRaises(SystemExit):
                run("lock61", "--write", "--commit-uid", device.uid.hex())
            with self.assertRaises(SystemExit):
                run("block4", "--read-only", "--write")
            device.uid = bytes(8)
            with self.assertRaises(SystemExit):
                run("restore62", "--write")
            self.assertNotIn("X", device.ops)
            snapshot = Path(folder) / "before.snapshot"
            snapshot.write_bytes(snapshot.read_bytes()+b"!")
            with self.assertRaises(SystemExit):
                run("verify")


if __name__ == "__main__":
    unittest.main()
