"""Exercise the Type B USB protocol without hardware."""
from contextlib import redirect_stdout, redirect_stderr
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import typeb_bench as client


class Device:
    def __init__(self):
        self.card = client.PREFIX + bytes(range(5)) + client.BLANK
        self.log = []
        self.interrupt = False

    def reset_input_buffer(self):
        self.lines = []

    def write(self, packet):
        self.log.append(packet)
        if packet == b"b":
            self.lines = ["TYPE=SRT512", "UID=" + self.card[:8].hex(),
                          "BLANK=%d" % (self.card[8:] == client.BLANK),
                          "IMAGE=" + self.card[8:].hex()]
        elif packet.startswith(b"TEST:"):
            assert len(packet) == 93 and packet[5:81] == self.card
            for i in range(3):
                sample = packet[81 + 4*i:85 + 4*i]
                word = sample.hex().upper()
                self.lines += ["TX=" + word, "RX=" + word]
                if self.interrupt:
                    self.card = self.card[:36] + sample + self.card[40:]
                    self.lines.append("DONE=0")
                    return
                self.lines.append("RESTORED=%d" % (i+1))
        else:
            assert packet.startswith(b"REST:") and len(packet) == 85
            assert packet[81:] == self.card[36:40]
            self.card = packet[5:81]
            self.lines.append("RESTORED=1")
        self.lines.append("DONE=1")

    def readline(self):
        return (self.lines.pop(0) + "\n").encode()


class Tests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "card.bin"
        self.pending = self.path.with_name("card.bin.pending")
        self.port = Device()
        output = redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)
        client.backup(self.port, self.path)

    def test_happy_path(self):
        client.change(self.port, self.path)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.port.card, self.path.read_bytes())

    def test_do_not_overwrite(self):
        with self.assertRaises(FileExistsError):
            client.backup(self.port, self.path)

    def test_changed_card(self):
        self.port.card = self.port.card[:3] + b"abcde" + client.BLANK
        with self.assertRaisesRegex(RuntimeError, "Wrong UID"):
            client.change(self.port, self.path)
        self.assertTrue(all(x == b"b" for x in self.port.log))

    def test_nonblank(self):
        self.path.write_bytes(self.port.card[:-1] + b"\x00")
        with self.assertRaisesRegex(RuntimeError, "factory-blank"):
            client.change(self.port, self.path)

    def interrupt(self):
        self.port.interrupt = True
        with self.assertRaisesRegex(RuntimeError, "failed"):
            client.change(self.port, self.path)
        self.assertTrue(self.pending.exists())

    def test_resume(self):
        self.interrupt()
        client.change(self.port, self.path, True)
        self.assertEqual(self.port.card, self.path.read_bytes())
        self.assertFalse(self.pending.exists())

    def test_unrelated_change(self):
        self.interrupt()
        self.port.card = self.port.card[:-1] + b"\x00"
        with self.assertRaisesRegex(RuntimeError, "unrelated"):
            client.change(self.port, self.path, True)
        self.assertTrue(self.pending.exists())
        self.assertFalse(any(x.startswith(b"REST:") for x in self.port.log))

    def test_opt_in(self):
        with patch.object(sys, "argv", ["client", "COM1", "test", str(self.path)]), \
                patch.object(client.serial, "Serial") as serial, redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                client.main()
            serial.assert_not_called()


if __name__ == "__main__":
    unittest.main()
