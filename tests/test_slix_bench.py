"""Synthetic SLIX card images and interruption tests. No physical port is opened."""
from contextlib import redirect_stdout, redirect_stderr
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import slix_bench as b


class SlixTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "tag.snapshot"
        self.pending = Path(temp.name) / "tag.snapshot.pending"
        out = redirect_stdout(io.StringIO())
        out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)
        self.base = bytes.fromhex("e0040110010203040f010000") + bytes(28) + bytes.fromhex(
            "e1400e010303d00000fe") + bytes(103)
        self.now = self.base
        self.writes = []
        mock = patch.object(b, "command", self.command)
        mock.start()
        self.addCleanup(mock.stop)

    def command(self, port, request):
        if request in (b"b", b"v"):
            return {"DATA": self.now.hex(), "READ_MATCH": "1"}
        if request == b"d":
            return dict(INVENTORY_READ="1", RANDOM="1", UID_MASK="1", AFI_FILTER="1",
                        SELECT_RESET_QUIET="1", BOUNDS="1")
        self.assertEqual(request[:5], b"SLIX:")
        body = request[5:-8]
        self.assertEqual(request[-8:], b.digest(body)[:8])
        self.assertEqual(body[1:41], self.now[:8]+b.digest(self.now))
        self.assertEqual(body[41], len(body)-42)
        act, value = body[0], body[42:]
        self.writes.append(act)
        if act == 2:
            self.assertEqual(value, self.base[40:152])
            self.now = b.patch(self.now, 40, value)
        else:
            self.now = b.target(self.now, act, value)
        return {"MATCH": "1", "NDEF": str(len(value))}

    def test_bench_and_backup(self):
        b.backup(None, self.path)
        with self.assertRaises(FileExistsError):
            b.backup(None, self.path)
        b.diagnostics(None, self.base)
        b.test(None, self.pending, self.base)
        self.assertEqual(self.now, self.base)
        self.assertEqual(set(self.writes), set(range(7)))
        self.assertFalse(self.pending.exists())

    def test_layouts(self):
        for mlen, size in [(13, 102), (14, 106)]:
            a = b.patch(self.base, 42, bytes([mlen]))
            self.assertEqual(b.ndef(a), (3, size))
            full = b.target(a, 1, bytes(range(size)))
            self.assertEqual(b.ndef(full), (size, size))
            self.assertEqual(full[46+size:], a[46+size:])
            with self.assertRaises(RuntimeError):
                b.target(a, 1, bytes(size+1))
        self.assertEqual(b.ndef(b.target(self.base, 3, b"")), (0, 102))
        self.base = self.now = self.base[:40] + bytes(113)
        b.test(None, self.pending, self.base)
        self.assertEqual(self.now, self.base)

    def test_guards(self):
        for i, x in [(3, 0), (3, 8), (3, 24), (8, 3), (39, 1), (41, 67),
                     (42, 15), (45, 107), (49, 7), (152, 2)]:
            with self.subTest(i=i, x=x), self.assertRaises(RuntimeError):
                list(b.plan(b.patch(self.base, i, bytes([x]))))
        with self.assertRaises(RuntimeError):
            b.validate(self.base[:-1])
        self.now = b.patch(self.base, 7, b"X")
        with self.assertRaises(RuntimeError):
            b.test(None, self.pending, self.base)
        self.assertFalse(self.writes)

    def test_every_interrupted_write_and_restore(self):
        for _, steps in b.plan(self.base):
            before = self.base
            states = set()
            for act, value in steps:
                goal = b.target(before, act, value)
                forward = list(b.stages(before, goal, act))
                self.assertEqual(forward[-1], goal)
                for partial in forward:
                    recovered = list(b.stages(partial, self.base, steps[0][0]))
                    self.assertEqual(recovered[-1], self.base)
                    states.update(recovered)
                before = goal
            for state in states:
                self.now = state
                self.pending.write_bytes(b.journal(self.base, steps))
                b.restore(None, self.pending, self.base)
                self.assertEqual(self.now, self.base)
                self.assertFalse(self.pending.exists())

    def test_journal_and_unrelated_changes(self):
        entry = b.journal(self.base, [(0, b"1234")])
        self.pending.write_bytes(entry)
        for pos in (7, 10, 25, 52, 152):
            self.now = b.patch(self.base, pos, bytes([self.base[pos] ^ 1]))
            with self.assertRaisesRegex(RuntimeError, "Unknown intermediate"):
                b.restore(None, self.pending, self.base)
        with self.assertRaises(RuntimeError):
            b.decode(self.base, entry[:-1])
        self.assertFalse(self.writes)
        self.assertTrue(self.pending.exists())

    def test_write_flag(self):
        for act in ("test", "restore"):
            with patch.object(sys, "argv", ["bench", "COM8", act, "tag"]), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as error:
                b.main()
            self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
