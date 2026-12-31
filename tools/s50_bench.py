"""Serial driver for examples/S50Bench. Requires pyserial. Keep snapshots private."""
import argparse
import os
from pathlib import Path
import time
import serial


def command(port, op, payload=b""):
    port.reset_input_buffer()
    port.write(op.encode("ascii") + payload)
    end = time.monotonic() + 90
    snapshot = None
    while time.monotonic() < end:
        line = port.readline().decode("ascii", "replace").strip()
        if not line:
            continue
        if line.startswith("SNAP="):
            snapshot = bytes.fromhex(line[5:])
            continue
        print(line, flush=True)
        if line == "DONE=1":
            return snapshot
        if line.startswith("DONE="):
            raise SystemExit("Test failed. Keep the card in place and check the log.")
    raise SystemExit("Timeout. Check the board and the card before attempting recovery.")


def check(data):
    if not data or len(data) != 120 or data[0] not in (4, 7):
        raise SystemExit("Invalid snapshot")
    print("S50 UID", data[1:1+data[0]].hex().upper())
    return data


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("port")
    p.add_argument("action", choices=["inspect", "power", "backup", "verify", "block4", "ndef", "restore"])
    p.add_argument("file", nargs="?", type=Path)
    p.add_argument("--write", action="store_true", help="Allow changes to this test card")
    args = p.parse_args()
    if args.action not in ("inspect", "power") and not args.file:
        p.error("Supply a private snapshot path outside the repository")
    if args.action in ("block4", "ndef", "restore") and not args.write:
        p.error("Test card only. Pass --write to allow card changes")
    with serial.Serial(args.port, 115200, timeout=0.5, write_timeout=3) as port:
        time.sleep(2)
        if args.action in ("inspect", "power"):
            command(port, "i" if args.action == "inspect" else "p")
            return
        if args.action == "backup":
            original = check(command(port, "b"))
            if original != command(port, "b"):
                raise SystemExit("Snapshots differ")
            with args.file.open("xb") as out:
                out.write(original)
                out.flush()
                os.fsync(out.fileno())
            if args.file.read_bytes() != original:
                raise SystemExit("File verification failed")
            print("Two matching reads. Saved", args.file)
            return
        original = check(args.file.read_bytes())
        if args.action != "verify":
            command(port, {"block4": "t", "ndef": "n", "restore": "r"}[args.action], original)
        if command(port, "b") != original:
            raise SystemExit("Verification failed. Preserve the original snapshot.")
        print("Verified UID and blocks 1 through 7")


if __name__ == "__main__":
    main()
