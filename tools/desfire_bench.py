#!/usr/bin/env python3
"""USB client for the ESP32-S3 DesfireBench example. One command per invocation."""
import argparse
import hmac
import secrets
import sys
import time

import serial


def proof_function():
    """Only for a newly created bench application with its initial DES key."""
    try:
        from Crypto.Cipher import DES
        from Crypto.Util.strxor import strxor
    except ImportError as exc:
        raise RuntimeError("Install pycryptodome before starting a write test") from exc
    cipher = DES.new(bytes(8), DES.MODE_ECB)

    def proof(challenge):
        if len(challenge) != 8:
            raise ValueError("Bad challenge length")
        nonce = secrets.token_bytes(8)
        card = cipher.decrypt(challenge)
        first = cipher.decrypt(nonce)
        second = cipher.decrypt(strxor(card[1:] + card[:1], first))
        expected = cipher.encrypt(nonce[1:] + nonce[:1])
        return first + second + expected

    return proof


def run(port, command, proof=None, timeout=150):
    port.reset_input_buffer()
    port.write(command)
    deadline = time.monotonic() + timeout
    lines = []
    while time.monotonic() < deadline:
        raw = port.readline()
        if not raw:
            continue
        line = raw.decode("ascii", errors="replace").strip()
        if line.startswith("CHALLENGE="):
            if proof is None:
                raise RuntimeError("Unexpected authentication request")
            port.write(proof(bytes.fromhex(line.partition("=")[2])))
            proof = None
            continue
        print(line, flush=True)
        lines.append(line)
        if line.startswith("DONE="):
            return lines
    raise RuntimeError("No final status. Inspect the card before retrying.")


def field(lines, name):
    values = [s[len(name) + 1:] for s in lines if s.startswith(name + "=")]
    if len(values) != 1:
        raise RuntimeError("Missing or repeated field " + name)
    return values[0]


def snapshot(lines):
    fields = ("UID=", "HW=", "SW=", "PICC=", "KEY_VERSION=", "APPS=",
              "APP=", "FILES=", "FILE=", "SIZE=", "CRC32=", "TYPE4=")
    return [line for line in lines if line.startswith(fields)]


def check(lines):
    if not lines or lines[-1] != "DONE=1":
        raise RuntimeError("Bench command failed")


def write_test(port, uid, proof):
    before = run(port, b"h")
    check(before)
    if not hmac.compare_digest(bytes.fromhex(field(before, "UID")), uid):
        raise RuntimeError("Wrong UID")
    if "DESFire=1 8K=1" not in before or int(field(before, "FREE")) < 256:
        raise RuntimeError("Test requires a DESFire 8K with at least 256 free bytes")
    result = run(port, b"TEST:" + uid, proof)
    if "CLEANUP_REQUIRED=1" in result:
        raise RuntimeError("Keep the board powered. Run cleanup with the same UID and --write.")
    after = run(port, b"h")
    check(after)
    if snapshot(before) != snapshot(after):
        raise RuntimeError("Directory, card identity, file metadata or checksum changed")
    if field(before, "FREE") != field(after, "FREE"):
        print("WARNING: free memory changed after the test", file=sys.stderr)
    check(result)
    tx = [s[3:] for s in result if s.startswith("TX=")]
    rx = [s[3:] for s in result if s.startswith("RX=")]
    if len(tx) != 3 or tx != rx or "VERIFIED=1" not in result or "DIRECTORY_OK=1" not in result:
        raise RuntimeError("Test or cleanup verification incomplete")
    print("PASS: three comparisons, reselect, cleanup and original file checks")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port")
    parser.add_argument("action", choices=("probe", "inspect", "checksum", "test", "cleanup"))
    parser.add_argument("--uid", help="Seven-byte UID as 14 hex digits")
    parser.add_argument("--write", action="store_true", help="Allow the disposable application test or cleanup")
    args = parser.parse_args()
    writing = args.action in ("test", "cleanup")
    if writing != args.write or writing != bool(args.uid):
        parser.error("Only test and cleanup accept and require both --uid and --write")
    if writing:
        uid = bytes.fromhex(args.uid)
        if len(uid) != 7:
            parser.error("Expected seven UID bytes")
        proof = proof_function()
    with serial.Serial(port=None, baudrate=115200, timeout=1, write_timeout=3) as port:
        port.dtr = True
        port.rts = False
        port.port = args.port
        port.open()
        if args.action == "test":
            write_test(port, uid, proof)
        elif args.action == "cleanup":
            check(run(port, b"CLR!:" + uid, proof))
            check(run(port, b"i"))
        else:
            check(run(port, {"probe": b"p", "inspect": b"i", "checksum": b"h"}[args.action]))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError) as error:
        sys.exit(str(error))
