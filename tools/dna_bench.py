"""USB test driver for DnaBench. Requires pyserial. Keep snapshots and keys private."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import time

import serial


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def save(filename, content):
    # Never overwrite a previous snapshot or credential.
    fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(content)
        out.flush()
        os.fsync(out.fileno())
    require(filename.read_bytes() == content, "File verification failed")


def request(port, op, uid=None, slot=0, key=None, data=bytes(4)):
    packet = op.encode("ascii")
    if op != 'i':
        if key is None:
            key = bytes(16)
        require(len(uid) == 8 and len(key) == 16 and len(data) == 4, "Invalid request")
        packet += uid + bytes([slot]) + key + secrets.token_bytes(10) + data
    port.reset_input_buffer()
    port.write(packet)
    end = time.monotonic() + 45
    result = {}
    while time.monotonic() < end:
        line = port.readline().decode("ascii", "replace").strip()
        if not line:
            continue
        field, _, value = line.partition("=")
        if field == 'STATE':
            result["slot"+value[0]] = value
        else:
            result[field] = value
        if field not in ('DATA', 'SECURE', 'SIG', 'STATUS', 'PUBLIC'):
            print(line, flush=True)
        if field == 'DONE':
            require(value == '1', "Operation failed. Keep the backup and check the card.")
            return result
    raise SystemExit("Reader timed out. Check the physical card before retrying.")


def snapshot(port):
    r = request(port, 'i')
    fields = ['UID', 'INFO', 'COUNTER', 'SIG', 'STATUS', 'DATA', 'slot0', 'slot1', 'slot2']
    require(all(f in r for f in fields), "Incomplete inspection")
    require(len(bytes.fromhex(r['SIG'])) == 32 and len(bytes.fromhex(r['STATUS'])) == 64,
            "Invalid signature/status length")
    _, mode, _, _, boundary, policy = r["slot0"].split(',')
    n = int(boundary) if mode == 'C1' and policy == '30' else 63
    require(0 < n <= 63 and len(bytes.fromhex(r['DATA'])) == 4*n, "Invalid data size")
    return {k: r[k] for k in fields}


def verify_originality(state):
    from ecdsa import SECP128r1, VerifyingKey, BadSignatureError
    # NXP ICODE public verification key (also in the Proxmark3 originality table).
    public = "048878A2A2D3EEC336B4F261A082BD71F9BE11C4E2E896648B32EFA59CEA6E59F0"
    verifier = VerifyingKey.from_string(bytes.fromhex(public), curve=SECP128r1)
    try:
        verifier.verify_digest(bytes.fromhex(state["SIG"]), bytes.fromhex(state["UID"])[::-1])
    except BadSignatureError:
        raise SystemExit("Signature does not match the NXP ICODE public key")
    print("NXP ICODE signature valid")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("port")
    p.add_argument("action", choices=[
        "inspect", "signature", "backup", "verify", "block4", "system", "ndef",
        "stage", "activate", "tag", "mutual", "boundary", "protect", "protected",
        "restore", "restore62"])
    p.add_argument("directory", type=Path, help="private directory, outside the repository")
    p.add_argument("--slot", type=int, choices=[0, 1, 2], default=0)
    p.add_argument("--write", action="store_true", help="allow reversible test card changes")
    p.add_argument("--commit-uid", help="exact UID required for provisioning or protection")
    a = p.parse_args()
    op = a.action
    root = a.directory
    root.mkdir(exist_ok=True, parents=True)
    backup = root / "before.snapshot"
    with serial.Serial(a.port, 115200, timeout=2, write_timeout=3) as port:
        time.sleep(1.5)
        live = snapshot(port)
        if op == "inspect":
            print("Public bytes", len(live["DATA"])//2)
            return
        if op == "signature":
            verify_originality(live)
            return
        if op == "backup":
            require(live == snapshot(port), "Card changed between reads")
            payload = json.dumps(live, sort_keys=True).encode("ascii")
            save(backup, hashlib.sha256(payload).hexdigest().encode()+b"\n"+payload)
            print("Saved and verified", backup)
            return
        digest, payload = backup.read_bytes().split(b'\n', 1)
        require(digest.decode() == hashlib.sha256(payload).hexdigest(), "Damaged backup")
        old = json.loads(payload)
        require(live["UID"] == old["UID"] and live["SIG"] == old["SIG"], "Different tag")
        uid = bytes.fromhex(old["UID"])
        image = bytes.fromhex(old["DATA"])
        public = bytes.fromhex(live["DATA"])
        slot = a.slot
        keyfile = root / (old["UID"] + "-slot" + str(slot) + ".key")
        if op not in ("verify", "tag", "mutual"):
            require(a.write, "Test card only. Pass --write to allow changes.")
        if op in ("stage", "activate", "boundary", "protect"):
            require(a.commit_uid and a.commit_uid.upper() == old["UID"],
                    "Possible permanent change. Pass --commit-uid with the exact test UID")
        if op not in ("restore", "restore62"):
            require(public == image[:len(public)] and live["INFO"] == old["INFO"] and
                    live["COUNTER"] == old["COUNTER"] and live["STATUS"] == old["STATUS"],
                    "Contents changed. Check the snapshot before continuing.")
        if op == "verify":
            print("Matched public bytes, system info, lock status, signature and counter")
            return
        if op in ("block4", "system", "ndef"):
            require(live["STATUS"] == '00'*64, "Locked blocks")
            require(len(public)>=244, "Insufficient writable area")
            request(port, {"block4":"B", "system":"A", "ndef":"N"}[op],
                    uid, slot, data=public[16:20])
            require(snapshot(port) == live, "Card not restored. Preserve your snapshot.")
            print("Restored and verified")
            return
        if op == "restore":
            require(len(public) <= len(image), "Snapshot does not cover this range")
            if live["INFO"] != old["INFO"]:
                args = old["INFO"].split(',')
                request(port, "Y", uid, data=bytes.fromhex(args[1]+args[2]+"0000"))
            for i in reversed(range(len(public)//4)):
                pos = slice(4*i, 4*i+4)
                if image[pos] != public[pos]:
                    request(port, "U", uid, i, data=image[pos])
            after = snapshot(port)
            require(after["DATA"] == old["DATA"][:len(public)*2] and
                    after["INFO"] == old["INFO"], "Restore verification failed")
            return
        if op == "stage" and not keyfile.exists():
            save(keyfile, secrets.token_bytes(16))
            print("Created test credential in", keyfile)
        key = keyfile.read_bytes()
        require(len(key) == 16, "The key file must contain exactly 16 raw bytes")
        if op in ("stage", "activate"):
            require(live["slot"+str(slot)].split(',')[2] == '81', "Slot is not inactive")
            request(port, "K" if op=="stage" else "L", uid, slot, key)
            return
        if op == "tag":
            request(port, "T", uid, slot, key)
            return
        require(len(image)==252, "Use the original pre-protection snapshot for block 62")
        last = image[248:252]
        if op in ("boundary", "protect"):
            require(len(public)==252 and live['STATUS']=='00'*64, "Need unlocked public data")
            require(request(port, "M", uid, slot, key)["SECURE"] == last.hex().upper(),
                    "Mutual authentication check failed")
            request(port, "S" if op=="boundary" else "E", uid, slot, key)
            return
        if op in ("protected", "restore62"):
            require(live['slot0'].split(',')[1]=='C1' and len(public)==248,
                    "Protection must be enabled at block 62")
            require(request(port, "D", uid)["public62"].startswith("0 "),
                    "Unexpected public read")
            request(port, "W" if op=="protected" else "X", uid, slot, key, last)
        secure = request(port, "M", uid, slot, key)
        require(bytes.fromhex(secure["SECURE"]) == last, "Block 62 differs from backup")
        if op in ("protected", "restore62"):
            require(request(port, "D", uid)["public62"].startswith("0 "),
                    "Access persisted after field off")
        print("Protected read verified")


if __name__ == "__main__":
    main()
