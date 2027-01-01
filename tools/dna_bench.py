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


def request(port, op, uid=None, slot=0, key=None, data=bytes(4), identity=b""):
    require(len(identity)==(32 if op in ("j","k") else 0), "Invalid identity size")
    packet = op.encode("ascii")
    if op != 'i':
        if key is None:
            key = bytes(16)
        require(len(uid) == 8 and len(key) == 16 and len(data) == 4, "Invalid request")
        packet += uid + bytes([slot]) + key + secrets.token_bytes(10) + data
    port.reset_input_buffer()
    port.write(packet+identity)
    end = time.monotonic() + 110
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
        "restore", "restore62", "features", "multi", "eas", "quiet", "counter", "readonly",
        "mask", "identity", "writeonly", "counter-protection", "restore-counter",
        "lock61", "lock-afi", "lock-dsfid", "lock-eas", "personalize", "restore-identity", "lock-identity"])
    p.add_argument("directory", type=Path, help="private directory, outside the repository")
    p.add_argument("--slot", type=int, choices=[0, 1, 2], default=0)
    p.add_argument("--write", action="store_true", help="allow reversible test card changes")
    p.add_argument("--commit-uid", help="exact UID required for provisioning or protection")
    policy = p.add_mutually_exclusive_group()
    policy.add_argument("--read-only", action="store_true", help="stage or activate a read-only key")
    policy.add_argument("--write-only", action="store_true", help="stage or activate a write-only key")
    p.add_argument("--reader-slot", type=int, default=0, choices=[0,1,2],
                   help="independent read/write key for writeonly verification")
    p.add_argument("--cycles", type=int, default=1, help="block4 repetitions (1..1000)")
    a = p.parse_args()
    require(1 <= a.cycles <= 1000 and (a.action=="block4" or a.cycles==1), "Invalid cycle count")
    require(not (a.read_only or a.write_only) or a.action in ("stage", "activate"), "Unexpected key policy")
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
        require(live["UID"] == old["UID"] and (live["SIG"] == old["SIG"] or op=="restore-identity"),
                "Different UID or signature")
        uid = bytes.fromhex(old["UID"])
        image = bytes.fromhex(old["DATA"])
        public = bytes.fromhex(live["DATA"])
        slot = a.slot
        keyfile = root / (old["UID"] + "-slot" + str(slot) + ".key")
        if op not in ("verify", "tag", "mutual", "features", "quiet", "mask", "identity"):
            require(a.write, "Test card only. Pass --write to allow changes.")
        if op in ("stage", "activate", "boundary", "protect", "personalize", "restore-identity") or op.startswith("lock"):
            require(a.commit_uid and a.commit_uid.upper() == old["UID"],
                    "Possible permanent change. Pass --commit-uid with the exact test UID")
        # Preserve the original snapshot. Only accept the block-61 lock if
        # this exact baseline was used to request and confirm it.
        lockfile = root / "block61.lock"
        lock61 = old["STATUS"][:122] + "01" + old["STATUS"][124:]
        expected_status = old["STATUS"]
        if lockfile.exists():
            require(lockfile.read_bytes() == digest, "Mismatched lock record")
            expected_status = lock61
        if op not in ("restore", "restore62", "restore-counter"):
            require(public == image[:len(public)] and live["INFO"] == old["INFO"] and
                    live["COUNTER"] == old["COUNTER"] and live["STATUS"] == expected_status,
                    "Contents changed. Check the snapshot before continuing.")
        if op == "verify":
            print("Matched public bytes, system info, lock status, signature and counter")
            return
        if op in ("personalize", "restore-identity", "lock-identity"):
            verify_originality(old)
            sig = bytes.fromhex(old["SIG"])
            original_cid = root / "original-cid.bin"
            status = request(port, "R", uid)
            require(status["CFG8"]=="81000000" and status["sigOrder"]=="1",
                    "Identity configuration is locked or inconsistent")
            current = bytes.fromhex(status["CFG9"])[:2]
            if op=="restore-identity":
                cid = original_cid.read_bytes()
            else:
                cid = current
                if not original_cid.exists():
                    save(original_cid, cid)
                require(original_cid.read_bytes()==cid, "Unexpected CID")
            require(len(cid)==2 and cid[1]&0xC0==0xC0, "Invalid CID backup")

            def identity(action, number, signature):
                request(port, action, uid, data=number+bytes([0xC9,0x52]), identity=signature)
                observed = request(port, "R", uid)
                require(bytes.fromhex(observed["CFG9"])[:2]==number and observed["sigOrder"]=="1",
                        "Identity readback differs")
                return observed["CFG8"]

            if op=="lock-identity":
                require(identity("k", cid, sig).startswith("E7"), "Identity lock not verified")
            elif op=="personalize":
                from ecdsa import SECP128r1, SigningKey
                test = SigningKey.generate(curve=SECP128r1)
                sample = test.sign_digest(uid[::-1])
                try:
                    identity("j", bytes([cid[0]^0x52,cid[1]]), sample)
                    observed = snapshot(port)
                    require(observed["UID"]==old["UID"] and observed["SIG"]==sample.hex().upper(),
                            "Wrong personalization result")
                    test.verifying_key.verify_digest(bytes.fromhex(observed["SIG"]), uid[::-1])
                    print("Test CID and custom signature verified")
                finally:
                    # Restore only after checking the identity of the card again.
                    require(snapshot(port)["UID"]==old["UID"], "Different tag, restore cancelled")
                    identity("j", cid, sig)
            else:
                identity("j", cid, sig)
            restored = snapshot(port)
            require(restored==dict(live, SIG=old["SIG"]), "Check the identity backup")
            verify_originality(restored)
            print("Original identity verified")
            return
        if op.startswith("lock"):
            which = {"lock61":61, "lock-afi":1, "lock-eas":2, "lock-dsfid":4}[op]
            require(which!=61 or (len(public)>=248 and live["STATUS"][122:124]=="00"),
                    "Block 61 is unavailable")
            request(port, "!", uid, data=bytes([0xA9,0x35,0xD1,which]))
            expect = live.copy()
            if which==61:
                expect["STATUS"] = live["STATUS"][:122]+"01"+live["STATUS"][124:]
            require(snapshot(port)==expect, "Unexpected data after permanent lock")
            if which==61:
                save(lockfile, digest)
            print("Verified permanent lock", op)
            return
        if op in ("mask", "identity"):
            request(port, "G" if op=="mask" else "R", uid)
            return
        if op in ("features", "quiet", "eas", "multi"):
            request(port, {"features":"F", "quiet":"Q", "eas":"H", "multi":"J"}[op], uid)
            require(snapshot(port) == live, "Unexpected card changes")
            print("Card state verified")
            return
        if op in ("block4", "system", "ndef"):
            status = bytes.fromhex(live["STATUS"])
            if op == "ndef":
                require(not any(status[:61]), "Locked NDEF blocks")
            if op == "block4":
                require(not status[4], "Locked block 4")
            require(len(public)>=244, "Insufficient writable area")
            for cycle in range(a.cycles):
                request(port, {"block4":"B", "system":"A", "ndef":"N"}[op],
                        uid, slot, data=public[16:20])
                if a.cycles>1:
                    print(f"Cycle {cycle+1}/{a.cycles} restored")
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
            priv = 1 if a.read_only else (2 if a.write_only else 3)
            if op == "activate":
                require(int(live["slot"+str(slot)].split(',')[3], 16) == priv, "Staged privileges differ")
            request(port, "K" if op=="stage" else "L", uid, slot, key, bytes([priv,0,0,0]))
            return
        if op in ("restore-counter", "counter-protection"):
            value, prot = old["COUNTER"].split(",")
            value, prot = int(value), int(prot,16)
            require(value!=1 and prot in (0,1), "Cannot preset this counter state")
            if op == "counter-protection":
                request(port, "P", uid, slot, key, bytes([50,0,1,0]))
                require(snapshot(port)["COUNTER"]=="50,01", "Counter protection not set")
                request(port, "I", uid, slot, key)
                require(snapshot(port)["COUNTER"]=="51,01", "Increment failed")
            request(port, "P", uid, slot, key, value.to_bytes(2, "little")+bytes([prot,0]))
            require(snapshot(port)["COUNTER"]==old["COUNTER"], "Counter restore failed")
            print("Counter state verified")
            return
        if op == "counter":
            request(port, "C", uid, slot, key)
            require(snapshot(port) == live, "Counter changed. Inspect the card.")
            print("Counter restored")
            return
        if op == "tag":
            request(port, "T", uid, slot, key)
            return
        require(len(image)==252, "Use the original pre-protection snapshot for block 62")
        last = image[248:252]
        if op == "writeonly":
            rw = a.reader_slot
            require(rw!=slot and len(public)==248 and live["slot"+str(rw)].split(",")[3]=="03"
                    and live["slot"+str(slot)].split(",")[3]=="02", "Check slot permissions")
            reader = (root / (old["UID"] + "-slot" + str(rw) + ".key")).read_bytes()
            def check(expected):
                require(request(port, "M", uid, rw, reader)["SECURE"] == expected.hex().upper(),
                        "Readback failed. Check the backup and restore62.")
            check(last)
            request(port, "Z", uid, slot, key)
            sample = secrets.token_bytes(4)
            result = request(port, "V", uid, slot, key, sample)
            if result["slotWrite"]=="0 tag=0F":
                check(last)
                print("Tag rejected both read and write. Original block verified.")
                return
            check(sample)
            require(request(port, "V", uid, slot, key, last)["slotWrite"].startswith("1 "), "Run restore62")
            check(last)
            print("Write-only access verified using an independent reader credential")
            return
        if op == "readonly":
            require(len(public)==248 and live["slot"+str(slot)].split(",")[3]=="01",
                    "Need protected block 62 and a read-only key")
            request(port, "O", uid, slot, key, last)
            require(request(port, "M", uid, slot, key)["SECURE"] == last.hex().upper(),
                    "Protected block changed")
            print("Read only access confirmed")
            return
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
