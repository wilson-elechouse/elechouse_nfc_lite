# ICODE DNA (SL2S6002) and ISO 15693

[DnaBench](examples/DnaBench/DnaBench.ino) is a command-driven test sketch for the ESP32-S3 SuperMini and SL2823 in UART mode. Use one tag at a time. The sketch waits for a command on startup.

## Wiring and first check

Use the [connector pin table](README.md#quick-start-over-uart). A U2 connector and an earlier H8 header have different pin numbers. Wire by signal name and use 3.3 V power and logic.

| NFC Lite | ESP32-S3 | Function |
| --- | --- | --- |
| 3V3 and GND | 3V3 and GND | Supply and common ground |
| RX | GPIO10, TX1 | Host transmits. Idle high. |
| TX | GPIO13, RX1 | Host receives. |
| NRSTPD / RST | GPIO5 | Open-drain reset. R6 pulls the line high on release. |
| IRQ | GPIO4 | Active-low input to the ESP32. Never drive this pin. |

If RST or IRQ is absent, set the corresponding `RST_PIN` or `IRQ_PIN` to `-1` and recompile. Four-wire setups omit both and cannot reset the module in hardware. The minimal sketch below needs only four wires.

Open the USB serial monitor at 115200 baud. Serial1 uses 9600 baud, 8N1.

- Send lowercase `p` to check only the UART link. Expect `UART=1 version=82/82 page=00 speed=EB` followed by `DONE=1`. This command leaves the LED unchanged.
- Send lowercase `i` for a read-only tag inspection. With IRQ connected, `IRQ=1/0/1` shows the levels before inventory, after completion and after disabling the interrupt. The GPIO48 LED turns green on a successful card operation and off on failure.

## Minimal read-only sketch

```cpp
#include <NfcLiteDna.h>
NfcLiteUART uart(Serial1);
NfcLite nfc(uart);
void setup() {
  Serial.begin(115200);
  Serial1.begin(9600, SERIAL_8N1, 13, 10);
  if (!nfc.begin()) {
    Serial.println(nfc.errorName());
    while (true) delay(1000);
  }
}
void loop() {
  NfcLite::TagV tag;
  if (nfc.iso15693_Inventory(tag) && tag.isIcodeDna()) {
    NfcLiteDna dna(nfc, tag);
    NfcLite::VSystemInfo info;
    uint8_t data[16];
    if (dna.identify(info) && dna.read(0, 4, data, sizeof(data))) {
      NfcLite::PrintHex(Serial, tag.uid, 8);
      Serial.println();
      NfcLite::PrintHexChar(Serial, data, sizeof(data));
      Serial.println();
    } else {
      Serial.print(nfc.errorName());
      Serial.print(" ISO error 0x");
      Serial.println(nfc.lastTagError(), HEX);
    }
  }
  nfc.inRelease();
  delay(500);
}
```

## API and limits

- [NfcLite.h](src/NfcLite.h) provides single-slot inventory, UID masks, AFI filtering, system information, selection, quiet mode, Reset to Ready, single-block reads and writes, readback verification, batched reads, lock status and AFI/DSFID writes. Supply UIDs with E0 first. Pass actual block counts. The driver encodes N−1 and limits each batch to 48 data bytes. Standard block commands use 8-bit block numbers and Option=0. Stay Quiet expects silence. Silence alone cannot prove the tag is still present.
- [NfcLiteDna.h](src/NfcLiteDna.h) checks the UID type bits. `identify` also checks system information and capacity. The object copies the UID and uses addressed commands for ordinary access. Blocks 0–62 hold 252 user bytes. Block 63 holds the counter. Normal write methods exclude it. Permanent locks and authenticated permissions are independent.
- `writeBlocks` checks the block locks and low/high area permissions before writing and verifying each block. The `completed` output counts verified blocks. A batch can partially complete. If a write fails, inspect the current block before continuing.
- `readCounter`, `incrementCounter` and `presetCounter` access block 63. Presetting requires a valid mutual authentication session. A value of 1 means increment and cannot be preset. Increment stops at 0xFFFF. The driver never retries a counter write after a missing acknowledgment.
- `formatNdef(writableBlocks)` supports a four-byte Type 5 capability container (CC) followed by one short NDEF TLV starting at block 1. Capacity is rounded down to a multiple of eight bytes, excluding the CC and counter. Passing 61 or 62 gives a 240-byte data area and a maximum message length of 238 bytes. Supported data includes raw messages, one short UTF-8 text record, a URI or an empty message. Writes zero the length first and commit the final length last. Power loss can still cause data loss.
- `inspect` reports slot state, permissions and the start of the high area. `authenticateTag` performs AES-128 tag authentication and switches the field off. After `beginMutual`, use the same object for `protectedRead` and `protectedWrite`. Call `endSession` on completion or error, then inventory again. AES uses mbedTLS on ESP32. Supply a fresh, cryptographically random 10-byte challenge every time. A standalone busy response returns a timeout without replaying the authentication frame.
- `readSignature` returns a 32-byte signature. The host verifies it against the UID with the NXP ICODE public key. A custom signature requires its own public key. Signature verification establishes the UID/signature match. Use dynamic authentication to verify possession of an AES key.

The library does not implement 16-slot enumeration, extended block numbers, writes needing a separate EOF, authentication-limit configuration, privacy mode, destruction, transport-key changes or EAS/AFI authentication policy setup. Password commands from other ICODE families are not interchangeable with DNA commands.

For UID layout, memory and delivery settings, see pages 5–7 of the [NXP ICODE DNA short data sheet](https://www.nxp.com/docs/en/data-sheet/SL2S6002_SDS.pdf). [AN11809](https://www.nxp.com/docs/en/application-note/AN11809.pdf) compares ICODE families. The [SLIX2 data sheet](https://www.nxp.com/docs/en/data-sheet/SL2S2602.pdf) describes several shared frame formats. The results below are from an ICODE DNA tag.

## Build, inspect and back up

Follow [the ESP32-S3 build instructions](TESTING.md#esp32-s3-supermini) with `$sketch = 'examples/DnaBench'`. Use the build and upload commands only. Close other serial monitors before running the commands below from the repository root. The Python tool suppresses key material and user data in normal output.

```powershell
python -m pip install pyserial ecdsa
$port = "COM8"
$private = Join-Path $HOME "dna-test-card"
python tools/dna_bench.py $port inspect $private
python tools/dna_bench.py $port signature $private
python tools/dna_bench.py $port backup $private
python tools/dna_bench.py $port verify $private
```

Use a separate private directory for each tag. The snapshot contains the UID, readable user bytes, lock status, system information, signature, counter and slot states. The tool compares two complete inspections, adds a SHA-256 checksum, reads the saved file back and refuses to overwrite an existing snapshot. Key files are stored separately.

### Reversible write tests

**Use only a tag you can overwrite.** Run one command at a time and check its result before continuing. These tests temporarily modify block 4, AFI/DSFID or Type 5 NDEF data, restore the original values on completion and check a fresh snapshot. After an interruption, check the saved backup first. The `restore` action recovers publicly readable user blocks and system bytes. It cannot undo provisioning, change permissions back or remove permanent locks.

```powershell
python tools/dna_bench.py $port block4 $private --write --cycles 5
python tools/dna_bench.py $port system $private --write
python tools/dna_bench.py $port ndef $private --write
```

`block4` defaults to one round. Use `--cycles` for 1–1000 rounds. Each round writes new random data, reads it back and restores the original block. The test stops on failure and checks a fresh snapshot after the last successful round.

### Optional AES provisioning

**Activation permanently locks the key and its permissions. Enabling protection changes high-area access.** Start with a blank test tag and a complete backup. Restrict access to the private directory and make a second copy of each key before activation. Test keys travel in clear text over USB and the board UART. Use these examples only in a controlled environment with test keys.

Skip `stage` and `activate` for an existing credential. Store its known, raw 16-byte key under the uppercase UID followed by `-slot0.key` in the private directory. For the other user slots, pass `--slot 1` or `--slot 2` and use the corresponding filename.

| Action | Effect |
| --- | --- |
| `stage` | Generate and save a 16-byte random test key or reuse the saved key. Program and read back the inactive slot and permissions. The default grants read and write. |
| `activate` | Recheck the inactive header, permissions and full key, then permanently activate the slot. |
| `tag` / `mutual` | Perform tag or mutual authentication. The latter also checks block 62 against the original snapshot. |
| `boundary` / `protect` | Set the high-area boundary to block 62, then verify mutual authentication before enabling read/write protection. |
| `protected` | Confirm unauthenticated reads fail. Authenticate, temporarily write block 62 and restore it. Reauthenticate to verify the original data. After field-off, check that unauthenticated reads fail again. |
| `restore62` | Use the original backup and a known read/write key to recover block 62 after an interruption. |

```powershell
$uid = Read-Host "Enter test UID from inspect"
python tools/dna_bench.py $port stage $private --write --commit-uid $uid
# Back up the private key file before the irreversible step.
python tools/dna_bench.py $port activate $private --write --commit-uid $uid
python tools/dna_bench.py $port tag $private
python tools/dna_bench.py $port mutual $private
python tools/dna_bench.py $port boundary $private --write --commit-uid $uid
python tools/dna_bench.py $port protect $private --write --commit-uid $uid
python tools/dna_bench.py $port protected $private --write
python tools/dna_bench.py $port verify $private
```

### Extended tests

`features` reads the NXP boundary, permissions, lock bits and 32-bit feature flags. It compares a 12-block Inventory Read with ordinary reads. `mask` checks a 13-bit match, a one-bit mismatch and all 64 UID bits. `quiet` tests persistent quiet across a short field interruption and checks the UID after wake-up. `identity` reads configuration blocks 0–9 and compares both ways of reading the signature.

```powershell
foreach ($op in 'features','mask','quiet','identity') {
  python tools/dna_bench.py $port $op $private
  if ($LASTEXITCODE -ne 0) { break }
}
```

The following actions require the original backup and `--write`. For example, run `python tools/dna_bench.py $port multi $private --write`.

| Action | Test and recovery |
| --- | --- |
| `multi` | Write random data to blocks 3–6, verify each block, read the range and restore and verify the original bytes. |
| `eas` | Enable the alarm, read its 32-byte sequence and ID, change and restore the ID, turn the alarm off, check the tag still responds and restore the original switch state. The initial switch state and ID are kept only for the duration of this command. |
| `counter` | With a suitable key, preset 40, increment to 41 and restore. The test rejects an initial value of 1 or an already protected counter. |
| `counter-protection` | Preset 50 with protection 1, reauthenticate, increment to 51 and restore the saved counter and protection. This checks authenticated operation with protection enabled. It does not test a direct unauthenticated increment. |
| `restore-counter` | Authenticate and restore the saved value and protection. The value 1 cannot be preset. |

### Compare slot permissions

Complete slot 0 provisioning first. Use unused slots for the following optional tests. Each `activate` **permanently locks that key and its permissions**. Copy the new key file out of `$private` before activating each slot.

```powershell
python tools/dna_bench.py $port stage $private --write --commit-uid $uid --slot 1 --read-only
python tools/dna_bench.py $port activate $private --write --commit-uid $uid --slot 1 --read-only
python tools/dna_bench.py $port readonly $private --write --slot 1
python tools/dna_bench.py $port stage $private --write --commit-uid $uid --slot 2 --write-only
python tools/dna_bench.py $port activate $private --write --commit-uid $uid --slot 2 --write-only
python tools/dna_bench.py $port writeonly $private --write --slot 2 --reader-slot 0
```

`--write-only` selects permission bit 0x02. The tool checks that reads fail, attempts a write, then uses an independent read/write slot to check the result. If the card rejects the write, the tool reports the rejection and confirms the original block is unchanged. If the write succeeds, it verifies the new value, restores the original and checks it again. After interruption, use `restore62` with slot 0. `protectedWriteOnly` checks the write acknowledgment alone. Prefer `protectedWrite` when the key permits readback.

### Identity and permanent locks

`personalize` requires an unlocked identity area and a valid original NXP signature. It backs up the customer ID (CID), generates a disposable signing key, writes a temporary CID and signature, reads and verifies them, then restores and verifies the NXP identity. After an interruption use `restore-identity` with the same original snapshot and `original-cid.bin`. Both actions require `--write --commit-uid $uid`.

**The following actions are irreversible.** Finish all reversible tests first. Choose each action separately using `python tools/dna_bench.py $port ACTION $private --write --commit-uid $uid`. Once locked, the corresponding fields cannot be used for further write tests.

| Action | Effect |
| --- | --- |
| `lock61` | Lock block 61, read its security status and confirm a same-value write is rejected. The host records the lock in `block61.lock` bound to the original snapshot digest. The original snapshot is preserved. |
| `lock-afi` / `lock-dsfid` | Lock the current AFI or DSFID and verify that another write fails. |
| `lock-eas` | Disable EAS, confirm the alarm is silent, lock it and verify that writes fail. |
| `lock-identity` | Check the NXP signature, CID and configuration copy, then lock the signature and CID. |

`verify` checks public data, system bytes, signature, counter and user block locks. Use `features` for AFI, EAS and DSFID lock bits, `identity` for the identity lock, and `mutual` for protected block 62. Snapshots contain no keys and cannot reverse a permanent lock.

### Offline tests

The [native register model](tests/native/test.cpp) covers batched reads, boundaries, counter guards, NDEF and permissions. Upload [DnaVectors](tests/DnaVectors/DnaVectors.ino) separately to check mbedTLS calculations and mismatch rejection without a reader or tag. Reproduce the synthetic vectors with `python tools/dna_vectors.py` and pycryptodome. Upload DnaBench again for real tags.

## Hardware test results

An initial four-wire UART probe checked Inventory, Get System Information, single and batched reads and lock status. Two complete reads of the 64 × 4-byte memory matched. With RST and IRQ connected, DnaBench also passed inspection, NXP signature verification, a double-read backup and comparison against all 252 original user bytes. DnaBench and DnaVectors compiled with Arduino ESP32 core 3.3.8. DnaVectors passed three consecutive runs on the ESP32-S3.

| Function | Version 0.3.0 on one ICODE DNA tag |
| --- | --- |
| Inventory and reads | Single slot, AFI, 13- and 64-bit UID masks, wrong mask, Inventory Read with UID, Select, Reset to Ready, quiet and persistent quiet recovery passed. |
| Public writes | Block 4 random data, blocks 3–6, AFI and DSFID writes and recovery passed. |
| Type 5 | Format, empty message, Chinese UTF-8 text, URI, 238-byte readback, rejection at 239 bytes and recovery passed, including after locking block 61. |
| AES | Activated all three user slots. Tag and mutual authentication passed. TAM1, MAM1 and MAM2 response headers were `06 A7`, `04 A7` and `00 A7`. Earlier code expected 00 for every first byte and rejected valid frames. |
| Block 62 | Boundary 62, policy 0x30. Public reads failed. Slot 0 (03) read, wrote and restored the block. Field-off revoked access. Slot 1 (01) read successfully and could not write. Slot 2 (02) received error 0F for both reads and writes. Slot 0 confirmed the original data. |
| Counter | Slots 0 and 2 each preset 40, incremented to 41 and restored 0. Slot 0 also tested 50 to 51 with protection 01 and restored 0 with protection 00. |
| EAS | Alarm, ID change and recovery, disable and silence checks passed. |
| Identity | Configuration bytes matched READ_SIGNATURE. A temporary CID and signature were verified. The original CID 0xC000 and NXP signature were restored and locked. The header read E7 and NXP verification passed again. |
| Permanent locks | Block 61 status read 01. Locking AFI, DSFID and disabled EAS changed the NXP lock byte from 01 to 05 to 07. Subsequent writes were rejected. |

## UART recovery after flashing

On the original EVT3 sample without R14, the reader could stop responding at 9600 baud after the ESP32-S3 entered and left ROM download mode. Running `esptool --chip esp32s3 --port COM8 --no-stub read-mac` was sufficient to reproduce this without writing flash, initializing RF or accessing a tag.

| Condition | Observation |
| --- | --- |
| `ESP.restart()` only | 10 of 10 passed. |
| Return from download mode without automatic reader reset | All six repeat trials lost communication. Resetting only the reader restored all six. |
| Release GPIO10 for 1.5 s without an internal pull-up | 8,860–55,823 falling edges per trial. Six of ten trials lost communication. |
| Repeat with the internal pull-up | Zero falling edges. All ten passed. |
| Reset the reader on DnaBench startup | Six consecutive `p` checks passed after download mode. |

The results suggest that noise on floating RX can disrupt the reader. The exact bytes seen during download mode were not captured. The revised EVT3 assembly specifies a 10 kΩ pull-up at R14. For earlier boards, fit R14 or connect 10 kΩ from module RX to 3.3 V. The controlled comparison used the ESP32 internal pull-up. The external resistor has not been tested on hardware. A software pull-up takes effect only once application code runs.

DnaBench holds RST low for at least 15 ms, releases it after UART initialization and waits 40 ms. Before each card operation it checks version 0x82 twice, page 0 and speed register 0xEB. On failure it resets the module once and checks again. A second failure stops the operation. Card writes are never replayed automatically. IRQ reports inventory status and is optional for UART recovery.
