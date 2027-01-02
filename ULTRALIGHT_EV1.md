# MIFARE Ultralight EV1

Use [NfcLiteUltralightEV1](src/NfcLiteUltralightEV1.h) for the EV1 family. The [Type 2 implementation](src/NfcLiteType2.h) shares page and NDEF operations with NTAG21x. Each class accepts only its own product codes. All page addresses below are decimal.

| GET_VERSION size | Model | Total pages | User pages | User bytes | Dynamic locks | CFG0, CFG1 | Snapshot |
| --- | --- | ---: | --- | ---: | --- | --- | ---: |
| `0B` | MF0UL11 / MF0ULH11 | 20 | 4–15 | 48 | None | 16, 17 | 124 bytes |
| `0E` | MF0UL21 / MF0ULH21 | 41 | 4–35 | 128 | Page 36 | 37, 38 | 208 bytes |

The subtype byte distinguishes the standard and high-capacitance variants. Page 3 is one-time programmable (OTP). A formatted tag can store the Type 2 Capability Container (CC) here. The library does not write OTP, manufacturer data, lock bytes, configuration, password or PACK. The EV1 API reads the three monotonic counters and their tearing flags. It provides no counter increment command.

## Arduino API

```cpp
#include <NfcLiteUltralightEV1.h>

// Call reader.begin() first. Keep one tag in the field.
bool readEV1(NfcLite &reader, uint8_t (&page)[4], uint32_t (&counts)[3]) {
  NfcLiteUltralightEV1 tag(reader);
  bool ok = tag.select() && tag.readPage(4, page);
  for (uint8_t i = 0; ok && i < 3; ++i) {
    uint8_t flag = 0;
    ok = tag.readCounter(i, counts[i]) &&
         tag.checkTearingEvent(i, flag) && flag == 0xBD;
  }
  return reader.inRelease() && ok;
}
```

- `select()` polls and checks the seven-byte UID, SAK and GET_VERSION. Use `attach()` after a successful `reader.poll(card)`. Reselect after a failed authentication. A new selection invalidates the previous session.
- `model()` returns the name, version, user capacity and page boundaries. `readAccess()` reads the header and lock/configuration pages. The MF0UL11 has no dynamic lock page. The MF0UL21 locks two pages per dynamic lock bit.
- `readPage(page, data)` returns four bytes. `fastRead(first, count, out, capacity)` splits reads into chunks of up to 15 pages. `writeVerified(uid, page, data)` checks bounds, UID, locks and access, verifies the write ACK and reads back. `update()` skips unchanged pages. A multi-page update can be interrupted. Keep a separate backup.
- The PN532-style `reader.mifareultralight_ReadPage(page, data)` and `reader.mifareultralight_WritePage(page, data)` work on a selected EV1 or NTAG21x.
- `readCounter(index, count)` reads a 24-bit value and validates CRC-A. `checkTearingEvent(index, flag)` returns the raw status for the same index (0, 1 or 2). Only `BD` indicates a normal counter state. A successful command alone does not validate the flag.
- `virtualCardSelect(iid, capabilities, vctid)` takes a 16-byte installation identifier and four reader capability bytes and returns one type byte. EV1 checks the parameter lengths. The bench uses zero-filled parameters.
- `readSignature(signature)` returns 32 bytes. The Python tool verifies the signature over the UID with the EV1 verification key. This check cannot distinguish a replayed UID and signature from the original IC.
- `authenticate(password, expectedPack)` checks a known four-byte password and the two-byte PACK. The RF exchange is plaintext. Never guess a password or retry a failed attempt.
- `readNdef()` and `writeNdef()` use encoded messages and a separate scratch buffer of at least `model().ccBytes()` bytes. The writer clears the TLV length before a multi-page change and commits the length last. Use an existing standard CC and NDEF TLV. Formatting a blank OTP page is irreversible.

## ESP32-S3 bench

Use the [UART connections](README.md#quick-start-over-uart) and [build instructions](TESTING.md#esp32-s3-supermini) with [UltralightEV1Bench](examples/UltralightEV1Bench/UltralightEV1Bench.ino). The reader runs at 9600 baud. USB uses 115200 baud. The sketch waits for commands and lights GPIO48 green after a successful card operation. A failure leaves the LED off. Use the host output to check the whole run.

Close the serial monitor before using [the client](tools/ultralight_ev1_bench.py). Keep [ultralight_bench.py](tools/ultralight_bench.py) and [ntag21x_bench.py](tools/ntag21x_bench.py) alongside it for the shared serial and file helpers. Run each command individually from the repository root and stop on any error.

```powershell
python -m pip install pyserial "ecdsa>=0.19.1"
$port = 'COM8'
$save = Join-Path $HOME 'ev1.snapshot'
python tools/ultralight_ev1_bench.py $port inspect
python tools/ultralight_ev1_bench.py $port backup $save
python tools/ultralight_ev1_bench.py $port verify $save
```

Use a new file for each backup. The client validates the UID check bytes and signature, compares READ with FAST_READ and requires a second identical capture. Snapshots contain the version, signature, three little-endian counter values with their flags, and all pages from 0 through CFG1. The last two pages mask password and PACK storage and are excluded. Keep snapshots and journals private.

### Reversible writes

Use a single writable test tag with clear locks, `AUTH0=FF`, `ACCESS=00` and normal tearing flags. Keep power and tag position stable throughout the run.

```powershell
python tools/ultralight_ev1_bench.py $port test $save --write
python tools/ultralight_ev1_bench.py $port verify $save
```

With blank OTP, the bench tests only the last user page. For NDEF tests, use a CC of `E1 10 06 00` or `E1 10 10 00` matching the model. The client accepts an NDEF TLV at offset zero or immediately after the MF0UL21 Lock Control TLV `01 03 90 0A 34`. It refuses unknown trailing data before the terminator. The four rounds test the last user page, UTF-8 text, an HTTPS URI and a binary record filling the remaining CC area. Without a control TLV the maximum encoded messages are 46 and 126 bytes. With the five-byte prefix the larger model holds 121 bytes.

Before each round the client saves a journal beside the backup. The firmware checks the UID and the digest of the current image. After writing, the client verifies the exact target after RF reselection, restores the original bytes and compares the complete image again. If a run is interrupted, retain both files and present the same tag.

```powershell
python tools/ultralight_ev1_bench.py $port restore $save --write
python tools/ultralight_ev1_bench.py $port verify $save
```

Recovery accepts only the original, the expected test image or an intermediate state in the planned page order. A changed counter, unrelated byte or damaged journal stops recovery. The tool removes the journal only after the original matches.

For a known transport-configured test card, `python tools/ultralight_ev1_bench.py $port auth $save --transport` performs one explicit PWD_AUTH, checks PACK and reads page 4. This operation is separate from the write tests.

## Hardware coverage

The test used one MF0UL11 and an ELECHOUSE NFC Lite module connected over UART to an ESP32-S3 SuperMini running Arduino ESP32 3.3.8. Python and OpenSSL both verified its UID signature. VCSL returned the same type as CFG1. All counters read zero with normal tearing flags. A single transport password, PACK and authenticated page-read check passed.

The last page, text, URI and 46-byte NDEF rounds passed twice. A separate run closed the host after a verified page 15 write and restored the original with a new process using the journal. The ESP32 rejected a 47-byte message. READ and FAST_READ agreed on every visible page. The original URI and the complete 124-byte snapshot matched after restoration.

The MF0UL21, high-capacitance variants, blank OTP branch, active write protection, interrupted page sequences and nonzero counters were exercised in software. No hardware test incremented a counter, programmed OTP or interrupted EEPROM power.

## References

The [NXP MF0ULX1 data sheet](https://www.nxp.com/docs/en/data-sheet/MF0ULX1.pdf) documents both layouts and commands. See also [NXP AN11340](https://www.nxp.com/docs/en/application-note/AN11340.pdf) and the [EV1 verification key reference](https://github.com/alexbatalov/node-nxp-originality-verifier).
