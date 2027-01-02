# NTAG213, NTAG215 and NTAG216

[NfcLiteNtag21x](src/NfcLiteNtag21x.h) implements ISO 14443-A Type 2 page access and NDEF messages. Use [Ntag21xBench](examples/Ntag21xBench/Ntag21xBench.ino) for ESP32-S3 testing and [the Python tool](tools/ntag21x_bench.py) for local backups, verification and recovery. The sketch waits for commands and starts with the LED off.

| Model | Pages | User pages | User bytes | Type 2 area from CC | Validation |
| --- | ---: | --- | ---: | ---: | --- |
| NTAG213 | 45 | 4–39 | 144 | 144 bytes | UART hardware and model |
| NTAG215 | 135 | 4–129 | 504 | 496 bytes | UART on a compatible tag, plus model |
| NTAG216 | 231 | 4–225 | 888 | 872 bytes | UART hardware and model |

Page addresses in this guide are decimal. The Type 2 area includes TLV headers and control data. The actual message capacity depends on the layout.

## Inspect before reading pages

Follow the [UART wiring guide](README.md#quick-start-over-uart) and [Arduino build instructions](TESTING.md#esp32-s3-supermini) with `examples/Ntag21xBench`. Use one tag in the field. Use 115200 baud for USB and 9600 baud for the ELECHOUSE NFC Lite module. A successful card operation lights GPIO48 green. A failure leaves it off.

| Serial command | Operation |
| --- | --- |
| `p` | Probe reader registers |
| `s` | Scan all eight receive gains, then return to gain 4 |
| `i` | Select the tag and fetch version, signature and counter status without reading pages |
| `b` | Read the unmasked pages twice using READ and FAST_READ, compare and return the image |
| `v` | Read a snapshot using FAST_READ |

**An enabled NFC counter can advance on the first READ or FAST_READ after RF power-up.** This includes reading the configuration to check the setting. For a tag whose counter must never change, use only `p`, `s` or `i` until you know the configuration. A four-bit `COUNT_NAK` reports a rejected READ_CNT. It does not mean the count is zero. The code checks CRC-A on the three-byte counter reply and distinguishes a four-bit NAK.

Close the serial monitor before opening the Python client.

```powershell
python -m pip install pyserial "ecdsa>=0.19.1"
$port = 'COM8'
$save = Join-Path $HOME 'ntag213.snapshot'
python tools/ntag21x_bench.py $port inspect
python tools/ntag21x_bench.py $port backup $save
python tools/ntag21x_bench.py $port verify $save
```

Only run the page commands on static test tags. The bench refuses active mirrors and enabled counters after checking configuration. The tool checks the UID, its check bytes and the NXP signature. It stores a new file only after two matching captures. Each snapshot contains eight version bytes, 32 signature bytes and memory from page 0 through CFG1. On NTAG213 that is 212 bytes including pages 0–42. The last two pages mask the password and PACK, so the snapshot excludes them. Keep snapshots and journals private.

## Reversible NTAG21x tests

Use a single unlocked test card with the original CC, AUTH0 set to FF, ACCESS set to 00 and an existing NDEF TLV. The host test requires an NDEF TLV at byte zero of user memory or immediately after the standard five-byte NTAG213 Lock Control TLV. Keep the tag and power stable.

```powershell
python tools/ntag21x_bench.py $port test $save --write
python tools/ntag21x_bench.py $port verify $save
```

On NTAG213 the test writes four random bytes to page 39, then exercises UTF-8 text, an HTTPS URI and a 100-byte binary payload. Each round checks the current UID and snapshot digest, writes only changed pages, reads back, reselects the card after powering down the field, restores the original pages and verifies the entire image. The sketch never writes the CC, lock bits, configuration, password or PACK.

The default test refuses unexpected trailing data after the NDEF message. If you have inspected the backup and can temporarily overwrite those bytes, append `--replace-tail` to the test command. All original user bytes are included in recovery, even beyond the declared message length.

After an interruption, retain the original file and its adjacent `.pending` journal. Present the same tag and run `python tools/ntag21x_bench.py $port restore $save --write`. Recovery accepts only the original, the exact test data or a recognized intermediate page state. It stops on unrelated changes. The host removes the journal after a successful comparison.

For a test tag known to use the NXP transport password and PACK, run `python tools/ntag21x_bench.py $port auth $save --transport`. This performs one explicit PWD_AUTH, checks PACK and reads page 4. It requires unlimited attempts and disabled protection. The sketch has no password programming function.

### NTAG215 and NTAG216 extended NDEF

Use a new backup path for each tag. Update the host tool and the sketch together. NTAG215 and NTAG216 have separate USB prefixes and two-byte lengths. NTAG213 keeps the original one-byte length.

| Model | Snapshot | Pages in snapshot | CC data area | User pages outside the CC data area |
| --- | ---: | --- | --- | --- |
| NTAG215 | 572 bytes | 0–132 | 4–127 | 128–129 (8 bytes) |
| NTAG216 | 956 bytes | 0–228 | 4–221 | 222–225 (16 bytes) |

The first round writes four random bytes to the last user page (129 or 225), reads them back and restores that page. The next five rounds test UTF-8 text, an HTTPS URI and three binary NDEF messages. Both models use the first two lengths below and the final length for their own CC. The NDEF TLV begins at page 4.

| Encoded message | Type 2 TLV header | What it checks |
| ---: | --- | --- |
| 254 bytes | `03 FE` | Last short TLV length |
| 255 bytes | `03 FF 00 FF` | First extended length, with a short NDEF record |
| 492 bytes | `03 FF 01 EC` | NTAG215 only. A 486-byte payload fills the 496-byte area with the record and TLV headers. |
| 868 bytes | `03 FF 03 64` | NTAG216 only. An 862-byte payload fills the 872-byte area with the record and TLV headers. |

An exact fit leaves no space for a terminator. NDEF operations preserve all user pages outside the CC data area. The tool compares these pages as part of every snapshot after RF reselection and again after restoration.

For a verified NTAG216, use the default profile. Keep the card on the antenna for the entire run. The longest round writes and restores up to 218 pages over a 9600-baud link.

```powershell
$save = Join-Path $HOME 'ntag216.snapshot'
python tools/ntag21x_bench.py $port backup $save
python tools/ntag21x_bench.py $port test $save --write
python tools/ntag21x_bench.py $port verify $save
```

### NTAG215 public memory profile

By default, the client requires a valid manufacturer signature. For interoperability testing on a **public, unlocked 504-byte Type 2 test tag**, the separate `--public-215` profile reports the originality result independently of storage tests. It requires an NTAG215 memory layout, fixed UID with correct check bytes, exact CC, clear locks, disabled access protection, disabled mirroring and disabled automatic counter. It cannot perform password authentication. A successful data comparison makes no manufacturer or authenticity claim. Never use this profile to accept a tag in a system that requires an authenticated manufacturer.

```powershell
$save = Join-Path $HOME 'public215.snapshot'
python tools/ntag21x_bench.py $port backup $save --public-215
python tools/ntag21x_bench.py $port test $save --public-215 --write
python tools/ntag21x_bench.py $port verify $save --public-215
```

For interrupted tests in this profile use `restore $save --public-215 --write`. Keep the snapshot and journal together. The UID, signature bytes, configuration and all bytes outside the planned update must still match the saved card.

## Arduino API

```cpp
#include <NfcLiteNtag21x.h>

// Call reader.begin() first. Use a static tag with the automatic counter disabled.
bool readFirstUserPage(NfcLite &reader, uint8_t (&data)[4]) {
  NfcLiteNtag21x tag(reader);
  bool ok = tag.select() && tag.readPage(4, data);
  return reader.inRelease() && ok;
}
```

- `select()` polls and checks GET_VERSION. Use `attach()` after `reader.poll(card)` instead. Changing the selected card invalidates the session.
- `model()`, `readSignature()`, `readCounter()` and `readAccess()` expose identity, static and dynamic lock bits and configuration. After a rejected command, reselect before further operations.
- `readPage()` returns four bytes. `fastRead(first, count, out, capacity)` splits large reads into at most 15 pages per RF response. `writeVerified(uid, page, data)` checks UID, bounds, CC, locks and access conditions, verifies the four-bit ACK and reads back.
- The PN532-style `reader.mifareultralight_ReadPage(page, data)` and `reader.mifareultralight_WritePage(page, data)` support a selected NTAG21x. These methods also identify [MIFARE Ultralight EV1](ULTRALIGHT_EV1.md) and [Ultralight AES](ULTRALIGHT_AES.md) and check model-specific page boundaries and locks.
- `authenticate(password, expectedPack)` checks known credentials. NTAG21x password authentication uses a plaintext radio exchange. Avoid guessing credentials or retrying failed authentication.
- `readNdef()` and `writeNdef()` use encoded NDEF messages and a separate scratch buffer at least `model().ccBytes()` bytes long. They support the standard NTAG213 Lock Control prefix, leading nulls and short or extended NDEF lengths. The writer clears the length before a multi-page change and publishes it last. Keep `replaceTail` false unless the trailing contents may be replaced. Back up data before writing.

## Validation and sources

The ELECHOUSE NFC Lite module passed all four UART write rounds on one NTAG213 with an ESP32-S3 SuperMini running Arduino ESP32 3.3.8. The original NDEF message had trailing data without a terminator. Independent 212-byte captures before and after matched, including those trailing bytes. The signature and transport password checks passed. The counter was disabled and returned a four-bit NAK. Numeric counter replies, locked pages, active protection and interrupted writes were covered by software tests.

One tag reported the NTAG215 version and layout. **NXP originality verification failed** with the configured NTAG21x public key in both Python and OpenSSL. Both verifiers accepted the NTAG213 reference card. The NTAG215 sample passed all six public memory rounds on the same UART setup. READ and FAST_READ agreed on all 133 unmasked pages. Independent 572-byte snapshots matched after restoration, including the existing URI. No password authentication or provisioning was attempted on this sample.

One NTAG216 passed all six UART rounds, including page 225 and an 868-byte NDEF message. Python and OpenSSL both verified its NXP signature. A single transport PWD_AUTH, PACK check and authenticated page read passed. The counter was disabled and READ_CNT returned a four-bit NAK. Independent 956-byte captures matched the original URI and all other visible bytes after restoration. In a separate boundary test, the ESP32 rejected an 869-byte message with an argument error. A final READ and FAST_READ comparison matched the backup on all 229 unmasked pages.

See the [NXP data sheet](https://www.nxp.com/docs/en/data-sheet/NTAG213_215_216.pdf), [NXP originality signature description](https://docs.nxp.com/bundle/NTAG213_215_216/page/topics/originality_signature.html) and [NTAG21x verification key reference](https://github.com/alexbatalov/node-nxp-originality-verifier). The originality check verifies a manufacturer signature on a UID. An emulated UID and matching signature can also pass.
