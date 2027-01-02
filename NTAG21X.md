# NTAG213, NTAG215 and NTAG216

[NfcLiteNtag21x](src/NfcLiteNtag21x.h) implements ISO 14443-A Type 2 page access and NDEF messages. Use [Ntag21xBench](examples/Ntag21xBench/Ntag21xBench.ino) for ESP32-S3 testing and [the Python tool](tools/ntag21x_bench.py) for local backups, verification and recovery. The sketch waits for commands and starts with the LED off.

| Model | Pages | User pages | User bytes | Type 2 area from CC | Validation |
| --- | ---: | --- | ---: | ---: | --- |
| NTAG213 | 45 | 4–39 | 144 | 144 bytes | UART hardware and model |
| NTAG215 | 135 | 4–129 | 504 | 496 bytes | Model only |
| NTAG216 | 231 | 4–225 | 888 | 872 bytes | Model only |

Page addresses in this guide are decimal. The Type 2 area includes TLV headers and control data. The actual message capacity depends on the layout.

## Inspect before reading pages

Follow the [UART wiring guide](README.md#quick-start-over-uart) and [Arduino build instructions](TESTING.md#esp32-s3-supermini) with `examples/Ntag21xBench`. Use one tag in the field. USB runs at 115200 baud, the SL2823 at 9600 baud. A successful card operation lights GPIO48 green. A failure leaves it off.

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

## Reversible NTAG213 tests

Use a single unlocked test card with the original CC, AUTH0 set to FF, ACCESS set to 00 and an existing NDEF TLV. The host test requires an NDEF TLV at byte zero of user memory or immediately after the standard five-byte NTAG213 Lock Control TLV. Keep the tag and power stable.

```powershell
python tools/ntag21x_bench.py $port test $save --write
python tools/ntag21x_bench.py $port verify $save
```

The test writes four random bytes to page 39, then exercises UTF-8 text, an HTTPS URI and a 100-byte binary payload. Each round checks the current UID and snapshot digest, writes only changed pages, reads back, reselects the card after powering down the field, restores the original pages and verifies the entire image. The sketch never writes the CC, lock bits, configuration, password or PACK.

The default test refuses unexpected trailing data after the NDEF message. If you have inspected the backup and can temporarily overwrite those bytes, append `--replace-tail` to the test command. All original user bytes are included in recovery, even beyond the declared message length.

After an interruption, retain the original file and its adjacent `.pending` journal. Present the same tag and run `python tools/ntag21x_bench.py $port restore $save --write`. Recovery accepts only the original, the exact test data or a recognized intermediate page state. It stops on unrelated changes. The host removes the journal after a successful comparison.

For a test tag known to use the NXP transport password and PACK, run `python tools/ntag21x_bench.py $port auth $save --transport`. This performs one explicit PWD_AUTH, checks PACK and reads page 4. It requires unlimited attempts and disabled protection. The sketch has no password programming function.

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
- The PN532-style `reader.mifareultralight_ReadPage(page, data)` and `reader.mifareultralight_WritePage(page, data)` require a selected NTAG21x. Other Ultralight products have different memory maps.
- `authenticate(password, expectedPack)` checks known credentials. NTAG21x password authentication uses a plaintext radio exchange. Avoid guessing credentials or retrying failed authentication.
- `readNdef()` and `writeNdef()` use encoded NDEF messages and a separate scratch buffer at least `model().ccBytes()` bytes long. They support the standard NTAG213 Lock Control prefix, leading nulls and short or extended NDEF lengths. The writer clears the length before a multi-page change and publishes it last. Keep `replaceTail` false unless the trailing contents may be replaced. Back up data before writing.

## Validation and sources

The ESP32-S3 SuperMini with Arduino ESP32 3.3.8 and SL2823 0x82 passed the four UART write rounds on one NTAG213. The original NDEF message had trailing data without a terminator. Independent 212-byte captures before and after matched, including those trailing bytes. The signature and transport password checks passed. The counter was disabled and returned a four-bit NAK. Numeric counter replies, locked pages, active protection, larger tags and interrupted writes were covered by software tests.

See the [NXP data sheet](https://www.nxp.com/docs/en/data-sheet/NTAG213_215_216.pdf), [NXP originality signature description](https://docs.nxp.com/bundle/NTAG213_215_216/page/topics/originality_signature.html) and [NTAG21x verification key reference](https://github.com/alexbatalov/node-nxp-originality-verifier). The originality check verifies a manufacturer signature on a UID. An emulated UID and matching signature can also pass.
