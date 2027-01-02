# MIFARE Ultralight AES

[NfcLiteUltralightAES](src/NfcLiteUltralightAES.h) supports the MF0AES20 and MF0AESH20 with a fixed seven-byte UID. The library checks the product code and version before using the AES memory map. [Ultralight EV1](ULTRALIGHT_EV1.md) and [NTAG21x](NTAG21X.md) have their own identification, signature and authentication rules.

## Memory and access

The IC has 60 four-byte pages. Addresses here are decimal.

| Pages | Contents | Bench behavior |
| --- | --- | --- |
| 0–2 | UID, manufacturer data and static lock bits | Read and check UID |
| 3 | One-time programmable bytes, often a Type 2 Capability Container (CC) | Read only |
| 4–39 | 144 bytes of user memory | Reversible page and NDEF tests |
| 40 | Dynamic lock bytes | Check 12 pairs of pages |
| 41–47 | Configuration, key locks and reserved bytes | Back up and compare |
| 48–55 | Data protection and UID retrieval keys | Exclude from snapshots |
| 56–59 | Reserved | Exclude from snapshots |

The library never programs keys, counters, signatures, OTP, configuration or lock bits. The three 24-bit counters are separate from the page memory. A 257-byte snapshot contains the eight version bytes, 48 signature bytes, nine little-endian counter bytes and pages 0–47. Keep backups private.

## ESP32-S3 test

Use the [UART wiring](README.md#quick-start-over-uart) and [build instructions](TESTING.md#esp32-s3-supermini) with [UltralightAESBench](examples/UltralightAESBench/UltralightAESBench.ino). The reader uses 9600 baud, USB uses 115200. The sketch waits for commands after reset. GPIO48 lights green after a successful card operation and goes dark on failure. Check the client output for the result of the complete run.

Close the serial monitor. Run commands individually from the repository root and stop on any error. Keep the [AES client](tools/ultralight_aes_bench.py), [shared Ultralight client](tools/ultralight_bench.py) and [serial helpers](tools/ntag21x_bench.py) together.

```powershell
python -m pip install pyserial "ecdsa>=0.19.1"
$port = 'COM8'
$save = Join-Path $HOME 'ultralight-aes.snapshot'
python tools/ultralight_aes_bench.py $port inspect
python tools/ultralight_aes_bench.py $port backup $save
python tools/ultralight_aes_bench.py $port verify $save
```

Use a new file name for each backup. The host checks the UID check bytes and the NXP signature. It compares READ and FAST_READ, checks the last page with the PN532-style API and requires two identical captures. The signature authenticates a signed UID. Replaying a matching UID and signature could pass this check.

### Optional transport authentication

Only on a test tag known to use the factory DataProtKey, run the following command once.

```powershell
python tools/ultralight_aes_bench.py $port auth $save --transport
```

This performs one three-pass AES-128 authentication with key 0 and verifies all 144 user bytes in the resulting session. The firmware checks the NXP examples first. It does not retry. Failed authentication can permanently block protected access on a provisioned tag with a nonzero attempt limit. Never guess keys.

### Reversible writes

The example requires one unrestricted card, clear locks, fixed UID, plain messaging, AUTH0 set to 60, the factory counter configuration and a disabled failed-authentication limit. It does not change the configuration to meet these conditions. Keep power and position stable.

```powershell
python tools/ultralight_aes_bench.py $port test $save --write
python tools/ultralight_aes_bench.py $port verify $save
```

With blank OTP the client tests only page 39. A formatted tag with CC `E1 10 12 00` and an existing NDEF TLV also gets UTF-8 text, HTTPS URI and full-capacity binary tests. A TLV at the start of page 4 holds a 142-byte encoded message, including its record header. A five-byte Lock Control TLV `01 03 A0 0C 34` reduces that limit to 137 bytes.

The client saves a journal before each write. The ESP32 checks the UID and current snapshot digest, writes changed pages and checks the reply and readback. After RF reselection the host compares the test image, restores the original bytes and verifies the entire snapshot. A full NDEF update clears the TLV length first and publishes it last.

If interrupted, retain the original backup and adjacent `.pending` file. Return the same card to the field and run the recovery commands. Recovery refuses unrelated changes, including changes to a counter or configuration. The journal is removed only after the original matches.

```powershell
python tools/ultralight_aes_bench.py $port restore $save --write
python tools/ultralight_aes_bench.py $port verify $save
```

## Arduino API

```cpp
#include <NfcLiteUltralightAES.h>

// Call reader.begin() first. Keep one tag in the field.
bool readAESPage(NfcLite &reader, uint8_t (&page)[4]) {
  NfcLiteUltralightAES tag(reader);
  bool ok = tag.select() && tag.readPage(4, page);
  return reader.inRelease() && ok;
}
```

- `select()` polls the tag. Use `attach()` on a card selected by the reader. `model()` gives the version, name and capacity.
- `readSignature()`, `readCounter(0..2, value)` and `virtualCardSelect()` read the signature, counters and virtual card type. Use VCSL in the active state before authentication.
- `readAccess()` reads lock and access fields. `authLimit()` decodes the 10-bit limit. `secureMessaging()` reports the configuration bit.
- `readPage()`, `fastRead()`, `writeVerified()`, `update()`, `readNdef()` and `writeNdef()` use the shared [Type 2 implementation](src/NfcLiteType2.h). Supply 144 bytes of scratch space for NDEF. The PN532-style page calls are for unprotected access outside a secure session.
- On ESP32, `authenticate(slot, key, rndA, mode)` accepts a known 16-byte key and a fresh unpredictable 16-byte challenge. Select `Key::DataProtection` or `Key::UidRetrieval` and match the existing tag setting with `Messaging::Plain` or `Messaging::Mac`. Use the same tag object throughout a session and reselect after failure. The UID retrieval role does not grant protected writes.
- MAC mode verifies an eight-byte truncated AES-CMAC before returning data. It uses separate little-endian sequence values for each command and reply. A write acknowledgment contains a MAC. FAST_READ uses up to 13 pages per reply in MAC mode and 15 in plain mode. CMAC protects integrity and does not encrypt user data.
- `selfTest()` checks authentication, session key derivation and the six command/response MACs for GET_VERSION, READ and WRITE from NXP AN13452. It runs locally on the ESP32 without card access. Other architectures support plain page operations and report unsupported AES authentication.

## Validation

The ELECHOUSE NFC Lite module passed UART tests with one MF0AES20 and an ESP32-S3 SuperMini running Arduino ESP32 3.3.8. The 48-byte signature verified with Python and OpenSSL. VCSL agreed with the configured type. Transport AES authentication and the complete authenticated user read passed in plain mode.

Page 39, text, URI and a 142-byte NDEF message passed readback, reselection and restoration. The firmware rejected a 143-byte message. A separate run exited the client after a verified page write and restored it in a new process. All four independent snapshots matched, including the original URI and the three counter values.

The tag's messaging configuration stayed unchanged. The ESP32 checked CMAC against published vectors. Live MAC traffic, the UID retrieval key and the high-capacitance variant were not tested on a card. Random-ID operation and provisioning are outside this bench.

See the [NXP MF0AES(H)20 data sheet](https://www.nxp.com/docs/en/data-sheet/MF0AES%28H%2920.pdf) and [AN13452](https://www.nxp.com/docs/en/application-note/AN13452.pdf) for the protocol, examples and signature verification key.
