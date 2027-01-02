# NTAG 424 DNA

Use [NfcLiteNtag424](src/NfcLiteNtag424.h) for this ISO 14443-A, ISO-DEP Type 4 tag. The [ESP32-S3 example](examples/Ntag424Bench/Ntag424Bench.ino) waits for USB commands. It never starts a write on power-up. The [Python client](tools/ntag424_bench.py) verifies the NXP originality signature, backs up the card and checks each restore.

## Run a test

Follow the [UART wiring](README.md#quick-start-over-uart) and [Arduino CLI instructions](TESTING.md#esp32-s3-supermini) with `examples/Ntag424Bench`. Use one test card and maintain its position and power. The module uses 9600 baud and USB uses 115200 baud. A successful card operation lights the GPIO48 LED green. A failure leaves it off.

In the serial monitor, send `p` to check the reader or `i` to inspect the UID, version, file settings, key versions and signature. Close the monitor before opening the Python client.

```powershell
python -m pip install pyserial cryptography
$port = 'COM8'
$save = Join-Path $HOME 'ntag424.snapshot'
python tools/ntag424_bench.py $port inspect
python tools/ntag424_bench.py $port backup $save
python tools/ntag424_bench.py $port verify $save
```

The default backup reads files 1 and 2. To include file 3 on a test card with the original NXP transport Key 3, use a different path and run the following command. **Use this option only when you know that Key 3 is unchanged.** Key version zero alone cannot establish its value. The bench uses the documented transport key and has no fallback key list.

```powershell
$save = Join-Path $HOME 'ntag424-full.snapshot'
python tools/ntag424_bench.py $port backup $save --transport
```

Protect the snapshot and any adjacent `.pending` file. They contain card data in plaintext, including the decrypted proprietary file for full backups. A snapshot excludes secret keys. Each backup requires two matching reads and a new filename. The client checks the UID signature with the NXP public key. This check alone cannot rule out emulation of the signed UID.

### Reversible write test

Only run these commands on a test card you may modify. Use the same snapshot path throughout. A full snapshot enables a fourth test on file 3. The client infers the mode from the snapshot length.

```powershell
python tools/ntag424_bench.py $port test $save --write
python tools/ntag424_bench.py $port verify $save
```

1. The client compares the current image with the saved copy. The sketch checks the fixed UID and a SHA-256 digest before each write. For NDEF writes it compares the public part. For file 3 it compares all three files.
2. Each NDEF round replaces the first 32 bytes of file 2 in a single command, including NLEN. The records contain UTF-8 text, a URI and random bytes. A full test also writes 16 random bytes at offset zero in file 3 using EV2 secure messaging.
3. The sketch reads back the bytes immediately. The client then selects the card again after RF shutdown, compares the image, restores the original bytes and checks the complete snapshot. No operation changes the CC, access rights, keys or SDM settings.

After interruption, keep the snapshot and journal together, return the same card and run `python tools/ntag424_bench.py $port restore $save --write`. Recovery accepts only the original image or the precise test image in the journal. It stops on any unrelated change. Do not start a new test until verification succeeds.

## Arduino API

Initialize the reader once with `reader.begin()`. Each `activate()` selects the tag, checks its version, selects the NDEF application by name and reads all file settings. Use `release()` after each operation, including failures. It clears session keys and switches off the RF field.

```cpp
#include <NfcLiteNtag424.h>

bool readMessage(NfcLite &reader, uint8_t (&message)[254], size_t &size) {
  NfcLiteNtag424 tag(reader);
  bool ok = tag.activate() && tag.readNdef(message, sizeof(message), size);
  return tag.release() && ok;
}
```

| Method | Behavior |
| --- | --- |
| `info()`, `keyVersion()`, `readSignature()` | Inspect card metadata, application key versions 0–4 and the 56-byte signature. The host verifies the signature separately. |
| `readData()`, `readBinary()` | Read a range using wrapped ReadData or ISO SELECT plus READ BINARY. Require static plain files with free read access. |
| `readNdef()`, `writeNdef()` | Read or write an encoded NDEF message up to 254 bytes, excluding NLEN. For multi-command writes the library clears NLEN and publishes it last. Back up the file first. |
| `writeNdefBytes()` | Write up to 48 bytes of file 2, subject to frame size. Offset zero includes the two-byte NLEN. |
| `authenticate()` | ESP32 EV2First with an application key and a fresh unpredictable 16-byte RndA supplied by the caller. The bench obtains each nonce from the host OS. |
| `readSecure()`, `writeSecure()` | ESP32 file 3 in Full mode after authentication. Read up to 128 bytes or write up to 31 bytes per call subject to frame size. A failed exchange invalidates the session. |
| `status()`, `lastError()` | Inspect the APDU status word and local driver error. |

All writes require the expected 7-byte UID. The bench requires a fixed UID, standard 28-byte version and static file settings. It refuses SDM-enabled file reads to avoid advancing the dynamic read counter. Random-ID writes, provisioning, key changes, LRP and TagTamper commands are outside this example.

## Validation

The test used an ELECHOUSE NFC Lite module connected over UART to an ESP32-S3 SuperMini running Arduino ESP32 3.3.8. The NTAG 424 DNA had static NDEF and transport Key 3. Both plain read methods returned identical data. Signature verification, EV2First, encrypted read and write, three NDEF rounds and one encrypted round passed. A second independent backup matched the initial backup byte for byte. Only the ESP32-S3 UART setup was tested with this tag.

| Snapshot content | Bytes |
| --- | ---: |
| GetVersion, including UID | 28 |
| File settings (3 × 7) and key versions | 26 |
| Originality signature | 56 |
| CC (E103) and NDEF (E104) | 32 + 256 |
| Optional proprietary file (E105) | 128 |
| Total | 398 public or 526 full |

The implementation follows the [NXP NT4H2421Gx data sheet](https://www.nxp.com/docs/en/data-sheet/NT4H2421Gx.pdf) and [NXP AN12196](https://www.nxp.com/docs/en/application-note/AN12196.pdf), including its published originality example and Read_Sig status word.
