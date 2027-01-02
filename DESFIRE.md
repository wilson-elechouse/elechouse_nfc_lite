# DESFire with ELECHOUSE NFC Lite

[DesfireBench](examples/DesfireBench/DesfireBench.ino) uses the [ESP32-S3 UART wiring](README.md#quick-start-over-uart). The reader runs at 9600 baud. USB serial runs at 115200 baud. The sketch drives RST on GPIO5 as an open-drain output at startup. GPIO4 is an input. The sketch polls the reader registers and does not require an IRQ edge. Set either optional pin to `-1` if disconnected.

## Read a card

Build and upload as in [TESTING.md](TESTING.md) with `$sketch = 'examples/DesfireBench'`. Keep one card in the field. The sketch waits for commands after reset. Close the serial monitor before using the host tool.

```powershell
python -m pip install pyserial
python tools/desfire_bench.py COM8 probe
python tools/desfire_bench.py COM8 inspect
python tools/desfire_bench.py COM8 checksum
```

The equivalent single characters in the serial monitor are `p`, `i` and `h`. All three are read-only. The RGB LED turns green after a successful card command and stays off on failure. Check the command name and final `DONE` status to distinguish a successful inspection from a successful write test.

- `probe` checks the reader version, register page and UART speed. A failed probe triggers one hardware reset and retry when RST is connected.
- `inspect` reads the UID, ATQA, SAK, ATS, DESFire version, free bytes, PICC key settings, key version, application IDs, file IDs and file settings. IDs use wire order. The tool stops when directory access is denied. It never requests a PICC key.
- `checksum` also reads each publicly readable plain standard or backup data file in 192-byte chunks and prints its CRC32. It skips private files. CRC32 detects accidental changes. It cannot establish authenticity or restore data. The tool does not print file payloads.
- For the common 15-byte Type 4 capability container in native file 1 and NDEF file E104 in native file 2, the bench reads the message length (NLEN) and prints capacity excluding the two NLEN bytes. Spare room inside a preallocated file is separate from the space available for new applications.

## Library API

```cpp
#include <NfcLiteDesfire.h>

// Call after reader.begin(). Keep exclusive access to the reader until release.
bool readVersion(NfcLite &reader, NfcLiteDesfire::Version &version) {
  NfcLiteDesfire df(reader);
  NfcLite::Card card{};
  bool ok = df.activate(card) && df.getVersion(version) && version.isDesfire();
  return df.release() && ok;
}
```

| Operation | Methods and limits |
| --- | --- |
| ISO-DEP | `activate`, `ats`, `atsLength`, `release`. Type A, 106 kbit/s, 64-byte receive frames, no CID or NAD. Supports incoming I-block chaining, bounded S(WTX) handling and native 91AF continuation. No outbound chaining or automatic replay after RF errors. |
| Card metadata | `getVersion`, `freeMemory`, `keySettings`, `keyVersion`. The current selection determines which key settings and version are returned. Version fields describe the reported product. |
| Directory | `listApplications` takes a buffer size in bytes and returns an application count. Each ID is three bytes in wire order. Use `selectApplication`, `listFiles` and `fileSettings`. The all-zero AID selects the PICC. |
| Public data | `readData(file, offset, buffer, length)` reads 1–256 bytes. Allocate at least that many bytes. `ndefInfo` reads the standard E104 layout from the selected application. |
| Diagnostics | Check `lastError()`, `status()` and the underlying reader's `errorName()`. A valid DESFire error status can arrive over a healthy UART. Re-activate after a framing error or lost response. |

## Optional disposable application test

**Use only a dedicated test card. Creating an application can consume free memory even after the application is deleted.** Keep the card, reader, USB and host connected until the command finishes. This test requires a fixed seven-byte UID, a DESFire 8K, publicly accessible directories, free application creation and the standard initial DES key for a newly created application. The bench conservatively requires at least 256 reported free bytes. That threshold does not guarantee allocation or recovery.

```powershell
python -m pip install pycryptodome
python tools/desfire_bench.py COM8 test --uid YOUR_14_HEX_DIGIT_UID --write
```

1. The tool inspects the card and records checksums in memory. The firmware checks the UID against both selection and GetVersion, checks the directory and generates a new AID.
2. Only a confirmed CreateApplication grants write and deletion rights in this library instance. The test creates a four-byte plain standard data file, writes and compares three random values and reads the last one again after reselecting the application.
3. Cleanup runs even when a file operation fails. The Python client participates in mutual authentication using the new application's initial key. The firmware verifies the reply before deleting that application. The client checks the original directory, file metadata and available checksums again and reports changes in free memory separately.

If `CLEANUP_REQUIRED=1` appears, **keep the board powered**. With the same card present, run `python tools/desfire_bench.py COM8 cleanup --uid YOUR_14_HEX_DIGIT_UID --write`. This can target only the application created by the running firmware. A reset loses the in-memory association. After a power loss or an ambiguous response, inspect the directory and the logged `TEST_AID` before taking further action. The tool has no command to delete an arbitrary application. There is no card formatting, key replacement, general secure messaging or protected file access.

## Hardware coverage

The ELECHOUSE NFC Lite module read a DESFire EV1 8K over UART with an ESP32-S3 SuperMini running Arduino ESP32 3.3.8. Ten consecutive inspections passed. Full reads of both public files (15 and 7,680 bytes) matched their earlier CRC32 values. The reader also reported Type 4 file E104 and a valid NLEN.

An early bench build created an application with 64 bytes free. The card reported zero bytes free afterward and rejected creation of a four-byte file with `910E`. Unauthenticated PICC-level deletion returned `91AE`. Mutual authentication to the newly created application followed by deletion returned `9100`. The original application list, file settings, checksums, PICC settings and master key version matched. The free memory reading remained zero across RF resets. This observation motivated the capacity check and authenticated cleanup in the current bench.

With version 0.4.1, a full UART run on the same card after formatting passed. The bench created an application and a four-byte standard data file, verified three random write/read pairs, reselected the application, verified the last value and authenticated to delete the application. The directory was empty afterward. The card reported 7,936 bytes free before the test and 7,776 after deletion. A full format after the test restored 7,936 bytes. The original PICC key still authenticated. These numbers describe one EV1 8K test card. **Do not assume that deleting an application reclaims its allocation.**

The initial maintenance run exceeded the old reader timeout. After a timeout, confirm the directory and free memory before considering another write. The updated reader uses the ATS frame waiting time, a minimum receive window and any card-requested waiting time extension. The register tests include a delayed WTX response and verify that shorter timers are restored after success and timeout. The public bench does not include a format command. SPI and I²C have not been tested with a physical DESFire card on this bench.

See NXP [AN10833](https://www.nxp.com/docs/en/application-note/AN10833.pdf) for product identification and [AN11004](https://www.nxp.com/docs/en/application-note/AN11004.pdf) for DESFire Type 4 layouts.
