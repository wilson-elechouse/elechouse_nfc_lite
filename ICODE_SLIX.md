# ICODE SLIX

Use [NfcLiteSlix](src/NfcLiteSlix.h) with the SL2S2002 and SL2S2102. The ELECHOUSE NFC Lite module reads these ISO 15693 (NFC-V) tags over the same host connection as other tags. This profile handles 28 user blocks of four bytes each. User addresses run from 0 to 27.

## Identify and read a tag

Use the [UART wiring and setup](README.md#quick-start-over-uart). Call this function after `reader.begin()` with one tag in the field.

```cpp
#include <NfcLiteSlix.h>

bool readSlix(NfcLite &reader, NfcLiteSlix::Image &image) {
  NfcLite::TagV tag;
  bool ok = reader.iso15693_Inventory(tag) && tag.isIcodeSlix();
  if (ok) {
    NfcLiteSlix card(reader, tag);
    ok = card.snapshot(image, true);
  }
  return reader.inRelease() && ok;
}
```

`isIcodeSlix()` checks the NXP tag type and UID bits 37 and 36. `identify(info)` also checks the addressed system information for 28 four-byte blocks. The profile rejects SLI, SLIX2 and DNA. These checks identify a memory layout. They do not establish authenticity. The [SLIX data sheet](https://www.nxp.com/docs/en/data-sheet/SL2S2002_SL2S2102.pdf) covers commands and the [SLIX2 data sheet, Table 8](https://www.nxp.com/docs/en/data-sheet/SL2S2602.pdf) distinguishes the UID variants.

| Method | Operation |
| --- | --- |
| `snapshot(image, compareSingles)` | Read system information, block security status, all user blocks and two EAS observations. Optionally compare all 28 individual reads. |
| `read(first, count, data, capacity)` | Read addressed blocks in batches that fit the module's FIFO. |
| `inventoryRead(first, count, data, capacity)` | Use the NXP Inventory Read command, request the UID and compare it for every batch. Use one tag. |
| `write(block, data)`, `writeBlocks(first, count, data, size, completed)` | Check geometry, range and locks before writing. Read each block back. A lost reply can leave the current block changed. Inspect it before any further write. |
| `writeAFI(value)`, `writeDSFID(value)` | Update the selected metadata byte and verify it using system information. |
| `easAlarm(sequence, responded)`, `setEas(enabled)` | Query the 32-byte EAS alarm or set/reset EAS and query again. A disabled card normally stays silent. The driver checks addressed communication on each side of a silent response. Silence alone cannot distinguish a disabled alarm from a lost frame. |
| `getRandom(bytes)`, `presentPassword(password)` | Get a two-byte challenge or present a known four-byte EAS/AFI password in transmission order. Access applies to the powered session. An incorrect password requires an RF power cycle. No automatic retries. |

Keep the tag and reader objects alive throughout the session. Use `reader.inRelease()` on exit, including after a failed command. The API does not change passwords, enable irreversible password protection or lock blocks.

## Type 5 NDEF

`image.ndef(length, capacity)` checks a four-byte CC followed by one short NDEF TLV. `readNdef(buffer, capacity, length)` returns the encoded message. `writeNdef(data, length)` publishes the new length after writing the payload. Use `writeText(text, language)` for UTF-8 text or `writeURI(prefix, suffix)` for a URI. Capacity is measured in encoded NDEF bytes including record headers.

| Layout | CC | Maximum message | Behavior |
| --- | --- | ---: | --- |
| Existing ICODE layout | `E1 40 0E 01` | 106 bytes | Constrain the data to the physical end of block 27. Preserve the CC when replacing a message. |
| New Type 5 format | `E1 40 0D 01` | 102 bytes | `formatNdef()` creates an empty TLV. MLEN counts complete eight-byte units after the CC. Block 27 stays outside the formatted area. |

The original ICODE encoding counts the CC in its advertised length. For the newer encoding, see [AN5091, section 3.3](https://www.st.com/resource/en/application_note/dm00442444-ndef-management-with-st25tvxxx-products-stmicroelectronics.pdf). The driver preserves unused bytes, so replacing or clearing a message does not erase earlier data. Raw block operations can overwrite the CC or live records.

## UART bench

Upload [SlixBench](examples/SlixBench/SlixBench.ino) using the [ESP32-S3 instructions](TESTING.md#esp32-s3-supermini) with `$sketch = 'examples/SlixBench'`. The sketch waits for USB commands at 115200 baud. The reader runs at 9600 baud with RX on GPIO13 and TX on GPIO10 at the ESP32. GPIO5 drives reset, GPIO4 is an optional IRQ input and GPIO48 lights green on a successful card command.

Close the serial monitor. Run commands individually from the repository root with one tag in the field. The [host tool](tools/slix_bench.py) uses the serial and file helpers from [ntag21x_bench.py](tools/ntag21x_bench.py).

```powershell
python -m pip install pyserial "ecdsa>=0.19.1"
$save = Join-Path $HOME 'slix.snapshot'
python tools/slix_bench.py COM8 probe
python tools/slix_bench.py COM8 inspect
python tools/slix_bench.py COM8 backup $save
python tools/slix_bench.py COM8 diagnostics $save
```

The backup creates a new file only after comparing two captures. The 153-byte image contains UID (8), system flags and IC reference (2), DSFID and AFI (2), security bytes (28), user data (112) and the observed EAS response flag (1). Keep this file and any journal private.

**Use a disposable, fully writable SLIX test tag with permission to change its user data, AFI, DSFID and EAS.** Avoid active security gates and other readers. The suite expects a blank user area or a supported writable NDEF layout. It refuses locked user blocks and never supplies a password. Leave the card still and the reader powered until the final verification.

```powershell
python tools/slix_bench.py COM8 test $save --write
python tools/slix_bench.py COM8 verify $save
```

Each round stores a recovery journal before sending the first change. The firmware checks the addressed UID and SHA-256 of the expected snapshot before executing a write. The host cycles the field, compares the expected image, restores the original data and checks it again. Only the affected user blocks or one metadata setting are restored.

If the test stops and a `.pending` file remains, keep it alongside the original backup. Reconnect the same card, inspect the log and run the following commands. Recovery accepts only known states of the recorded operation. An unrelated edit, damaged journal or partially programmed block requires manual inspection.

```powershell
python tools/slix_bench.py COM8 restore $save --write
python tools/slix_bench.py COM8 verify $save
```

## Hardware validation

One ICODE SLIX with IC reference `01` and 28 unlocked user blocks was tested with the ELECHOUSE NFC Lite module connected over UART to an ESP32-S3 SuperMini running Arduino ESP32 3.3.8.

| Test | Result |
| --- | --- |
| Addressing | UID mask, AFI filter, Select, Reset to Ready, Stay Quiet and fresh inventory passed. |
| Read paths | Single, multiple and NXP Inventory Read returned the same 112 user bytes. Get Random Number returned two different values. |
| User block | Four random bytes written to block 27, read, reselected and restored. |
| NDEF | The existing 106-byte layout and a newly formatted 102-byte layout both passed full-message tests. The original layout rejected 107 bytes. A UTF-8 Chinese text record and an HTTPS URI also passed. |
| AFI, DSFID and EAS | AFI filtering worked with a temporary AFI. DSFID was verified by inventory and system information. Enabling EAS produced a 32-byte alarm. Resetting EAS restored the original silence while the tag continued to answer addressed reads. |
| Recovery | Each of eight rounds restored the initial snapshot. A final independent capture matched all 153 bytes. |

Password presentation, lock refusal, a lost acknowledgment and interrupted recovery were exercised with software models. No password was presented on the physical card. No permanent lock or protection settings were changed. See [TESTING.md](TESTING.md) for the host test commands.
