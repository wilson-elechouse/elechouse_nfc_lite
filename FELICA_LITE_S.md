# FeliCa Lite-S with ELECHOUSE NFC Lite

Use [NfcLiteFelicaLiteS](src/NfcLiteFelicaLiteS.h) for a single RC-S966 family card with PMm byte 1 equal to `0xF1`. The driver supports NFC-F polling, unprotected reads and writes, and existing NFC Forum Type 3 NDEF layouts. Identification by IDm and PMm does not authenticate the card.

**Writes permanently increase WCNT until it saturates. Restoring a block also counts as a write.** Use a test card, keep it still and leave power connected until the final comparison finishes. The bench leaves system settings, keys, access rights, the subtraction register and authentication state alone.

## Read a card from Arduino

After initializing the UART and calling `reader.begin()` as in the [bench sketch](examples/FelicaLiteSBench/FelicaLiteSBench.ino), call this function with the same reader instance.

```cpp
#include <NfcLiteFelicaLiteS.h>

bool inspectLiteS(NfcLite &reader, Print &out) {
  NfcLiteFelicaLiteS tag(reader);
  NfcLiteFelicaLiteS::Image image;
  bool ok = tag.poll() && tag.snapshot(image);
  if (ok) {
    reader.PrintHex(out, image.idm, 8);
    out.println();
    out.println(image.counter());
    size_t length, capacity;
    if (image.ndef(length, capacity)) {
      uint8_t message[208];
      ok = tag.readNdef(message, sizeof(message), length);
      if (ok) reader.PrintHex(out, message, length);
    }
  }
  return reader.inRelease() && ok;
}
```

The automatic `NfcLite::poll(Target&)` checks Type A and V. Select NFC-F explicitly with `tag.poll()`. End the session with `tag.release()` or `reader.inRelease()` before changing protocols. Check `reader.lastError()`, `reader.lastRfError()` and `tag.status()` before releasing on failure.

| Operation | Driver behavior |
| --- | --- |
| `poll(system, rate, gain)` | Defaults to system `0x88B4`, `Rate::K212`, gain 5. Also accepts `0xFFFF` for wildcard polling, `0x12FC` for Type 3, `Rate::K424` and gain 0–7. One time slot. |
| `card()`, `performance(value)` | Return the selected IDm, PMm and system code, then query communication performance with polling request code 2. |
| `readBlock(block, data)`, `readBlocks(list, count, data, capacity)` | Read Without Encryption with service `0x000B`. Each frame requests at most three 16-byte blocks to fit the module's FIFO. Block numbers may be nonconsecutive. |
| `snapshot(image, single)` | Read 24 blocks individually if `single` is true or in groups by default. Compare device ID and system code with selection data. |
| `writeVerified(idm, block, data)` | Write Without Encryption with service `0x0009`. Checks the selected IDm, current memory configuration and startup CRC. Writes one changed user block and reads it back. Raw writes to blocks 0–13 can overwrite NDEF. |
| `readNdef(buffer, capacity, length)` | Check the Type 3 attribute checksum, version, flags and length. Return the encoded NDEF bytes. |
| `writeNdef(idm, message, length)` | Accept an encoded NDEF message up to the advertised capacity. Set WriteF to `0x0F`, update changed data blocks in order, and publish the length and checksum with WriteF cleared. Preserve unused bytes. |
| `update(before, user, size, ndefUpdate)` | Compare a fresh snapshot with the complete expected image before applying a 224-byte user area. For NDEF updates and journal recovery use `true`. The driver checks all affected permissions before starting. |

Readable snapshots contain IDm and PMm followed by blocks `00–0E`, `82–85`, `87`, `88`, `90`, `92` and `A0` in hexadecimal order. This is 400 bytes including the 224-byte S_PAD area, the read-only view of REG, device information, memory configuration and diagnostics. The three little-endian WCNT bytes start at offset 352. A full snapshot requires public read access to all listed blocks. For authenticated operations, use the [MAC_A guide](FELICA_MAC.md). Key management, formatting, issuance and writes outside S_PAD are outside this driver’s scope.

## Run the UART bench

Use the [wiring table](README.md#quick-start-over-uart) and [Arduino CLI build settings](TESTING.md#esp32-s3-supermini). Set `$sketch` to `examples/FelicaLiteSBench` for compilation and upload. The example uses RX GPIO13, TX GPIO10, open-drain reset GPIO5 and an optional IRQ input on GPIO4. USB runs at 115200 baud and the reader runs at 9600 baud. The firmware waits for a command at startup. GPIO48 lights green on a successful card command and stays off on failure. For host-side MAC_A authentication the LED stays off and the host verifies the response. Check the host result for the complete test.

Close the serial monitor. Run commands individually from the library root and continue only on success. The [Python tool](tools/felica_lite_s_bench.py) uses the serial and file helpers in [ntag21x_bench.py](tools/ntag21x_bench.py). Keep snapshots, logs and journals private.

```powershell
python -m pip install pyserial "ecdsa>=0.19.1"
$save = Join-Path $HOME 'lite-s.snapshot'
python tools/felica_lite_s_bench.py COM8 probe
python tools/felica_lite_s_bench.py COM8 inspect
python tools/felica_lite_s_bench.py COM8 type3
python tools/felica_lite_s_bench.py COM8 backup $save
python tools/felica_lite_s_bench.py COM8 verify $save
python tools/felica_lite_s_bench.py COM8 verify424 $save
```

`type3` requires an enabled `0x12FC` system. A backup compares individual reads against grouped reads, then checks another capture and creates a new file. Verification compares all 397 bytes outside WCNT and reports the counter delta. Use a fresh backup before each write run.

### Optional write and restore

These commands require permission to overwrite the user area and accept permanent counter increments. The host checks the space left in WCNT for the planned writes and restores. It rejects unknown configurations, busy or read-only NDEF attributes, insufficient permissions and changes since backup. If Type 3 is disabled, the test is limited to block 13. On a Type 3 card, the raw test runs only if the current message ends before block 13.

```powershell
python tools/felica_lite_s_bench.py COM8 test $save --write --accept-wcnt
python tools/felica_lite_s_bench.py COM8 verify $save
```

Each round saves a `.pending` journal before writing. The firmware checks the expected IDm and SHA-256 of the selected image, verifies each changed block and never automatically replays a lost write acknowledgment. The host reselects the card, compares the expected contents and exact counter, then restores and checks the original data.

After an interruption, keep both files. Present the same card and use the recovery command if a journal remains. Recovery accepts only a recognized intermediate state of the recorded write or its restoration. An unrelated change or a torn block can require manual inspection.

```powershell
python tools/felica_lite_s_bench.py COM8 restore $save --write --accept-wcnt
python tools/felica_lite_s_bench.py COM8 verify $save
```

## Hardware results

The ELECHOUSE NFC Lite module passed the following UART checks with one Lite-S card and an ESP32-S3 SuperMini running Arduino ESP32 3.3.8.

| Check | Result |
| --- | --- |
| Polling | Wildcard returned `88B4`. Direct polling succeeded for `88B4` and `12FC`. Performance response was `0083`. |
| Backup | Single and grouped reads matched. Both 212 and 424 kbit/s register settings returned the same image. On-air timing was not measured separately. |
| User memory | A random 16-byte block 13 write, readback, reselection and restore advanced WCNT by 2. |
| Type 3 NDEF | A 22-byte UTF-8 text record, 25-byte HTTPS URI and 208-byte full-capacity record each passed readback, reselection and restore. The rounds advanced WCNT by 8, 8 and 30 respectively. |
| Capacity guard | A 209-byte request failed before any write. All 400 bytes including the counter stayed unchanged. |
| Final state | The 224-byte user area and all other captured bytes outside WCNT matched the initial backup. WCNT increased by 48 as predicted. |

The [Sony FeliCa Lite-S User's Manual](https://www.sony.net/Products/felica/business/tech-support/data/fls_usmnl_1.4e.pdf) describes the memory map, counter behavior in Table 3-3 and the polling and data commands in Chapter 4. See the [NFC Forum Type 3 Tag Operation Specification](https://sweet.ua.pt/andre.zuquete/Aulas/IRFID/docs/NFC%20Type%203%20Tag%20Operation%20Specification.pdf) for NDEF attribute and write sequencing.
