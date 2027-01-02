# Type B and ST SRT512

[TypeBBench](examples/TypeBBench/TypeBBench.ino) runs on an ESP32-S3 SuperMini connected to the ELECHOUSE NFC Lite module over UART at 9600 baud. The USB port runs at 115200 baud. The example waits for a command. Powering the board or opening the port does not start a write.

## Wiring and read-only checks

Use the [U2 pinout](README.md#quick-start-over-uart) with J1 and J2 open. Connect U2 pins 2, 3, 4 and 7 to GND, 3V3, GPIO10 and GPIO13 respectively. Pin 8 goes to GPIO5 for open-drain reset and pin 1 to GPIO4 as an input. Set an unwired optional pin to `-1`. The reader polls its IRQ register.

Follow [the ESP32-S3 build instructions](TESTING.md#esp32-s3-supermini) using `examples/TypeBBench`. Put a single card over the antenna. The USB monitor accepts the following characters.

| Character | Action |
| --- | --- |
| `p` | Check the module's UART connection without accessing a card. |
| `i` | Look for a Type B card. Print the ATQB and PUPI or an ST SR Chip_ID and UID. For the supported SRT512, also read all blocks and report the lock mask and blank status. |
| `b` | Read an SRT512 image including both counters and the system block. Keep this output private. |
| `s` | Scan receive gain settings 0 through 7 using full SRT512 reads. Check the individual results. The scan passes if at least one setting works and restores the default setting afterward. |

A successful card command lights the RGB LED green. Failure turns it off. A successful inspection does not imply a write occurred. During a sweep, favor settings that repeatedly return `ok=1 retries=0` with the actual card placement.

## Backup and guarded write test

Close the monitor. Install pyserial and replace COM8 and the path as appropriate. The backup file must be new. It contains the UID and card data. Keep it outside the repository.

```powershell
python -m pip install pyserial
$save = Join-Path $HOME 'srt512.bin'
python tools/typeb_bench.py COM8 inspect
python tools/typeb_bench.py COM8 backup $save
python tools/typeb_bench.py COM8 verify $save
```

The client compares two fresh reads before saving. A backup contains eight UID bytes in display order, followed by blocks 0 through 15 and block 255, four bytes each in wire order (76 bytes total). The temporary Chip_ID may change at each selection.

**Only use a dedicated, blank SRT512 test card.** Keep the USB cable, power and card stable. Run the next command only if you can overwrite block 7.

```powershell
python tools/typeb_bench.py COM8 test $save --write
```

The host and firmware require an exact match to the saved UID and blank image. The host records three distinct random values in a companion `.pending` file before the first write. Each round writes a four-byte value to block 7, reads it back, cycles the RF field and checks the entire image. The sketch then restores the original bytes, cycles the field again and compares all blocks. The client checks the UID and full image independently before removing the pending file.

If interrupted, keep both files. Present the same tag and run the following command.

```powershell
python tools/typeb_bench.py COM8 restore $save --write
```

Recovery accepts an already restored card or a change confined to block 7 matching one of the recorded values. It refuses unrelated changes. On a mismatch, keep the files and inspect the card. Avoid routine write loops because each round consumes EEPROM write cycles.

## Protocol and memory limits

`NfcLiteTypeB` uses Type B framing and CRC at 106 kbit/s. Create the reader with `NfcLiteTypeB typeB(reader);` after including `NfcLiteTypeB.h`. Call `reader.begin()` before the first scan and `reader.inRelease()` after each session.

- `request(tag, wake, afi)` sends a single-slot REQB or WUPB. A 12-byte ATQB is required. The four-byte PUPI is a protocol identifier. The library does not assume it is permanent or send application commands to that card.
- `poll(tag)` tries WUPB, then starts a fresh field for ST SR selection if there was no reply. `selectSR(tag)` directly performs Initiate, Select and Get_UID. `Tag::isSrt512()` restricts block operations to the tested UID prefix D0 02 31. A UID identifies the test target but cannot prove chip authenticity.
- `readBlock` and `readImage` use the selected tag. `writeVerified` checks the live UID and lock bits, rejects addresses 5, 6 and 16 or higher and reads back the requested bytes. Write_block has no acknowledgment frame. A transmit indication and silence alone cannot establish success.
- `setGain(0..7)` applies on the next selection. The default is 4. `readRetries()` counts bounded retries for CRC errors in selection and reads. A write is never automatically replayed.

| SRT512 address | Role | Bench policy |
| --- | --- | --- |
| 0–4 and 7–15 | Ordinary EEPROM | Only block 7 is changed by the example. The other blocks are checked. |
| 5 and 6 | One-way counters | Read only. Generic initial values are `0xFFFFFFFE` and `0xFFFFFFFF`. |
| 255 | OTP system area and lock bits | Read only. Lock bits cannot be restored once programmed. |

`Image::factoryBlank()` checks the generic initial pattern with all ordinary data bytes and system bytes equal to FF, plus the two counter values above. It cannot turn a used or personalized card into a new one. The bench preserves the original factory pattern by avoiding irreversible changes. See the [ST SRT512 data sheet, Doc ID 13277 Rev 6](https://datasheet4u.com/pdf/1564534/SRT512.pdf) sections 4, 8 and 11.

## Hardware coverage in 0.5.0

The test used one SRT512 and an ELECHOUSE NFC Lite module connected to an ESP32-S3 SuperMini over UART. Standard REQB and WUPB received no reply. ST Initiate, Select and Get_UID returned a stable eight-byte UID even when the temporary Chip_ID changed.

On this setup, gain 5 produced intermittent CRC errors. In four gain sweeps, gain 4 completed every full read without retries. With that default, ten consecutive full reads matched the backup without retries. Three random write/read rounds on block 7 passed. Each restored the original bytes and passed a full comparison after an RF field cycle. A second backup and an independent verification matched the original UID and all 68 memory bytes. No counter or system write was issued.

Standard ATQB parsing, UID mismatch, locked memory, missing writes, interrupted-test recovery and switching back to Type A and V were also tested with software models. Standard ISO Type B cards, multi-card operation, SPI and I²C were not tested on this hardware.
