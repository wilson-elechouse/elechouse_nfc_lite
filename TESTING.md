# Building and testing ELECHOUSE NFC Lite

Run commands from the repository root. See the [wiring table](README.md#quick-start-over-uart) before connecting the reader. For ISO 15693, choose the [ICODE SLIX guide](ICODE_SLIX.md) or the [ICODE DNA guide](ICODE_DNA.md) for your tag.

## Host tests

The native suite uses register, transport and tag models. No reader is required. Keep assertions enabled and leave `NDEBUG` undefined.

```sh
c++ -std=c++17 -Wall -Wextra -Itests/native -Isrc src/*.cpp tests/native/test.cpp -o test
./test
```

In a Visual Studio x64 Developer PowerShell, use the following commands.

```powershell
cl.exe /std:c++17 /utf-8 /EHsc /nologo /W4 /Itests/native /Isrc src/*.cpp tests/native/test.cpp /Fe:test.exe
.\test.exe
```

To test the DNA host tool's backup and write checks, install pyserial with `python -m pip install pyserial` and run `python tests/test_dna_bench.py`.

The DESFire client tests require pyserial and pycryptodome. Run `python tests/test_desfire_bench.py` to check the UID and capacity gates, host-assisted cleanup, checksum comparisons and write opt-in. See the [DESFire guide](DESFIRE.md) for hardware results and the free memory warning.

The native suite also runs the TypeBBench sketch with simulated USB, UART and EEPROM. Run `python tests/test_typeb_bench.py` with pyserial installed to test the [Type B client](TYPE_B.md), including interrupted writes and recovery checks.

For [NTAG 424 DNA](NTAG424.md), install `pyserial` and `cryptography` and run `python tests/test_ntag424_bench.py`. The host suite checks the NXP signature example, double backups, both write modes, interrupted replies, recovery and rejection of unrelated data. The native model covers ISO selection, file limits, permission checks, SDM refusal, short and multi-command NDEF updates. AES Full messaging was tested separately on ESP32-S3 hardware.

## ESP32-S3 SuperMini

For [ICODE SLIX](ICODE_SLIX.md), upload `examples/SlixBench`. Install `pyserial` and `ecdsa>=0.19.1` and run `python tests/test_slix_bench.py` to test the host protocol, capacity checks and interrupted write recovery. The C++ suite models both CC lengths, password presentation, alarm states and lock handling. The optional hardware write suite temporarily changes user data, AFI, DSFID and EAS. Keep the backup and use a single test tag.

For [FeliCa Lite-S MAC_A](FELICA_MAC.md), use the same FelicaLiteSBench firmware. Install `pycryptodome` along with the basic Lite-S dependencies. Run `python tests/test_felica_mac.py` for simulated USB and host verification. The Windows native suite uses CNG and a scripted card to exercise mutual authentication and authenticated data access. On ESP32-S3, `python tools/felica_lite_s_bench.py COM8 vectors` runs known-answer tests entirely in RAM. The `mac` and `mac424` commands check live responses without verifying the secret key. Use `auth` only with the known key.

For [FeliCa Lite-S](FELICA_LITE_S.md), use `examples/FelicaLiteSBench`. Install `pyserial` and `ecdsa>=0.19.1` and run `python tests/test_felica_lite_s_bench.py`. The native suite exercises NFC-F framing, card selection, permissions, lost acknowledgments, NDEF recovery and switching back to Type A. The Python suite simulates interruption after every forward and recovery block write. On a real tag, every write to a user block, including restoration, can permanently advance WCNT. See the [hardware results](FELICA_LITE_S.md#hardware-results) before running the write tests.

For [Ultralight AES](ULTRALIGHT_AES.md), use `examples/UltralightAESBench`. Install `pyserial` and `ecdsa>=0.19.1` and run `python tests/test_ultralight_aes_bench.py`. Host tests cover the NXP example, both version subtypes, the configuration checks, interrupted writes and recovery. The ESP32 example reports `AN13452=1` when the authentication and CMAC test vectors pass. The MF0AES20 UART test used the existing plain messaging configuration.

For [MIFARE Ultralight EV1](ULTRALIGHT_EV1.md), use `examples/UltralightEV1Bench`. Install `pyserial` and `ecdsa>=0.19.1` and run `python tests/test_ultralight_ev1_bench.py`. The host tests exercise both memory sizes, blank OTP, signature checks and interrupted recovery. The native suite covers both capacitance variants, cross-family rejection, page boundaries, lock mapping, counters, tearing flags, VCSL and NDEF capacity. The UART test card was an MF0UL11.

For [NTAG21x](NTAG21X.md), use `examples/Ntag21xBench`. Install `pyserial` and `ecdsa>=0.19.1` for `python tests/test_ntag21x_bench.py`. The host suite simulates all three packet formats, partial updates, interrupted recovery and changes outside the NDEF area. The native tests cover lock bits, NAKs, CRC and the 254/255-byte TLV transition. They check that 492-byte and 868-byte messages fill the respective NTAG215 and NTAG216 data areas and that one additional byte causes rejection before any write.

UART tests used an NTAG213, an NTAG216 and a tag reporting NTAG215. The first two passed NXP signature verification and the transport password check. The NTAG215 sample passed public memory tests but failed signature verification. See the [test results](NTAG21X.md#validation-and-sources) for the coverage of each card.

Install Arduino CLI, the Arduino ESP32 core, Python 3 and pyserial. Adjust the CLI path, serial port and backup directory for your machine. **Uploading replaces the program on the ESP32.** Close the serial monitor before running the Python tools.

```powershell
$cli = 'D:\GreenSoftware\Arduino_cli\arduino-cli.exe'
$board = 'esp32:esp32:esp32s3:USBMode=hwcdc,CDCOnBoot=cdc,FlashMode=dio,FlashSize=4M,PSRAM=enabled'
$port = 'COM8'
$sketch = 'examples/S50Bench'
& $cli compile --library $PWD.Path --fqbn $board --warnings all $sketch
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
& $cli upload --port $port --fqbn $board $sketch
python -m pip install pyserial
python tools/s50_bench.py $port inspect
python tools/s50_bench.py $port power
```

`inspect` performs read-only checks with the factory test keys. Keep a single S50 tag in place for `power` so that the reader can find it after both wake-ups. The host exits low-power card detection (LPCD) on a timer in this test. Use the [LPCDIRQ sketch](examples/LPCDIRQ/LPCDIRQ.ino) to check a physical detection interrupt separately.

### S50 write and recovery tests

**Use a disposable S50 test card.** Read the [S50 NDEF requirements](README.md#s50-ndef) first. Stop other writers and keep the tag and power stable. Store each backup outside the repository in a separate file. Run each command individually and continue only after success.

```powershell
$save = Join-Path $HOME 'test-card.snapshot'
python tools/s50_bench.py $port backup $save
python tools/s50_bench.py $port block4 $save --write
python tools/s50_bench.py $port ndef $save --write
python tools/s50_bench.py $port verify $save
```

- `backup` reads twice, compares the results, creates a new file and checks it by reading it back. It will not overwrite an existing file. The 120-byte file contains the UID length, the UID padded on the right to seven bytes, and 112 bytes from blocks 1–7.
- `block4` writes 16 random bytes, reads them back and restores the original data. `ndef` checks the saved snapshot, formats the card, checks an empty record, tests Chinese UTF-8 text and a URI, then attempts to restore the original layout. The host takes another snapshot after each write test.
- `verify` compares the UID and all seven blocks independently. Since the tag masks Key A, the reader validates it by authenticating with the original key.
- After an interruption, keep the file, present the same card and inspect the serial log. When the snapshot matches the card and you can overwrite blocks 1–7, run `python tools/s50_bench.py $port restore $save --write`. Recovery cannot handle unknown keys or unrelated access configurations. Stop writing if recovery fails.

### Repeated write test

Change `$sketch` to `examples/VerifyLoop` and compile and upload again. It starts in read-only mode. At 115200 baud, send lowercase `w`. Each successful round reports `compare=1 restored=1`. Send `s` to stop and confirm `read only`. Upload S50Bench again to compare the card with your backup using `verify`.

## S50 test coverage in 0.1.0

| Environment | Checks performed |
| --- | --- |
| ESP32 Arduino core 3.3.8, 4 MB flash, 2 MB PSRAM | Compiled ReadUID, S50Bench, VerifyLoop and LPCDIRQ |
| ELECHOUSE NFC Lite over four-wire UART, one S50 | FIFO, reset, field control, gain, four-byte UID, ATQA 04 00, SAK 08, cooperative selection, REQA after HLTA, single-card enumeration, Type A first polling, raw reads, Key A and sector reads |
| Same S50 | Eight rounds of distinct random writes, comparisons and restores. Read-only mode after stopping. MAD1, Key B, empty records, Chinese text, URI, two-sector recovery and comparison against the original snapshot |
| Four-wire power tests | Interrupt registers, polling after software power-down and wake-up, LPCD calibration and polling after timed exit |
| Windows MSVC register model | UART echo and timeout, SPI command byte and CS, I²C address and error handling, 7- and 10-byte UID cascades, two-card collisions, fault injection, 4K sector boundaries, NFC-V and A/V switching, IRQ flags, calibration failures, NDEF capacity and permissions, rejected writes and lost acknowledgments at five format steps |

The 0.1.0 hardware tests used UART without an IRQ wire. SPI and I²C were tested with software models. Multiple cards, long UIDs and NFC-V were also model-only in that release. Standby current, wake-up rate on tag removal, and interoperability with phones or third-party readers were not measured. See [later ICODE DNA hardware tests](ICODE_DNA.md#hardware-test-results) for NFC-V and physical IRQ coverage.
