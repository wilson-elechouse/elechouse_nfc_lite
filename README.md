# ELECHOUSE NFC Lite

Arduino library for the **ELECHOUSE NFC Lite** reader based on the SL2823. Read MIFARE Classic 1K (S50), [MIFARE Ultralight EV1](ULTRALIGHT_EV1.md), [Ultralight AES](ULTRALIGHT_AES.md), [NTAG213/215/216](NTAG21X.md), [DESFire](DESFIRE.md), [Type B and SRT512](TYPE_B.md), [FeliCa Lite-S](FELICA_LITE_S.md) and ISO 15693 tags including [ICODE SLIX](ICODE_SLIX.md). Work with NDEF records and use AES authentication with [NTAG 424 DNA](NTAG424.md) and [ICODE DNA](ICODE_DNA.md) on ESP32. Several methods use familiar ELECHOUSE PN532 names. The library drives SL2823 registers directly.

[Examples](#examples) · [API guide](#api-guide) · [S50 NDEF](#s50-ndef) · [ICODE DNA](ICODE_DNA.md) · [Build and test](TESTING.md)

## Quick start over UART

1. Install this folder in the Arduino sketchbook's `libraries` directory or pass it to Arduino CLI with `--library`.
2. Disconnect power. Leave both solder jumpers open. Connect the module to the ESP32-S3 SuperMini by **signal name** using 3.3 V power and logic.
3. Upload [ReadUID](examples/ReadUID/ReadUID.ino), open the USB serial monitor at 115200 baud and place one tag on the reader. The module uses 9600 baud, 8N1. Adjust the serial port, GPIOs and RGB LED pin (GPIO48) for other boards.

For a FeliCa Lite-S card, upload [FelicaLiteSBench](examples/FelicaLiteSBench/FelicaLiteSBench.ino) and follow the [NFC-F test guide](FELICA_LITE_S.md). The ReadUID sketch polls Type A and Type V.

The EVT3 board uses an 8-pin U2 connector (HCZZ0001-8, 1.25 mm pitch). For four-wire UART, connect pins **2, 3, 4 and 7**. Identify pin 1 before applying power.

| U2 pin | Module signal | ESP32-S3 SuperMini for UART |
| ---: | --- | --- |
| 1 | IRQ | GPIO4, optional input |
| 2 | GND | GND |
| 3 | +3V3 | 3V3 |
| 4 | RX / NSS / SDA | GPIO10, TX1 |
| 5 | SCK / ADR1 | Leave open for UART |
| 6 | MOSI / ADR0 | Leave open for UART |
| 7 | TX / MISO / SCL | GPIO13, RX1 |
| 8 | RST / NRSTPD | GPIO5, optional open-drain output |

[DnaBench](examples/DnaBench/DnaBench.ino), [UltralightEV1Bench](examples/UltralightEV1Bench/UltralightEV1Bench.ino), [UltralightAESBench](examples/UltralightAESBench/UltralightAESBench.ino), [Ntag21xBench](examples/Ntag21xBench/Ntag21xBench.ino), [Ntag424Bench](examples/Ntag424Bench/Ntag424Bench.ino), [DesfireBench](examples/DesfireBench/DesfireBench.ino) and [TypeBBench](examples/TypeBBench/TypeBBench.ino) also configure IRQ (pin 1) and RST (pin 8) by default.

### Read a Type A UID

```cpp
#include <NfcLite.h>
NfcLiteUART uart(Serial1);
NfcLite nfc(uart);

void setup() {
  Serial.begin(115200);
  Serial1.begin(9600, SERIAL_8N1, 13, 10);
  if (!nfc.begin()) {
    Serial.println(nfc.errorName());
    while (true) delay(1000);
  }
}

void loop() {
  NfcLite::Card card;
  if (nfc.poll(card)) {
    NfcLite::PrintHex(Serial, card.uid, card.length);
    Serial.println();
  }
  nfc.inRelease();
  delay(300);
}
```

For automatic Type A and Type V detection, use `poll(Target&)` as in [ReadUID](examples/ReadUID/ReadUID.ino).
For Type B, use [NfcLiteTypeB](TYPE_B.md) and the dedicated TypeBBench sketch.
For NFC-F, use [NfcLiteFelicaLiteS](FELICA_LITE_S.md) with one FeliCa Lite-S card.
For NTAG 424 DNA, use [NfcLiteNtag424](NTAG424.md) with Type A and ISO-DEP.
For MF0AES20 and MF0AESH20, use [NfcLiteUltralightAES](ULTRALIGHT_AES.md).
For MIFARE Ultralight EV1, use [NfcLiteUltralightEV1](ULTRALIGHT_EV1.md) with MF0UL11 or MF0UL21.
For NTAG213, NTAG215 and NTAG216, use [NfcLiteNtag21x](NTAG21X.md) with Type 2 pages.

## Interface selection and pull-ups

Remove power before changing the solder jumpers. Close at most one jumper. All three transports share the `NfcLite` API.

| Interface | J1 (I²C) | J2 (SPI) | Host setup |
| --- | --- | --- | --- |
| UART | Open | Open | Cross TX and RX. Use `NfcLiteUART` with a hardware serial port. |
| SPI | Open | Closed | Connect SCK, MOSI, MISO and active-low NSS. Call `SPI.begin(...)` followed by `NfcLiteSPI::begin()`. The default is mode 0 at 1 MHz. |
| I²C | Closed | Open | Connect SDA and SCL. Call `Wire.begin(...)`. The default 7-bit address is `0x28` when ADR0 and ADR1 are left at their onboard pull-down levels. |

**R14 pulls U2 pin 4 up to 3.3 V through 10 kΩ.** This line connects to SL2823 pin 24. R14 holds UART RX idle while the host resets, keeps SPI NSS inactive when undriven, and pulls up I²C SDA. J1 and J2 set the interface on separate pins.

**I²C also needs an SCL pull-up.** R13 is unpopulated by default. Check the pull-ups on the host and other devices. A host with 4.7 kΩ pull-ups on both lines gives about 3.2 kΩ on SDA in parallel with R14 and 4.7 kΩ on SCL. Check rise time and low-level current for the actual bus. See [TI's I²C pull-up calculation](https://www.ti.com/lit/an/slva689/slva689.pdf).

## Examples

| Sketch | What it does |
| --- | --- |
| [ReadUID](examples/ReadUID/ReadUID.ino) | Runs the self-test and prints Type A or ISO 15693 identification data. Read-only. |
| [VerifyLoop](examples/VerifyLoop/VerifyLoop.ino) | Starts read-only. Send `w` to bind to one UID and repeatedly save block 4, write random data, compare it and restore the block. Send `s` to stop. The LED turns green on success. A missing or different tag or a failed comparison stops writes and turns the LED off. |
| [SlixBench](examples/SlixBench/SlixBench.ino) | The [SLIX guide](ICODE_SLIX.md) covers backup, inventory, block protection, Type 5 NDEF, AFI, DSFID and EAS verification with recovery. |
| [DnaBench](examples/DnaBench/DnaBench.ino) | Waits for commands. Supports backups, signatures, Type 5 NDEF, counters, EAS and optional AES provisioning. See the [DNA guide](ICODE_DNA.md). |
| [DesfireBench](examples/DesfireBench/DesfireBench.ino) | Inspects DESFire cards, checksums public files and reads Type 4 NDEF metadata. The optional [host test](DESFIRE.md) uses a disposable application and can consume free memory even after deletion. |
| [Ntag424Bench](examples/Ntag424Bench/Ntag424Bench.ino) | Reads NTAG 424 DNA metadata. The [host tool](NTAG424.md) verifies the NXP signature, backs up files and runs reversible NDEF and AES tests. |
| [FelicaLiteSBench](examples/FelicaLiteSBench/FelicaLiteSBench.ino) | The [host tool](FELICA_LITE_S.md) compares individual and grouped reads, tests user blocks and Type 3 NDEF, then restores the original data. Writes and restores increase the permanent WCNT counter. |
| [UltralightAESBench](examples/UltralightAESBench/UltralightAESBench.ino) | The [host tool](ULTRALIGHT_AES.md) verifies the AES family signature, compares pages and counters, and runs transport authentication and reversible page and NDEF tests. |
| [UltralightEV1Bench](examples/UltralightEV1Bench/UltralightEV1Bench.ino) | The [host tool](ULTRALIGHT_EV1.md) verifies EV1 signatures, compares counter and tearing status, backs up pages and runs reversible page and NDEF tests. |
| [Ntag21xBench](examples/Ntag21xBench/Ntag21xBench.ino) | The [host tool](NTAG21X.md) checks NXP signatures, compares READ with FAST_READ and tests user pages and NDEF on NTAG213, NTAG215 and NTAG216. Each round restores and verifies the original image. |
| [TypeBBench](examples/TypeBBench/TypeBBench.ino) | Reads ATQB or an ST SR UID. [SRT512 tests](TYPE_B.md) include full backups, gain scans and a reversible block 7 test on a blank card. |
| [S50Bench](examples/S50Bench/S50Bench.ino) | Works with the [Python tool](tools/s50_bench.py) for diagnostics, backups, block 4 tests, NDEF, recovery and power tests. Waits for commands. |
| [LPCDIRQ](examples/LPCDIRQ/LPCDIRQ.ino) | Requires IRQ. Calibrates with no tag present, waits for an interrupt or timeout, leaves low-power card detection and polls again. |

**Only write to a test tag you can overwrite.** Keep the tag in place and the power stable. VerifyLoop holds the original block in RAM. Removing the tag or losing power may prevent restoration. Stop the loop when finished to limit EEPROM wear.

## API guide

See [NfcLite.h](src/NfcLite.h), [NfcLiteNdef.h](src/NfcLiteNdef.h) and [NfcLiteDna.h](src/NfcLiteDna.h). Keep the reader, transport and bus objects alive throughout use. Serialize calls to each instance.

| Task | Methods and behavior |
| --- | --- |
| Initialize and diagnose | `begin()` resets the reader, reads its version and tests the FIFO. Turn the RF field off before calling `selfTest()` independently. Use `getChipVersion()`, `lastError()`, `errorName()` and `lastRfError()` for diagnostics. |
| Control registers and RF | `readRegister` and `writeRegister` switch extension pages and return to page 0. Page-select addresses are reserved. Use `reset()` after direct changes that affect driver state. `setReceiveGain(0..7)` sets Type A gain. `setRFField` controls the field. |
| Poll one tag | `poll(Card&)` returns UID, length, ATQA and SAK. `poll(Target&)` tries Type V if Type A gives no response. Give `readPassiveTargetID(0, uid, &length, timeoutMs)` a 10-byte buffer. Timeout is checked between attempts. Zero means one attempt. `setPassiveActivationRetries` sets additional retries, with 255 governed by the timeout. |
| Poll cooperatively | Call `startPassiveTargetIDDetection()`, then `pollStep()` until Found, Empty or Failed. Read `card()` on Found. Each step performs at most one register access, which can still wait for UART. `inRelease()` cancels polling and turns off the field. |
| Enumerate Type A cards | `listCards(cards, capacity)` follows collision bits and uses HLTA and REQA. Check errors even if it returns some cards. Enumerated cards are halted. Reselect and compare UIDs before use. Identical UIDs cannot distinguish two cards. |
| Authenticate S50 | Use `authenticate(block, Key::A, key)` or `Key::B`, or `mifareclassic_AuthenticateBlock(uid, length, block, keyNumber, key)` with 0 for A and 1 for B. Supply a known six-byte key. Reselect and check the UID when changing sectors. |
| Access S50 blocks | `mifareclassic_ReadDataBlock` and `mifareclassic_WriteDataBlock` use absolute blocks 0–63 and 16-byte buffers. `readSector` reads the three data blocks of an authenticated sector. `writeVerified` checks both ACKs and reads back. Normal writes reject sector 0 and all sector trailers. Geometry helpers cover 4K boundaries. Read/write support is limited to S50. |
| Exchange raw frames | `transceive` exchanges one byte-aligned Type A frame of up to 64 bytes with optional hardware CRC. Authenticate again afterward. Raw frames bypass block write guards. PN532 host commands, SAM and card emulation are outside the scope of this library. |
| Inspect DESFire | [NfcLiteDesfire](DESFIRE.md) supports ISO-DEP activation, chained responses, version and memory queries, applications, file settings, plain reads and Type 4 metadata. |
| Use NTAG 424 DNA | [NfcLiteNtag424](NTAG424.md) supports static Type 4 NDEF, file and key metadata, Read_Sig, EV2First and AES Full access to the proprietary file on ESP32. |
| Use FeliCa Lite-S | [NfcLiteFelicaLiteS](FELICA_LITE_S.md) polls NFC-F, reads IDm, PMm and system information, verifies user block writes and updates Type 3 NDEF messages up to 208 bytes. [MAC_A authentication](FELICA_MAC.md) supports known-key verification, authenticated reads and writes, and a diagnostic for cards with unknown keys. |
| Use Ultralight AES | [NfcLiteUltralightAES](ULTRALIGHT_AES.md) supports Type 2 pages, NDEF, counters, signatures and VCSL. ESP32 adds three-pass AES authentication and CMAC messaging. |
| Use Ultralight EV1 | [NfcLiteUltralightEV1](ULTRALIGHT_EV1.md) supports page I/O, NDEF, three counters, tearing flags, VCSL, signatures and password verification. PN532-style page methods also work on a selected EV1. |
| Use NTAG21x | [NfcLiteNtag21x](NTAG21X.md) supports page I/O, Type 2 NDEF, counters, original signatures and password verification. Use `mifareultralight_ReadPage` and `mifareultralight_WritePage` on a selected NTAG213/215/216. |
| Use NFC-V | Single-slot inventory, UID masks, AFI filtering, system information, verified writes, batched reads, security status, AFI/DSFID, Select, Stay Quiet and Reset to Ready. UIDs are stored with E0 first. Standard block commands use 8-bit addresses, 1–32 bytes per block and Option=0. |
| Use ICODE SLIX | [NfcLiteSlix](ICODE_SLIX.md) checks the UID and 28-block layout, verifies user memory writes, reads and writes NDEF, and supports EAS, AFI, DSFID and known-password presentation. |
| Use ICODE DNA | Read or write user memory, counters, EAS, identity data and Type 5 NDEF. ESP32 supports tag and mutual authentication. Review the [provisioning and permanent lock warnings](ICODE_DNA.md) first. |
| Manage power | `powerDown`, `wakeup`, `setIRQ`, `irqStatus`, `startLPCD(period, sensitivity)` and `stopLPCD`. The period is a register value. Calibration averages four ADC samples. Tune sensitivity with the antenna in its final environment. Only set a flag in the interrupt handler. |

## S50 NDEF

The layout follows [NXP AN1305](https://www.nxp.com/docs/en/application-note/AN1305.pdf) and the MAD1 directory in [AN10787](https://www.nxp.com/docs/en/application-note/AN10787.pdf). Sector 1 is the only NFC sector, with AID E103. All other directory entries are zero. Its 48 bytes hold one short record TLV. Supported records include empty, UTF-8 text and URI. A two-byte language code leaves **39 bytes** for text. A URI can store a prefix code and up to 41 suffix bytes. Other directory layouts, multiple records and cross-sector messages are unsupported.

1. `NfcLiteNdef::backup` requires an empty directory, factory test keys for both sectors and access bytes plus GPB of `FF 07 80 69`. It authenticates with Key A and checks Key B against the readable trailer. Keep the backup private because it contains keys and tag data.
2. `format` checks the UID and complete backup before changing the directory, data, keys and access bits in blocks 1–7. Manufacturer block 0 is preserved. Trailer 3 uses `78 77 88 C1` and trailer 7 uses `7F 07 88 40`. The default Key B is retained **for bench testing only**.
3. Pass the target card to `writeText`, `writeURI` and `read`. Writes clear the message first and commit the final length after writing subsequent blocks. URI prefix 4 means `https://`.
4. `restore` recognizes the original layout and the library's test layout. It restores and verifies one sector at a time. Power loss during a trailer write can make recovery impossible.

[Build instructions, test commands and hardware coverage](TESTING.md)
