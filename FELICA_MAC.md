# FeliCa Lite-S MAC authentication

[NfcLiteFelicaMac](src/NfcLiteFelicaMac.h) extends the [Lite-S driver](FELICA_LITE_S.md) with the MAC_A procedures in the [Sony FeliCa Lite-S User's Manual](https://www.sony.net/Products/felica/business/tech-support/data/fls_usmnl_1.4e.pdf), sections 5.1, 5.2 and 5.4. Use this protocol for interoperability with Lite-S cards. The transmitted data remains readable. MAC_A provides integrity and authentication with a shared key.

| What you have | What you can check |
| --- | --- |
| ESP32-S3 alone | `vectors` checks the two-key Triple DES implementation against known answers. No radio commands are sent. |
| One readable card, unknown CK | `mac` and `mac424` exercise the card's volatile challenge and MAC generation. The card's identity remains unverified. |
| A trusted snapshot and its known card key (CK) | `auth` verifies the card on the host using MAC_A. The card key stays on the computer. |
| A known key on the reader | The Arduino API authenticates the card, verifies reads and supports explicit reader authentication and authenticated writes. |

**Keep the original CK.** Reading the key block cannot recover it. A zero key version does not specify the key value. The tools never write CK, key version, memory configuration or permission bits. Do not run the issuance steps of Sony's test procedure on a card that must be preserved.

## Test without changing persistent data

Follow the [UART setup](FELICA_LITE_S.md#run-the-uart-bench) and upload [FelicaLiteSBench](examples/FelicaLiteSBench/FelicaLiteSBench.ino) from version 0.13.0 or later. Close the serial monitor and run one command at a time with a single tag.

```powershell
python -m pip install pyserial "ecdsa>=0.19.1"
$save = Join-Path $HOME 'lite-s-mac.snapshot'
python tools/felica_lite_s_bench.py COM8 vectors
python tools/felica_lite_s_bench.py COM8 backup $save
python tools/felica_lite_s_bench.py COM8 mac $save
python tools/felica_lite_s_bench.py COM8 mac424 $save
python tools/felica_lite_s_bench.py COM8 verify $save
```

The diagnostic checks the exact snapshot, including WCNT. It writes two independent 16-byte challenges to volatile RC (block `80`). For each challenge it reads each of the following five combinations twice.

- ID with legacy MAC (`81`)
- ID with MAC_A (`91`)
- ID and key version with MAC_A
- ID and WCNT with MAC_A
- S_PAD0 and S_PAD1 with MAC_A

The program checks the public data, reserved bytes, repeatability and changes between challenges. It cycles the field and checks all 400 bytes again. A successful diagnostic explicitly reports that no key verification was performed. A device that generates consistent responses can pass these checks without possessing the expected CK.

## Authenticate with a known key on the computer

Use a trusted snapshot from enrollment and a matching local key file. A fresh backup of an unknown card carries no assurance of identity. The bench requires the current public snapshot to match exactly, including the counter. Protected layouts that prevent a complete snapshot require the Arduino API.

```powershell
python -m pip install pycryptodome
$ck = Join-Path $HOME 'keys/lite-s.key'
python tools/felica_lite_s_bench.py COM8 auth $save --key-file $ck
```

The file contains 16 raw bytes or 32 hexadecimal digits, in CK block order. Keep it outside the repository and restrict access. The host requires distinct effective DES key halves. A fresh RC is sent over USB. The ESP32 returns a single ID, CKV and MAC_A response. Python verifies the MAC and expected identity, then compares the image after the field cycle. Only the host reports authentication success. The LED remains off for this command. Use a trusted USB connection and keep packet traces private.

## Authenticate in Arduino

Supply the expected IDm, a trusted copy of block `82`, the 16-byte CK in card order and a secure random generator. Generate all 16 challenge bytes freshly on every call. Return false from the generator if entropy is unavailable. Avoid static challenges and Arduino `random()`. Keep keys out of sketches, example files and logs.

```cpp
#include <NfcLiteFelicaMac.h>

bool readTrustedBlock(NfcLite &reader, const NfcLiteFelicaMac::Idm &idm,
                      const NfcLiteFelicaMac::Block &id, const NfcLiteFelicaMac::Block &ck,
                      NfcLiteFelicaMac::Random fresh, NfcLiteFelicaMac::Block &out) {
  NfcLiteFelicaLiteS tag(reader);
  NfcLiteFelicaMac mac(tag);
  bool ok = tag.poll() && mac.authenticate(idm, id, ck, fresh)
                       && mac.readVerified(1, out);
  return reader.inRelease() && ok;
}
```

Call `reader.begin()` first. The example uses internal authentication only. Keep the card selected for further operations. Always end the RF session, including on failure. The MAC object's destructor clears local session data. Release the field explicitly to clear card-side volatile state.

| Method | Behavior |
| --- | --- |
| `authenticate(idm, id, ck, fresh)` | Checks IDm, writes RC, derives a session key and verifies the MAC_A over the ID and CKV block list and their contents. Compares the trusted ID block. |
| `authenticateReader()` | Verifies MC, STATE, ID and WCNT. Requires prior internal authentication and MC byte 12 equal to 1. Writes STATE with MAC_A and checks STATE and the incremented WCNT. |
| `readVerified(block, out)`, `readVerified(first, second, a, b)` | Returns data only after MAC_A verification. The module's FIFO holds up to two data blocks plus one authenticator in the same response. |
| `writeVerified(block, data)` | Restricts the target to S_PAD0–13. Checks permissions, CRC, prior content and WCNT. Sends the data and MAC_A together, then authenticates the readback and checks WCNT. Skips equal data. |
| `authenticated()`, `mutual()`, `release()` | Inspect the current session or clear it and release the field. A MAC error, lost reply, new selection or replacement challenge invalidates the session. |
| `requestProof(idm, rc, reply)` | Returns an unverified ID, CKV and MAC_A for an external verifier. The caller must verify it using a fresh challenge and trusted credentials. |

**Reader authentication and data writes have permanent side effects.** The authenticated STATE update and changed S_PAD writes each consume a WCNT increment. Changing MC byte 12 to enable reader authentication is irreversible. This library never enables it. A lost write acknowledgment is ambiguous. Inspect the card before deciding whether a recovery is needed. The command is never replayed automatically. MAC_A reads use the card's current session. Start a fresh session when freshness matters.

The default ESP32 backend uses mbedTLS DES when enabled. The tested stock Arduino ESP32 3.3.8 core uses the existing [ESP-IDF 5.5 supplicant 3DES implementation](https://github.com/espressif/esp-idf/blob/v5.5.4/components/wpa_supplicant/src/crypto/des_i.h) through its version-specific internal interface. Other platforms can supply a two-key TDEA encryption callback to the constructor and `selfTest()`. The callback takes a 16-byte key and one 8-byte block in cipher order. It must support the public known-answer fixtures for the self-test. With no backend, cryptographic verification fails.

## Validation

| Environment | Result |
| --- | --- |
| ESP32-S3 | Three Sony table 6-12 MAC_A read vectors plus synthetic legacy MAC, MAC_A read and MAC_A write vectors passed in RAM. |
| Lite-S card with ELECHOUSE NFC Lite over UART | Both NFC-F rate settings passed. The ID, CKV and MAC_A reply was also checked through the external verifier transport. All 400 captured bytes including WCNT matched after RF power cycling. No original CK was available. Card authentication, reader authentication and authenticated writes were therefore not established on this card. |
| Windows CNG and scripted card | Internal and mutual authentication, authenticated reads and writes, incorrect key, altered data, lost write acknowledgment and stale session handling passed. |
| Python and synthetic replies | Host verification accepted the known fixture and rejected changed challenges, keys, identity data, MACs and malformed replies. |
