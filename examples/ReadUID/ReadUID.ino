// ELECHOUSE NFC Lite UID reader. Read-only, with ESP32-S3 SuperMini pin defaults.
#include <NfcLite.h>
#include <NfcLiteSPI.h>
#include <NfcLiteI2C.h>

NfcLiteUART uart(Serial1);
NfcLiteSPI spi(SPI, 5); // Example CS only. Choose a free GPIO if GPIO5 is wired to RST.
NfcLiteI2C i2c(Wire);
// Select one transport and its matching begin() calls below.
NfcLite reader(uart);

void setup() {
  Serial.begin(115200);
  Serial1.begin(9600, SERIAL_8N1, 13, 10);
  // SPI.begin(); spi.begin(); // for reader(spi)
  // Wire.begin();             // for reader(i2c)
  if (!reader.begin()) {
    Serial.println(reader.errorName());
    while (true) delay(1000);
  }
  Serial.print("ELECHOUSE NFC Lite ready, reader version 0x");
  Serial.println(reader.getChipVersion(), HEX);
}

void loop() {
  NfcLite::Target target;
  if (reader.poll(target)) {
    if (target.protocol == NfcLite::Protocol::A) {
      Serial.print("A UID ");
      NfcLite::PrintHex(Serial, target.a.uid, target.a.length);
      Serial.print(" ATQA ");
      NfcLite::PrintHex(Serial, target.a.atqa, 2);
      Serial.print(" SAK ");
      Serial.println(target.a.sak, HEX);
    } else {
      Serial.print("V UID ");
      NfcLite::PrintHex(Serial, target.v.uid, 8);
      Serial.print(" DSFID ");
      Serial.println(target.v.dsfid, HEX);
    }
  } else if (reader.lastError() != NfcLite::Error::NoCard) {
    Serial.println(reader.errorName());
  }
  reader.inRelease();
  delay(350);
}
