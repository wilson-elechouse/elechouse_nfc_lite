// Requires a separate IRQ connection. Calibrate with the antenna empty.
#include <NfcLite.h>
constexpr int IRQ_PIN = 4; // choose the pin actually wired to IRQ
NfcLiteUART bus(Serial1);
NfcLite nfc(bus);
volatile bool triggered = false;
void onIRQ() { triggered = true; }

void setup() {
  Serial.begin(115200);
  Serial1.begin(9600, SERIAL_8N1, 13, 10);
  pinMode(IRQ_PIN, INPUT_PULLUP);
  attachInterrupt(digitalPinToInterrupt(IRQ_PIN), onIRQ, FALLING);
}
void loop() {
  if (!nfc.begin() || !nfc.setIRQ(false)) {
    Serial.println(nfc.errorName());
    delay(1000);
    return;
  }
  Serial.println("Remove all tags for baseline calibration");
  delay(3000);
  triggered = false;
  if (!nfc.startLPCD()) {
    Serial.println(nfc.errorName());
    nfc.wakeup();
    return;
  }
  uint32_t start = millis();
  while (!triggered && digitalRead(IRQ_PIN) && millis()-start < 15000) delay(5);
  uint8_t adc, irq;
  if (!nfc.stopLPCD(adc,irq)) {
    Serial.println(nfc.errorName());
    return;
  }
  Serial.printf("baseline=%u sample=%u irq=%02X\n",nfc.baseline(),adc,irq);
  if (irq & 0x60) {
    NfcLite::Card c;
    if (nfc.poll(c)) {
      NfcLite::PrintHex(Serial,c.uid,c.length);
      Serial.println();
    }
    nfc.inRelease();
  }
}
