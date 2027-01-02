#include "NfcLite.h"

bool NfcLite::setIRQ(bool enabled, bool activeLow) {
  if (polling_) return fail(Error::Busy);
  uint8_t mask = (activeLow ? 0x80 : 0) | (enabled ? 0x33 : 0);
  if (!wr(4,0x7F) || !wr(5,0x7F) || !wr(2,mask) || !wr(3,0x80)) return false;
  irqMask_ = mask;
  return ok();
}
bool NfcLite::irqStatus(uint8_t &com, uint8_t &div) {
  return rd(4,com) && rd(5,div) && ok();
}
bool NfcLite::powerDown() {
  return inRelease() && writeRegister(0x67,0) && writeRegister(0x4E,0) &&
         writeRegister(0x82,0) && writeRegister(0x86,1) && writeRegister(0x8A,0) &&
         writeRegister(0x8B,0xFF) && writeRegister(0x8D,0) && wr(1,0x10);
}
bool NfcLite::wakeup() {
  // A sleeping UART may miss the echo on the first access.
  wr(1,0);
  delay(2);
  return begin();
}
bool NfcLite::startLPCD(uint8_t period, uint8_t sensitivity) {
  if (!period || !sensitivity || sensitivity > 0x7F) return fail(Error::Argument);
  if (!inRelease()) return false;
  baseline_ = 0;
  delay(2);
  if (!wr(1,6)) return false;
  delay(10);
  uint8_t value;
  if (!readRegister(0x4E,value)) return false;
  if (!(value & 0x80)) return fail(Error::Calibration);

  // Use the fixed AGC setting for NFC Lite low-power card detection.
  if (!wr(3,0xE0) || !wr(4,0x7F) || !wr(5,0x7F) || !wr(0x15,0) ||
      !wr(0x28,0x3F) || !wr(0x29,0x3F) || !writeRegister(0x61,0x10) ||
      !writeRegister(0x5F,0x84) || !setRFField(true)) return false;
  delay(5);
  if (!readRegister(0x65,value) || !writeRegister(0x65,value & 0x7F) ||
      !writeRegister(0x66,0) || !writeRegister(0x86,0x13) ||
      !writeRegister(0x82,0xFF) || !writeRegister(0x83,0x50)) return false;
  uint16_t sum = 0;
  for (uint8_t i=0; i<4; ++i) {
    if (!writeRegister(0x81,1)) return false;
    delay(1);
    if (!readRegister(0x84,value)) return false;
    sum += value;
  }
  baseline_ = uint8_t((sum+2) / 4);
  if (baseline_ <= sensitivity || baseline_ > 0x80) {
    if (!reset()) return false;
    return fail(Error::Calibration);
  }
  if (!writeRegister(0x86,0x11) || !writeRegister(0x8E,baseline_+sensitivity) ||
      !writeRegister(0x8F,baseline_-sensitivity) || !writeRegister(0x90,sensitivity) ||
      !writeRegister(0x91,0x2C) || !writeRegister(0x8A,2) ||
      !writeRegister(0x8B,period) || !writeRegister(0x8D,2) || !wr(1,0x10)) return false;
  active_ = false;
  return ok();
}
bool NfcLite::stopLPCD(uint8_t &adc, uint8_t &irq) {
  wr(1,0);
  delay(2);
  if (!rd(5,irq) || !readRegister(0x84,adc)) return false;
  return begin();
}
