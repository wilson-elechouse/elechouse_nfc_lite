#pragma once
#include "NfcLiteBus.h"
#include <Wire.h>

class NfcLiteI2C : public NfcLiteBus {
public:
  explicit NfcLiteI2C(TwoWire &wire, uint8_t address = 0x28)
      : wire_(wire), address_(address) {}
  bool read(uint8_t reg, uint8_t &value) override {
    wire_.beginTransmission(address_);
    const bool sent = wire_.write(reg) == 1;
    if (wire_.endTransmission(false) || !sent) return false;
    if (wire_.requestFrom(address_, uint8_t(1)) != 1) return false;
    const int b = wire_.read();
    if (b < 0) return false;
    value = uint8_t(b);
    return true;
  }
  bool write(uint8_t reg, uint8_t value) override {
    wire_.beginTransmission(address_);
    const bool sent = wire_.write(reg) == 1 && wire_.write(value) == 1;
    return wire_.endTransmission() == 0 && sent;
  }
private:
  TwoWire &wire_;
  uint8_t address_;
};
