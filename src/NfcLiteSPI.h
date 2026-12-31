#pragma once
#include "NfcLiteBus.h"
#include <SPI.h>

class NfcLiteSPI : public NfcLiteBus {
public:
  NfcLiteSPI(SPIClass &spi, uint8_t cs, uint32_t hz = 1000000)
      : spi_(spi), cs_(cs), settings_(hz, MSBFIRST, SPI_MODE0) {}
  // Call after SPI.begin(...).
  void begin() {
    pinMode(cs_, OUTPUT);
    digitalWrite(cs_, HIGH);
  }
  bool read(uint8_t address, uint8_t &value) override {
    value = transfer((address << 1) | 0x80, 0);
    return true;
  }
  bool write(uint8_t address, uint8_t value) override {
    transfer(address << 1, value);
    return true;  // SPI has no bus acknowledgement. Use reader.selfTest().
  }
private:
  SPIClass &spi_;
  uint8_t cs_;
  SPISettings settings_;
  uint8_t transfer(uint8_t instruction, uint8_t data) {
    spi_.beginTransaction(settings_);
    digitalWrite(cs_, LOW);
    spi_.transfer(instruction);
    uint8_t b = spi_.transfer(data);
    digitalWrite(cs_, HIGH);
    spi_.endTransaction();
    return b;
  }
};
