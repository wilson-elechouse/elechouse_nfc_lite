#pragma once
#include <Arduino.h>

// Each transport transfers one register. Page selection belongs to the reader.
class NfcLiteBus {
public:
  virtual ~NfcLiteBus() {}
  virtual bool read(uint8_t address, uint8_t &value) = 0;
  virtual bool write(uint8_t address, uint8_t value) = 0;
};

class NfcLiteUART : public NfcLiteBus {
public:
  explicit NfcLiteUART(Stream &port, uint16_t timeoutMs = 25)
      : port_(port), timeout_(timeoutMs) {}

  bool read(uint8_t address, uint8_t &value) override {
    return send(address | 0x80, nullptr, value);
  }
  bool write(uint8_t address, uint8_t value) override {
    uint8_t echo;
    return send(address, &value, echo) && echo == address;
  }

private:
  Stream &port_;
  uint16_t timeout_;
  bool send(uint8_t address, const uint8_t *value, uint8_t &reply) {
    // The module starts replying before the second TX byte finishes. Never flush RX.
    for (uint8_t n = 0; n < 64 && port_.available(); ++n) port_.read();
    if (port_.available() || port_.write(address) != 1) return false;
    if (value && port_.write(*value) != 1) return false;
    port_.flush();  // Arduino HardwareSerial waits for TX completion
    delay(1);
    const uint32_t started = millis();
    while (!port_.available()) {
      if (millis() - started >= timeout_) return false;
      delay(1);
    }
    const int b = port_.read();
    if (b < 0) return false;
    reply = uint8_t(b);
    return true;
  }
};
