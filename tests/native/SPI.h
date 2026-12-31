#pragma once
#include "Arduino.h"
#include <cassert>
#include <vector>
constexpr int SPI_MODE0=0, MSBFIRST=1;
struct SPISettings {
  SPISettings(uint32_t hz,int order,int mode) {
    assert(hz==1000000 && order==MSBFIRST && mode==SPI_MODE0);
  }
};
struct SPIClass {
  std::vector<uint8_t> tx;
  void beginTransaction(SPISettings) { assert(testCS==HIGH); tx.clear(); }
  uint8_t transfer(uint8_t b) { assert(testCS==LOW); tx.push_back(b); return 0x82; }
  void endTransaction() { assert(testCS==HIGH && tx.size()==2); }
};
