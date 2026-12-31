#pragma once
#include "Arduino.h"
#include <cassert>
#include <vector>
struct TwoWire {
  std::vector<uint8_t> tx;
  uint8_t status=0, count=1;
  void beginTransmission(uint8_t addr) { assert(addr==0x28); tx.clear(); }
  size_t write(uint8_t b) { tx.push_back(b); return 1; }
  uint8_t endTransmission(bool stop=true) { assert(tx.size()==(stop?2:1)); return status; }
  uint8_t requestFrom(uint8_t addr,uint8_t n) { assert(addr==0x28 && n==1); return count; }
  int read() { return 0x82; }
};
