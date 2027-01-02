#pragma once
#include "NfcLiteType2.h"

// MIFARE Ultralight EV1 MF0UL11/21 and high-capacitance variants.
// No increment, OTP, lock or configuration writes.
class NfcLiteUltralightEV1 : public NfcLiteType2 {
public:
  explicit NfcLiteUltralightEV1(NfcLite &reader) : NfcLiteType2(reader,Family::Ultralight) {}
  bool readCounter(uint8_t index,uint32_t &value) { return counter(index,value); }
  // Returns the raw flag. Only 0xBD indicates a completed counter update.
  bool checkTearingEvent(uint8_t index,uint8_t &flag);
  bool virtualCardSelect(const uint8_t (&iid)[16],const uint8_t (&capabilities)[4],
                         uint8_t &vctid);
};
