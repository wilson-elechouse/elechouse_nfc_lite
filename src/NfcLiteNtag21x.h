#pragma once
#include "NfcLiteType2.h"

class NfcLiteNtag21x : public NfcLiteType2 {
public:
  explicit NfcLiteNtag21x(NfcLite &reader) : NfcLiteType2(reader,Family::Ntag) {}
  bool readCounter(uint32_t &value) { return counter(2,value); }
};
