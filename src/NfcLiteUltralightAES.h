#pragma once
#include "NfcLiteType2.h"

// MF0AES20 / MF0AESH20 with a fixed seven-byte UID.
class NfcLiteUltralightAES : public NfcLiteType2 {
public:
  using Block=uint8_t[16];
  enum class Key : uint8_t { DataProtection=0, UidRetrieval=1 };
  enum class Messaging : uint8_t { Plain, Mac };

  explicit NfcLiteUltralightAES(NfcLite &reader) : NfcLiteType2(reader,Family::Aes) {}
  ~NfcLiteUltralightAES() override { clearSession(); }
  NfcLiteUltralightAES(const NfcLiteUltralightAES &)=delete;
  NfcLiteUltralightAES &operator=(const NfcLiteUltralightAES &)=delete;

  bool readSignature(uint8_t (&signature)[48]);
  bool readCounter(uint8_t index,uint32_t &value) { return counter(index,value); }
  bool virtualCardSelect(const uint8_t (&iid)[16],const uint8_t (&capabilities)[4],uint8_t &vctid);
  // Supply a known key, a fresh unpredictable RndA and the tag's configured mode.
  // A failed attempt may consume a permanent attempt on provisioned tags.
  bool authenticate(Key slot,const Block &key,const Block &rndA,Messaging mode);
  static bool selfTest(); // ESP32, published NXP AN13452 examples, no RF commands
private:
  Block macKey_={};
  uint16_t sequence_=0;
  bool mac_=false,session_=false;
  void clearSession() override;
  bool macActive() const override { return mac_; }
  bool abortSession(NfcLite::Error error);
  bool exchange(const uint8_t *tx,uint8_t count,uint8_t *out,uint8_t size) override;
};
