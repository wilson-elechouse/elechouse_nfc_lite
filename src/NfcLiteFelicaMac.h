#pragma once
#include "NfcLiteFelicaLiteS.h"

// One selected Lite-S per session. Keep the reader and tag alive until release().
class NfcLiteFelicaMac {
public:
  using Tag=NfcLiteFelicaLiteS;
  using Block=Tag::Block;
  using Idm=Tag::Idm;
  // Encrypt one 8-byte block using two-key TDEA in conventional cipher byte order.
  using Encrypt=bool (*)(const uint8_t *key16,const uint8_t *input8,uint8_t *output8);
  // Fill all 16 bytes with a fresh cryptographically secure random challenge.
  using Random=bool (*)(Block &rc);
  static bool platformEncrypt(const uint8_t *key16,const uint8_t *input8,uint8_t *output8);
  explicit NfcLiteFelicaMac(Tag &tag,Encrypt encrypt=platformEncrypt)
      : tag_(tag),encrypt_(encrypt) {}
  ~NfcLiteFelicaMac() { clear(); }
  NfcLiteFelicaMac(const NfcLiteFelicaMac&)=delete;
  NfcLiteFelicaMac& operator=(const NfcLiteFelicaMac&)=delete;

  static bool selfTest(Encrypt encrypt=platformEncrypt);
  // No CK is used here. This checks card responses only and never authenticates.
  bool checkResponses(const Tag::Image &expected,const Block &a,const Block &b);
  // For an external verifier. This raw reply is untrusted until the host checks it.
  bool requestProof(const Idm &idm,const Block &rc,uint8_t (&reply)[48]);
  // Expected ID (block 82h) and CK are in card byte order. CK is never sent.
  bool authenticate(const Idm &idm,const Block &expectedId,const Block &ck,Random random);
  // Explicit opt-in. Requires MC[12]==1 and consumes a permanent WCNT increment.
  bool authenticateReader();
  // Every successful read verifies MAC_A before copying data to the caller.
  bool readVerified(uint8_t block,Block &out);
  bool readVerified(uint8_t first,uint8_t second,Block &a,Block &b);
  // One S_PAD only. Writes can advance WCNT and alter existing NDEF data.
  bool writeVerified(uint8_t block,const Block &data);
  bool authenticated() const;
  bool mutual() const { return authenticated() && mutual_; }
  bool release();

private:
  using Error=NfcLite::Error;
  Tag &tag_;
  Encrypt encrypt_;
  Block sessionKey_={},id_={};
  uint8_t iv_[8]={};
  uint32_t selection_=0,challenge_=0;
  bool valid_=false,mutual_=false;
  void clear();
  bool fail(Error error);
  bool challenge(const Idm &idm,const Block &rc);
  bool readFrame(uint8_t first,uint8_t second,bool legacy,uint8_t *response);
  bool checked(uint8_t first,uint8_t second,uint8_t *response);
  bool writeMac(uint8_t block,const Block &data,const uint8_t *wcnt);
};
