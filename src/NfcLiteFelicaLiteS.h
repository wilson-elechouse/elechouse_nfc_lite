#pragma once
#include "NfcLite.h"

// Sony FeliCa Lite-S (RC-S966). See NfcLiteFelicaMac for authenticated I/O.
class NfcLiteFelicaLiteS {
public:
  using Block=uint8_t[16];
  using Idm=uint8_t[8];
  enum class Rate : uint8_t { K212, K424 };
  struct Card {
    Idm idm;
    uint8_t pmm[8];
    uint16_t systemCode;
  };
  struct Image {
    Idm idm;
    uint8_t pmm[8];
    Block user[14],reg,id,device,service,system,keyVersion,mc,wcnt,state,crc;
    uint32_t counter() const;
    bool writable(uint8_t block) const;
    bool ndef(size_t &length,size_t &capacity) const;
  };

  explicit NfcLiteFelicaLiteS(NfcLite &reader) : n_(reader) {}
  // Use 0x88B4 for Lite-S, 0x12FC for Type 3 or 0xFFFF for a wildcard.
  bool poll(uint16_t system=0x88B4,Rate rate=Rate::K212,uint8_t gain=5);
  bool release();
  const Card &card() const { return card_; }
  uint16_t status() const { return status_; }
  bool performance(uint16_t &value);
  bool readBlock(uint8_t block,Block &data);
  bool readBlocks(const uint8_t *blocks,uint8_t count,uint8_t *data,size_t capacity);
  bool snapshot(Image &image,bool single=false);
  bool readNdef(uint8_t *message,size_t capacity,size_t &length);
  // Each changed block, including a restore, can advance the permanent write counter.
  bool writeVerified(const Idm &uid,uint8_t block,const Block &data);
  bool writeNdef(const Idm &uid,const uint8_t *message,size_t length);
  // Apply changes only if the current card still matches before. Marker 0x0F is
  // used only for an NDEF update or recovery of an interrupted NDEF update.
  bool update(const Image &before,const uint8_t *user,size_t size,bool ndefUpdate);
private:
  friend class NfcLiteFelicaMac;
  uint32_t challengeId_=0;
  using Error=NfcLite::Error;
  NfcLite &n_;
  Card card_={};
  uint32_t session_=0;
  Rate rate_=Rate::K212;
  uint16_t status_=0;
  bool selected_=false;
  bool current();
  bool exchange(const uint8_t *cmd,uint8_t size,uint8_t reply);
  bool put(uint8_t block,const uint8_t *data);
  bool fail(Error error) { return n_.fail(error); }
};
