#pragma once
#include "NfcLiteDesfire.h"

// NTAG 424 DNA, ISO-DEP at 106 kbit/s. One tag in the field.
class NfcLiteNtag424 {
public:
  using Error=NfcLiteDesfire::Error;
  struct File {
    uint8_t raw[40], length;
    uint16_t size() const { return raw[4] | (uint16_t(raw[5])<<8); }
    bool sdm() const { return (raw[1]&0x40)!=0; }
    bool plain() const { return length==7 && raw[1]==0; }
    bool freeRead() const { return (raw[2]>>4)==14 || (raw[3]>>4)==14; }
    bool freeWrite() const { return (raw[2]>>4)==14 || (raw[3]&15)==14; }
  };
  struct Info {
    NfcLite::Card card;
    uint8_t version[29], versionLength;
    File files[3]; // CC, NDEF and proprietary
    bool fixedUid() const;
  };
  explicit NfcLiteNtag424(NfcLite &reader) : dep_(reader) {}
  ~NfcLiteNtag424() { clearSession(); }
  bool activate();
  bool release() { clearSession(); return dep_.release(); }
  const Info &info() const { return info_; }
  uint16_t status() const { return dep_.status(); }
  Error lastError() const { return dep_.lastError(); }
  bool keyVersion(uint8_t slot,uint8_t &value);
  bool readSignature(uint8_t (&signature)[56]);
  // Plain files only. SDM reads would change the tag's counter.
  bool readData(uint8_t file,uint16_t offset,uint8_t *data,size_t length);
  bool readBinary(uint8_t file,uint16_t offset,uint8_t *data,size_t length);
  bool writeNdefBytes(const uint8_t (&uid)[7],uint16_t offset,const uint8_t *data,size_t length);
  bool readNdef(uint8_t *message,size_t capacity,size_t &length);
  bool writeNdef(const uint8_t (&uid)[7],const uint8_t *message,size_t length);

  // ESP32 AES EV2First. Supply a fresh, unpredictable 16-byte RndA on each call.
  using Block=uint8_t[16];
  bool authenticate(uint8_t slot,const Block &key,const Block &rndA);
  bool readSecure(uint8_t offset,uint8_t *data,size_t length);
  bool writeSecure(const uint8_t (&uid)[7],uint8_t offset,const uint8_t *data,size_t length);
private:
  NfcLiteDesfire dep_;
  Info info_={};
  bool active_=false;
  struct Session {
    Block enc,mac;
    uint8_t ti[4],slot;
    uint16_t counter;
  } session_={};
  bool secure_=false;
  void clearSession();
  bool secureTransfer(uint8_t offset,uint8_t *out,const uint8_t *in,size_t length);
  bool abortSession(Error error) { clearSession(); return dep_.stop(error); }
  bool iso(const uint8_t *cmd,uint8_t len,uint8_t *data=nullptr,size_t size=0);
  bool readable(uint8_t file,uint16_t offset,uint8_t *data,size_t length);
  bool reject(Error error=Error::Argument) { dep_.sw_=0; return dep_.fail(error); }
};
