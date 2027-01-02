#pragma once
#include "NfcLite.h"

// ICODE SLIX (SL2S2002 / SL2S2102). All I/O is bound to one inventoried UID.
class NfcLiteSlix {
public:
  using Tag=NfcLite::TagV;
  using Block=uint8_t[4];
  using Password=uint8_t[4];
  using User=uint8_t[112];
  struct Image {
    uint8_t uid[8],flags,ic,dsfid,afi,locks[28];
    User user;
    uint8_t alarm; // 1 = 32-byte EAS reply, 0 = silent with an otherwise responsive tag
    bool ndef(uint8_t &length,uint8_t &capacity) const;
  };
  explicit NfcLiteSlix(NfcLite &reader,const Tag &tag): n_(reader),tag_(tag) {}
  bool identify(NfcLite::VSystemInfo &info);
  bool snapshot(Image &image,bool compareSingles=false);
  bool read(uint8_t first,uint8_t count,uint8_t *data,size_t capacity);
  bool inventoryRead(uint8_t first,uint8_t count,uint8_t *data,size_t capacity);
  bool write(uint8_t block,const Block &data);
  bool writeBlocks(uint8_t first,uint8_t count,const uint8_t *data,size_t size,uint8_t &completed);
  bool readNdef(uint8_t *data,size_t capacity,uint8_t &length);
  bool formatNdef();
  bool writeNdef(const uint8_t *data,size_t length);
  bool writeText(const char *text,const char *language="en");
  bool writeURI(uint8_t prefix,const char *suffix);
  // Only the 112 user bytes can be replaced. The caller owns the recovery journal.
  bool replaceUser(const User &before,const User &after);
  bool writeAFI(uint8_t value);
  bool writeDSFID(uint8_t value);
  bool easAlarm(uint8_t (&sequence)[32],bool &responded);
  bool setEas(bool enabled);
  bool getRandom(uint8_t (&random)[2]);
  // Present a known password in transmission order for the current RF session.
  // This never changes a password or permanently enables protection.
  bool presentPassword(const Password &password);
private:
  using Error=NfcLite::Error;
  NfcLite &n_;
  const Tag tag_;
  bool bad(Error error) { return n_.fail(error); }
  bool metadata(bool afi,uint8_t value);
  bool check();
};
