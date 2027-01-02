#pragma once
#include "NfcLite.h"

// Shared NTAG21x and MIFARE Ultralight EV1 commands. Single selected tag, ISO 14443-A at 106 kbit/s.
class NfcLiteType2 {
public:
  using Page=uint8_t[4];
  using Uid=uint8_t[7];
  struct Model {
    uint8_t version[8];
    uint8_t lastUser; // inclusive, user memory starts at page 4
    bool ultralightEV1() const { return lastUser==15 || lastUser==35; }
    uint8_t pages() const { return lastUser==15 ? 20 : lastUser ? lastUser+6 : 0; }
    uint8_t configPage() const { return lastUser ? pages()-4 : 0; }
    uint16_t userBytes() const { return lastUser ? (lastUser-3)*4 : 0; }
    uint16_t ccBytes() const;
    const char *name() const;
  };
  struct Access {
    uint8_t header[16],tail[12]; // pages 0..3 and dynamic locks, CFG0, CFG1
    bool mirrored() const { return (tail[4]&0xC0)!=0; }
    bool counted() const { return (tail[8]&0x10)!=0; }
    uint8_t auth0() const { return tail[7]; }
    uint8_t authLimit() const { return tail[8]&7; }
    bool locked(const Model &model,uint8_t page) const;
  };
  bool select();
  bool attach(); // identify a card already selected by NfcLite::poll()
  const Model &model() const { return model_; }
  bool readSignature(uint8_t (&signature)[32]);
  bool authenticate(const Page &password,const uint8_t (&expectedPack)[2]);
  bool readPage(uint8_t page,uint8_t *data);
  bool fastRead(uint8_t first,uint8_t count,uint8_t *out,size_t capacity);
  bool readAccess(Access &access);
  bool writeVerified(const Uid &uid,uint8_t page,const uint8_t *data);
  // NDEF messages exclude the Type 2 TLV. Supply ccBytes() bytes of scratch memory.
  bool readNdef(uint8_t *message,size_t capacity,size_t &length,uint8_t *scratch,size_t size);
  // Leave replaceTail false unless the owner allows replacing trailing data.
  bool writeNdef(const Uid &uid,const uint8_t *message,size_t length,uint8_t *scratch,size_t size,
                 bool replaceTail=false);
  // Reversible page updates. Optional publication page is committed last.
  bool update(const Uid &uid,uint8_t first,uint8_t count,const uint8_t *data,
              size_t bytes,int16_t lengthByte=-1);
protected:
  enum class Family : uint8_t { Ntag, Ultralight, Either };
  NfcLiteType2(NfcLite &reader,Family family) : n_(reader),family_(family) {}
  bool counter(uint8_t index,uint32_t &value);
private:
  friend class NfcLite;
  friend class NfcLiteUltralightEV1;
  NfcLite &n_;
  const Family family_;
  Model model_={};
  uint32_t selected_=0;
  bool authenticated_=false;
  bool current();
  bool fail(NfcLite::Error e) { return n_.fail(e); }
  bool exchange(const uint8_t *tx,uint8_t count,uint8_t *out,uint8_t size);
  bool put(uint8_t page,const uint8_t *data);
  bool loadNdef(uint8_t *buf,size_t size,size_t &offset,size_t &length);
};
