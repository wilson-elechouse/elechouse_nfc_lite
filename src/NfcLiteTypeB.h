#pragma once
#include "NfcLite.h"

// NFC Lite in Type B mode at 106 kbit/s. Put only one card in the field.
// Standard REQB/WUPB and ST SR selection use different on-air commands.
class NfcLiteTypeB {
public:
  enum class Kind : uint8_t { None, IsoB, SR };
  struct Tag {
    Kind kind;
    uint8_t atqb[12]; // ISO Type B, including 0x50, excluding CRC. Bytes 1..4 are PUPI.
    uint8_t chipId;   // Temporary SR selection ID, not a UID.
    uint8_t uid[8];   // SR UID, most significant byte first.
    bool isSrt512() const {
      // Limit memory access to the tested SRT512 variant.
      return kind==Kind::SR && uid[0]==0xD0 && uid[1]==0x02 && uid[2]==0x31;
    }
  };
  using Block=uint8_t[4];
  struct Image {
    Block blocks[16]; // 0..15, in on-air byte order
    Block system;     // 0xFF
    bool locked(uint8_t block) const;
    bool factoryBlank() const;
  };
  explicit NfcLiteTypeB(NfcLite &reader): reader_(reader) {}
  static constexpr uint8_t DefaultGain=4;
  bool setGain(uint8_t gain); // Applied on the next selection, range 0..7.
  uint16_t readRetries() const { return retries_; }
  bool poll(Tag &tag);
  bool request(Tag &tag, bool wake=false, uint8_t afi=0);
  bool selectSR(Tag &tag);
  bool readBlock(const Tag &tag, uint8_t address, Block &out);
  bool readImage(const Tag &tag, Image &out);
  // Only unlocked ordinary EEPROM. No writes to counters, OTP or system bits.
  bool writeVerified(const Tag &tag, uint8_t address, const Block &data);
  bool release();

private:
  using Error=NfcLite::Error;
  NfcLite &reader_;
  uint32_t session_=0;
  uint16_t retries_=0;
  uint8_t gain_=DefaultGain;
  uint8_t uid_[8]={};
  bool selected_=false;
  bool start();
  bool selectOnce(Tag &tag);
  bool crcError() const;
  bool exchange(const uint8_t *bytes,uint8_t length,uint8_t expected);
  bool getUid(uint8_t uid[8]);
  bool check(const Tag &tag);
  bool read(uint8_t address,Block &out);
};
