#pragma once
#include "NfcLiteBus.h"

class NfcLiteNdef;

class NfcLite {
public:
  enum class Error : uint8_t {
    None, Bus, SelfTest, Timeout, NoCard, Frame, Collision, Nack, Auth,
    Argument, WrongCard, NotSelected, Protected, Busy, Verify, Calibration
  };
  enum class Poll : uint8_t { Pending, Found, Empty, Failed };
  enum class Key : uint8_t { A, B };
  struct Card {
    uint8_t uid[10], length, atqa[2], sak;
    bool isS50() const { return (length == 4 || length == 7) && sak == 0x08; }
  };
  struct TagV {
    uint8_t uid[8]; // human-readable order, E0 first
    uint8_t dsfid;
    bool isIcodeDna() const {
      return uid[0]==0xE0 && uid[1]==4 && uid[2]==1 && (uid[3]&0x18)==0x18;
    }
    bool isIcodeSlix() const {
      return uid[0]==0xE0 && uid[1]==4 && uid[2]==1 && (uid[3]&0x18)==0x10;
    }
  };
  static const uint8_t ISO14443A = 0;
  explicit NfcLite(NfcLiteBus &bus) : bus_(bus) {}
  bool begin();
  bool reset();
  bool selfTest();
  uint8_t getChipVersion() const { return version_; }
  Error lastError() const { return error_; }
  const char *errorName() const;
  uint8_t lastRfError() const { return rfError_; }
  // Addresses 0x40..0x7E and 0x80..0xBE select extension pages automatically.
  bool readRegister(uint8_t reg, uint8_t &value);
  bool writeRegister(uint8_t reg, uint8_t value);
  bool setRFField(bool on);
  bool setReceiveGain(uint8_t level); // RFCfg[6:4], 0..7
  bool inRelease();
  bool halt(); // keep field on, omit this card from subsequent REQA
  bool powerDown();
  bool wakeup();
  bool setIRQ(bool enabled, bool activeLow = true);
  bool irqStatus(uint8_t &com, uint8_t &div);
  bool startLPCD(uint8_t period = 8, uint8_t sensitivity = 2);
  bool stopLPCD(uint8_t &adc, uint8_t &irq);
  uint8_t baseline() const { return baseline_; }

  // Cooperative Type A selection. Each pollStep advances at most one bus access.
  bool startPassiveTargetIDDetection(uint8_t type = ISO14443A, bool wakeAll = true);
  Poll pollStep();
  bool poll(Card &card, bool wakeAll = true);
  const Card &card() const { return selected_; }
  // uid must have room for 10 bytes. timeoutMs=0 means one complete attempt.
  bool readPassiveTargetID(uint8_t type, uint8_t *uid, uint8_t *uidLength,
                           uint16_t timeoutMs = 1000);
  void setPassiveActivationRetries(uint8_t additional) { retries_ = additional; }
  uint8_t listCards(Card *cards, uint8_t capacity);

  static bool mifareclassic_IsFirstBlock(uint32_t block) {
    return block < 256 && (block < 128 ? block % 4 == 0 : block % 16 == 0);
  }
  static bool mifareclassic_IsTrailerBlock(uint32_t block) {
    return block < 256 && (block < 128 ? block % 4 == 3 : block % 16 == 15);
  }
  bool authenticate(uint8_t block, Key key, const uint8_t keyBytes[6]);
  bool mifareclassic_AuthenticateBlock(const uint8_t *uid, uint8_t uidLen,
                                      uint32_t block, uint8_t keyNumber,
                                      const uint8_t keyBytes[6]);
  bool mifareclassic_ReadDataBlock(uint8_t block, uint8_t data[16]);
  bool mifareclassic_WriteDataBlock(uint8_t block, const uint8_t data[16]);
  bool writeVerified(uint8_t block, const uint8_t data[16]);
  bool readSector(uint8_t sector, uint8_t data[48]); // three data blocks, no keys
  // PN532-style page calls on a selected NTAG213/215/216 or MIFARE Ultralight EV1/AES.
  bool mifareultralight_ReadPage(uint8_t page,uint8_t data[4]);
  bool mifareultralight_WritePage(uint8_t page,const uint8_t data[4]);
  // Single ISO14443A frame; lengths exclude hardware CRC. No ISO-DEP chaining.
  bool transceive(const uint8_t *tx, uint8_t txLen, uint8_t *rx, uint8_t capacity,
                  uint8_t &length, bool crc = true);

  enum class Protocol : uint8_t { None, A, V };
  struct Target {
    Protocol protocol;
    Card a;
    TagV v;
  };
  bool poll(Target &target); // prefer A, try V on no response
  struct VSystemInfo {
    uint8_t flags, dsfid, afi, blockSize, icReference;
    uint16_t blockCount; // can be 256
  };
  bool iso15693_Inventory(TagV &tag);
  bool iso15693_InventoryAFI(TagV &tag, uint8_t afi);
  // Match low UID bits, in TagV display order. Single slot, new RF field.
  bool iso15693_InventoryMask(TagV &tag, const TagV &match, uint8_t bits);
  bool iso15693_GetSystemInformation(const TagV &tag, VSystemInfo &info);
  bool iso15693_ReadMultipleBlocks(const TagV &tag, uint8_t first, uint16_t count,
                                  uint8_t blockSize, uint8_t *data, size_t capacity);
  bool iso15693_GetMultipleBlockSecurityStatus(const TagV &tag, uint8_t first,
                                              uint16_t count, uint8_t *out, size_t capacity);
  bool iso15693_WriteVerified(const TagV &tag, uint8_t block, const uint8_t *data, uint8_t size);
  bool iso15693_Select(const TagV &tag);
  bool iso15693_ResetToReady(const TagV &tag);
  bool iso15693_StayQuiet(const TagV &tag);
  bool iso15693_WriteAFI(const TagV &tag, uint8_t afi);
  bool iso15693_WriteDSFID(const TagV &tag, uint8_t dsfid);
  uint8_t lastTagError() const { return tagError_; }
  bool iso15693_ReadSingleBlock(const TagV &tag, uint8_t block,
                               uint8_t *data, uint8_t capacity, uint8_t &length);
  bool iso15693_WriteSingleBlock(const TagV &tag, uint8_t block,
                                const uint8_t *data, uint8_t length);

  static void PrintHex(Print &out, const uint8_t *data, size_t length);
  static void PrintHexChar(Print &out, const uint8_t *data, size_t length);

private:
  friend class NfcLiteNdef;
  friend class NfcLiteDna;
  friend class NfcLiteSlix;
  friend class NfcLiteDesfire;
  friend class NfcLiteType2;
  friend class NfcLiteUltralightAES;
  friend class NfcLiteTypeB;
  friend class NfcLiteFelicaLiteS;
  friend class NfcLiteFelicaMac;
  uint32_t selectionId_ = 0;
  uint8_t tagError_ = 0;
  bool inventoryV(TagV &tag, bool filter, uint8_t afi);
  bool commandV(const TagV *tag, uint8_t op, const uint8_t *payload, uint8_t bytes,
                uint8_t expected = 0xFF, bool option = false);
  bool bulkV(const TagV *tag, uint8_t op, uint8_t first, uint16_t count,
             uint8_t stride, uint8_t *data, size_t capacity);
  enum class Op : uint8_t { Wake, Anti, Select, Auth, Write, Read, Halt, V, Raw, Dep, B, Counter, F212, F424 };
  enum class Stage : uint8_t {
    Idle, FieldWait, Configure, Push, Command, Trigger, Wait, AuthStatus,
    ErrorBits, Level, Bits, Pop, CollisionPos, Done
  };
  struct Frame {
    Stage stage = Stage::Idle;
    Op op = Op::Wake;
    uint8_t data[64], size, index, framing, count, bits, irq, collision;
    uint16_t depTicks;
    uint32_t started;
  };
  NfcLiteBus &bus_;
  Error error_ = Error::None;
  uint8_t version_ = 0, fieldOff_ = 0x80, gain_ = 4, rfError_ = 0;
  uint8_t authSector_ = 0xFF, retries_ = 0xFF, baseline_ = 0, irqMask_ = 0x80;
  bool active_ = false, polling_ = false, vMode_ = false, bMode_ = false, fMode_ = false, wakeAll_ = true;
  Card selected_ = {};
  Frame frame_;
  uint8_t level_ = 0, known_ = 0, part_[5] = {};

  bool fail(Error error) { error_ = error; return false; }
  bool ok() { error_ = Error::None; return true; }
  bool rd(uint8_t reg, uint8_t &value);
  bool wr(uint8_t reg, uint8_t value);
  bool access(uint8_t reg, uint8_t &value, bool writing);
  bool configure(bool typeV);
  void invalidate();
  void startFrame(Op op, const uint8_t *data, uint8_t len, uint8_t framing = 0);
  void advance();
  void finish(Error error);
  bool run(Op op, const uint8_t *tx, uint8_t len, uint8_t expected, uint16_t depTicks = 0);
  bool startAnti();
  bool selectPart();
  bool acceptPart();
  bool writeBlock(uint8_t block, const uint8_t data[16]);
  bool exchangeV(const uint8_t *cmd, uint8_t length);
};
