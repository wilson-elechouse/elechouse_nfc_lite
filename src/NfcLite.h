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
  bool iso15693_Inventory(TagV &tag);
  bool iso15693_ReadSingleBlock(const TagV &tag, uint8_t block,
                               uint8_t *data, uint8_t capacity, uint8_t &length);
  bool iso15693_WriteSingleBlock(const TagV &tag, uint8_t block,
                                const uint8_t *data, uint8_t length);

  static void PrintHex(Print &out, const uint8_t *data, size_t length);
  static void PrintHexChar(Print &out, const uint8_t *data, size_t length);

private:
  friend class NfcLiteNdef;
  enum class Op : uint8_t { Wake, Anti, Select, Auth, Write, Read, Halt, V, Raw };
  enum class Stage : uint8_t {
    Idle, FieldWait, Configure, Push, Command, Trigger, Wait, AuthStatus,
    ErrorBits, Level, Bits, Pop, CollisionPos, Done
  };
  struct Frame {
    Stage stage = Stage::Idle;
    Op op = Op::Wake;
    uint8_t data[64], size, index, framing, count, bits, irq, collision;
    uint32_t started;
  };
  NfcLiteBus &bus_;
  Error error_ = Error::None;
  uint8_t version_ = 0, fieldOff_ = 0x80, gain_ = 4, rfError_ = 0;
  uint8_t authSector_ = 0xFF, retries_ = 0xFF, baseline_ = 0, irqMask_ = 0x80;
  bool active_ = false, polling_ = false, vMode_ = false, wakeAll_ = true;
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
  bool run(Op op, const uint8_t *tx, uint8_t len, uint8_t expected);
  bool startAnti();
  bool selectPart();
  bool acceptPart();
  bool writeBlock(uint8_t block, const uint8_t data[16]);
  bool exchangeV(const uint8_t *cmd, uint8_t length);
};
