#pragma once
#include "NfcLite.h"

// SL2S6002. Bind to a specific inventoried UID for the lifetime of this object.
// All block numbers below are absolute. Key and challenge arrays use AES order.
class NfcLiteDna {
public:
  using Tag = NfcLite::TagV;
  using Key = uint8_t[16];
  using Nonce = uint8_t[10];
  using Block = uint8_t[4];
  static constexpr uint8_t Read=1, Write=2, Inactive=0x81, Locked=0xE7, Enabled=0xC1;
  struct State {
    uint8_t global, header, privileges, boundary, policy;
  };
  struct Counter { uint16_t value; uint8_t protection; };
  struct Record {
    enum Kind : uint8_t { Empty, Text, URI } kind;
    uint8_t prefix;
    char language[16], value[242];
  };

  explicit NfcLiteDna(NfcLite &nfc, const Tag &tag) : n_(nfc), tag_(tag) {}
  NfcLiteDna(const NfcLiteDna &) = delete;
  NfcLiteDna &operator=(const NfcLiteDna &) = delete;
  bool identify(NfcLite::VSystemInfo &info);
  bool read(uint8_t first, uint8_t count, uint8_t *data, size_t capacity);
  bool write(uint8_t block, const uint8_t data[4]); // verified
  bool readCounter(Counter &counter);
  // Only the public identity area. This never reads the AES key blocks.
  bool readIdentityConfig(Block (&blocks)[10]);
  bool writeCustomerId(uint16_t cid);
  bool writeSignature(const uint8_t (&signature)[32]);
  // Irreversible. Check both values against a trusted backup before locking.
  bool lockIdentity(const uint8_t (&expected)[32], uint16_t cid);
  bool readSignature(uint8_t (&signature)[32]);
  bool inspect(uint8_t slot, State &state);
  struct Features {
    uint8_t boundary, policy, locks;
    uint32_t flags;
  };
  bool features(Features &result);
  bool writeBlocks(uint8_t first, uint8_t count, const uint8_t *data, size_t length,
                   uint8_t &completed);
  bool stayQuietPersistent();
  bool inventoryRead(uint8_t first, uint8_t count, uint8_t *data, size_t capacity);
  bool setEas(bool enabled);
  bool easAlarm(uint8_t (&sequence)[32]);
  bool readEasId(uint16_t &id);
  bool writeEasId(uint16_t id);
  bool incrementCounter(Counter &after);
  bool presetCounter(uint16_t value, uint8_t protection);
  // Irreversible locks. Setting them is never part of formatting or issuing.
  bool lockUserBlock(uint8_t block);
  bool lockAfi();
  bool lockDsfid();
  bool lockEas();

  // Permanently activates a user slot. Staging does not activate it.
  bool stageKey(uint8_t slot, const Key &key, uint8_t privileges);
  bool activateKey(uint8_t slot, const Key &key, uint8_t privileges);
  // Pass a fresh cryptographically random nonce for every call. ESP32 only.
  bool authenticateTag(uint8_t slot, const Key &key, const Nonce &nonce);
  bool beginMutual(uint8_t slot, const Key &key, const Nonce &nonce);
  bool protectedRead(uint8_t first, uint8_t count, uint8_t *data, size_t capacity);
  bool protectedWrite(uint8_t block, const uint8_t data[4]);
  // For a write-only key. Verify separately using a read-capable credential.
  bool protectedWriteOnly(uint8_t block, const uint8_t data[4]);
  bool endSession(); // field off, re-inventory before more operations
  bool stageProtection(uint8_t firstProtected);
  bool enableProtection(uint8_t firstProtected, uint8_t slot, const Key &key, const Nonce &nonce);

  // Type 5 with a four-byte CC, one short NDEF TLV. Excludes block 63.
  bool formatNdef(uint8_t writableBlocks);
  bool readNdef(uint8_t *data, size_t capacity, uint8_t &length);
  bool writeNdef(const uint8_t *data, uint8_t length);
  bool readRecord(Record &record);
  bool writeText(const char *text, const char *language="en");
  bool writeURI(uint8_t prefix, const char *suffix);

private:
  NfcLite &n_;
  const Tag tag_;
  bool session_=false;
  uint32_t selectionId_=0;
  bool authenticated() const { return session_ && n_.selectionId_==selectionId_; }
  using Error = NfcLite::Error;
  bool bad(Error e) { return n_.fail(e); }
  bool changeCounter(uint16_t value, uint8_t protection, Counter &after);
  bool config(uint8_t reg, Block &data);
  bool store(uint8_t reg, const Block &data);
  bool credential(uint8_t slot, const Key &key, uint8_t privileges, bool lock);
  bool authenticate(uint8_t slot, const Key &key, const Nonce &nonce, bool mutual);
  bool close(bool success);
  bool layout(uint8_t *image, uint8_t &size, bool writing);
};
