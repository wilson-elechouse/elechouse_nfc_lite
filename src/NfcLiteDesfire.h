#pragma once
#include "NfcLite.h"

// ISO-DEP, 106 kbit/s, short wrapped DESFire commands, no CID or NAD.
// One tag per field. No key changes or general secure messaging.
class NfcLiteDesfire {
public:
  enum class Error : uint8_t { None, Argument, Inactive, Transport, Protocol, Capacity, Status, Auth };
  struct Version {
    uint8_t hardware[7], software[7], production[14];
    bool isDesfire() const {
      return hardware[0]==4 && (hardware[1]&15)==1 && software[0]==4 && (software[1]&15)==1;
    }
    bool is8K() const { return isDesfire() && hardware[5]==0x1A && software[5]==0x1A; }
  };
  explicit NfcLiteDesfire(NfcLite &reader) : reader_(reader) {}
  bool activate(NfcLite::Card &card);
  bool release();
  const uint8_t *ats() const { return ats_; }
  uint8_t atsLength() const { return atsLength_; }
  uint8_t maxPayload() const { return limit_>=9 ? limit_-9 : 0; }
  Error lastError() const { return error_; }
  uint16_t status() const { return sw_; }  // e.g. 0x9100 or 0x919D
  bool getVersion(Version &version);
  bool freeMemory(uint32_t &bytes);
  bool keySettings(uint8_t &settings, uint8_t &keys);
  bool keyVersion(uint8_t keyNo,uint8_t &version);
  // IDs are three bytes each, in the order transmitted by the card.
  bool listApplications(uint8_t *ids, size_t capacity, size_t &count);
  bool selectApplication(const uint8_t aid[3]);
  bool listFiles(uint8_t *files, size_t capacity, size_t &count);
  bool fileSettings(uint8_t file, uint8_t *data, size_t capacity, size_t &length);
  bool readData(uint8_t file, uint32_t offset, uint8_t *data, size_t length);
  // Read the standard DESFire Type 4 layout in the selected application.
  struct NdefInfo {
    uint16_t isoFile, size, length;
    uint8_t version, readAccess, writeAccess;
  };
  bool ndefInfo(NdefInfo &info);

  // Writes are restricted to a new, disposable application on a fixed-UID card.
  // Select it explicitly before creating a file or writing any data.
  bool createTestApplication(const uint8_t aid[3]);
  bool createTestFile(uint8_t file, uint32_t size);
  bool writeTestData(uint8_t file, uint32_t offset, const uint8_t *data, size_t length);
  // Host callback for legacy mutual authentication to the fresh test app.
  // It supplies a 16-byte token and the expected encrypted 8-byte reply.
  using Proof = bool (*)(const uint8_t challenge[8],uint8_t token[16],uint8_t expected[8]);
  bool deleteTestApplication(Proof proof);
  static const uint32_t MinTestBytes=256; // Conservative bench policy, not a card limit.
  bool hasTestApplication() const { return owned_; }
  NfcLiteDesfire(const NfcLiteDesfire &)=delete;
  NfcLiteDesfire &operator=(const NfcLiteDesfire &)=delete;
private:
  friend class NfcLiteNtag424;
  bool apdu(const uint8_t *request,uint8_t length,uint8_t *out,size_t capacity,size_t &used);
  NfcLite &reader_;
  uint32_t selection_=0;
  uint8_t testAid_[3]={},testUid_[7]={};
  bool owned_=false, selectedTest_=false;
  bool sameCard() const;
  uint8_t ats_[32]={},atsLength_=0,number_=0,limit_=0;
  uint8_t fwi_=4;
  uint16_t sw_=0;
  Error error_=Error::None;
  bool fail(Error error) { error_=error; return false; }
  bool stop(Error error) { limit_=0; return fail(error); }
  bool exchange(uint8_t op,const uint8_t *args,uint8_t len,uint8_t *out,
                size_t capacity,size_t &used);
  bool command(uint8_t op,const uint8_t *args,uint8_t len,uint8_t *out,
               size_t capacity,size_t &used);
  bool exact(uint8_t op,const uint8_t *args,uint8_t len,uint8_t *out,size_t count);
};
