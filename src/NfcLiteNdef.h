#pragma once
#include "NfcLite.h"

// MAD1, one NFC sector (sector 1). Only for disposable Classic 1K test cards.
// Backup contains keys. Preserve it privately BEFORE calling format().
class NfcLiteNdef {
public:
  struct Backup {
    uint8_t length, uid[7], blocks[7][16]; // blocks 1..7, including both trailers
  };
  enum class Kind : uint8_t { Empty, Text, URI };
  struct Record {
    Kind kind;
    char value[46]; // UTF-8 text or URI suffix, NUL terminated
    char language[16];
    uint8_t prefix; // NFC Forum URI Identifier Code
  };
  explicit NfcLiteNdef(NfcLite &reader) : nfc_(reader) {}
  // Only accepts confirmed transport configuration and an empty MAD area.
  bool backup(Backup &out);
  bool format(const Backup &before);
  bool restore(const Backup &before);
  // Explicit target UID required on every access, including reads.
  bool read(const NfcLite::Card &target, Record &result);
  bool writeText(const NfcLite::Card &target, const char *text, const char *language = "en");
  bool writeURI(const NfcLite::Card &target, uint8_t prefix, const char *suffix);

private:
  NfcLite &nfc_;
  bool reject(NfcLite::Error error) { return nfc_.fail(error); }
  bool select(const uint8_t *uid, uint8_t length, uint8_t sector,
              const uint8_t *key, NfcLite::Key type = NfcLite::Key::A);
  bool check(const Backup &before);
  bool update(uint8_t block, const uint8_t *data);
  bool restoreSector(const Backup &before, uint8_t sector);
  bool open(const NfcLite::Card &target, uint8_t data[48]);
  bool commit(const NfcLite::Card &target, uint8_t data[48]);
};
