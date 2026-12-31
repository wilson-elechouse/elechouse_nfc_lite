#include "NfcLiteNdef.h"
#include <string.h>

namespace {
using Error = NfcLite::Error;
using Key = NfcLite::Key;
const uint8_t factory[16] = {255,255,255,255,255,255, 0xFF,7,0x80,0x69, 255,255,255,255,255,255};
const uint8_t trailer[2][16] = {
  {0xA0,0xA1,0xA2,0xA3,0xA4,0xA5, 0x78,0x77,0x88,0xC1, 255,255,255,255,255,255},
  {0xD3,0xF7,0xD3,0xF7,0xD3,0xF7, 0x7F,0x07,0x88,0x40, 255,255,255,255,255,255}
};
const uint8_t zero[32] = {};
void directory(uint8_t data[32]) {
  memset(data, 0, 32);
  data[2] = 3; data[3] = 0xE1; // AID E103, sector 1 only, no publisher
  uint8_t crc = 0xC7;
  for (uint8_t i = 1; i < 32; ++i) {
    crc ^= data[i];
    for (uint8_t bit = 0; bit < 8; ++bit)
      crc = (crc << 1) ^ ((crc & 0x80) ? 0x1D : 0);
  }
  data[0] = crc;
}
bool valid(const NfcLiteNdef::Backup &b) {
  return (b.length == 4 || b.length == 7) &&
         !memcmp(b.blocks[0], zero, 16) && !memcmp(b.blocks[1], zero, 16) &&
         !memcmp(b.blocks[2], factory, 16) && !memcmp(b.blocks[6], factory, 16);
}
}

bool NfcLiteNdef::select(const uint8_t *uid, uint8_t length, uint8_t sector,
                          const uint8_t *key, Key type) {
  NfcLite::Card c;
  if (!nfc_.poll(c)) return false;
  if (!c.isS50() || length != c.length || memcmp(c.uid, uid, length))
    return reject(Error::WrongCard);
  return nfc_.authenticate(4 * sector + 1, type, key);
}

bool NfcLiteNdef::backup(Backup &out) {
  out = Backup{};
  NfcLite::Card c;
  if (!nfc_.poll(c)) return false;
  if (!c.isS50()) return reject(Error::WrongCard);
  Backup b = {};
  b.length = c.length;
  memcpy(b.uid, c.uid, c.length);
  for (uint8_t s = 0; s < 2; ++s) {
    if (!select(b.uid, b.length, s, factory)) return false;
    for (uint8_t i = s ? 4 : 1; i <= 4*s + 3; ++i)
      if (!nfc_.mifareclassic_ReadDataBlock(i, b.blocks[i-1])) return false;
    // Key A is masked. Only reconstruct it after actual authentication.
    // FF0780 makes Key B readable, so verify it, ACL and GPB as well.
    memcpy(b.blocks[4*s + 2], factory, 6);
  }
  if (!valid(b)) return reject(Error::Protected);
  out = b;
  return true;
}

bool NfcLiteNdef::check(const Backup &before) {
  Backup now;
  if (!backup(now)) return false;
  if (before.length != now.length || memcmp(before.uid, now.uid, now.length))
    return reject(Error::WrongCard);
  return !memcmp(before.blocks, now.blocks, sizeof(now.blocks)) || reject(Error::Verify);
}

bool NfcLiteNdef::update(uint8_t block, const uint8_t *data) {
  uint8_t old[16];
  if (!nfc_.mifareclassic_ReadDataBlock(block, old)) return false;
  if (!memcmp(old, data, 16)) return true;
  if (!nfc_.writeBlock(block, data) || !nfc_.mifareclassic_ReadDataBlock(block, old))
    return false;
  return !memcmp(old, data, 16) || reject(Error::Verify);
}

bool NfcLiteNdef::format(const Backup &before) {
  if (!valid(before)) return reject(Error::Protected);
  if (!check(before)) return false;
  uint8_t mad[32], empty[16] = {3, 0, 0xFE}, t[16];
  directory(mad);
  // Prepare the data sector before publishing its AID. Write each trailer last.
  for (uint8_t index = 0; index < 2; ++index) {
    const uint8_t s = 1 - index;
    if (!select(before.uid, before.length, s, factory)) return false;
    if (s) {
      if (!update(4, empty) || !update(5, zero) || !update(6, zero)) return false;
    } else if (!update(1, mad) || !update(2, mad + 16)) return false;
    const uint8_t block = 4*s + 3;
    if (!nfc_.writeBlock(block, trailer[s])) return false;
    if (!select(before.uid, before.length, s, trailer[s] + 10, Key::B) ||
        !nfc_.mifareclassic_ReadDataBlock(block, t)) return false;
    if (memcmp(t + 6, trailer[s] + 6, 4)) return reject(Error::Verify);
    if (!select(before.uid, before.length, s, trailer[s])) return false;
  }
  return true;
}

bool NfcLiteNdef::restoreSector(const Backup &b, uint8_t s) {
  const uint8_t last = 4*s + 3;
  uint8_t t[16];
  // A previous write may have lost its ACK. Accept exactly the original
  // transport configuration or the one installed by format().
  bool installed = select(b.uid, b.length, s, trailer[s] + 10, Key::B)
                && nfc_.mifareclassic_ReadDataBlock(last, t)
                && !memcmp(t + 6, trailer[s] + 6, 4);
  if (!installed) {
    if (nfc_.lastError() == Error::WrongCard || nfc_.lastError() == Error::Bus)
      return false;
    if (!select(b.uid, b.length, s, factory) ||
        !nfc_.mifareclassic_ReadDataBlock(last, t)) return false;
    if (memcmp(t+6, factory+6, 10)) return reject(Error::Protected);
  }
  for (uint8_t i = s ? 4 : 1; i < last; ++i)
    if (!update(i, b.blocks[i-1])) return false;
  return !installed || nfc_.writeBlock(last, factory);
}

bool NfcLiteNdef::restore(const Backup &before) {
  if (!valid(before)) return reject(Error::Protected);
  return restoreSector(before, 0) && restoreSector(before, 1) && check(before);
}

bool NfcLiteNdef::open(const NfcLite::Card &target, uint8_t *data) {
  const NfcLite::Card c = target; // caller may pass reader.card()
  if (!c.isS50()) return reject(Error::WrongCard);
  uint8_t mad[32], t[16];
  directory(mad);
  for (uint8_t s = 0; s < 2; ++s) {
    if (!select(c.uid, c.length, s, trailer[s]) ||
        !nfc_.mifareclassic_ReadDataBlock(s*4+3, t)) return false;
    if (memcmp(t + 6, trailer[s] + 6, 4)) return reject(Error::Protected);
    if (!s) {
      if (!nfc_.mifareclassic_ReadDataBlock(1, data) ||
          !nfc_.mifareclassic_ReadDataBlock(2, data + 16)) return false;
      if (memcmp(mad, data, 32)) return reject(Error::Protected);
    }
  }
  return nfc_.readSector(1, data);
}

bool NfcLiteNdef::read(const NfcLite::Card &target, Record &r) {
  r = Record{};
  uint8_t d[48];
  if (!open(target, d)) return false;
  const size_t len = d[1];
  if (d[0] != 3 || len > 46 || (len < 46 && d[len+2] != 0xFE))
    return reject(Error::Frame);
  if (!len) return true;
  if (len < 5 || d[2] != 0xD1 || d[3] != 1 || d[4] != len - 4)
    return reject(Error::Frame);
  size_t start = 7;
  if (d[5] == 'T') {
    if (!d[6] || d[6] >= sizeof(r.language) || start + d[6] > len + 2)
      return reject(Error::Frame);
    memcpy(r.language, d + start, d[6]);
    start += d[6];
    r.kind = Kind::Text;
  } else if (d[5] == 'U') {
    r.prefix = d[6];
    r.kind = Kind::URI;
  } else return reject(Error::Frame);
  memcpy(r.value, d + start, len + 2 - start);
  return true;
}

bool NfcLiteNdef::commit(const NfcLite::Card &target, uint8_t *data) {
  uint8_t old[48];
  if (!open(target, old)) return false;
  if (old[0] != 3 || old[1] > 46) return reject(Error::Frame);
  const uint8_t len = data[1];
  if (len < 46) data[len+2] = 0xFE;
  if (!memcmp(old, data, 48)) return true;
  // Invalidate the length before changing any continuation blocks.
  const uint8_t empty[16] = {3, 0, 0xFE};
  return update(4, empty) && update(5, data+16) && update(6, data+32) && update(4, data);
}

bool NfcLiteNdef::writeText(const NfcLite::Card &target, const char *text, const char *language) {
  if (!text || !language) return reject(Error::Argument);
  const size_t n = strlen(text), l = strlen(language);
  if (!l || l > 15 || n > 41 - l) return reject(Error::Argument);
  uint8_t d[48] = {3,uint8_t(5+l+n),0xD1,1,uint8_t(1+l+n),'T',uint8_t(l)};
  memcpy(d+7, language, l);
  memcpy(d+7+l, text, n);
  return commit(target, d);
}
bool NfcLiteNdef::writeURI(const NfcLite::Card &target, uint8_t prefix, const char *suffix) {
  if (!suffix || strlen(suffix) > 41 || prefix > 0x23) return reject(Error::Argument);
  const size_t n = strlen(suffix);
  uint8_t d[48] = {3,uint8_t(5+n),0xD1,1,uint8_t(1+n),'U',prefix};
  memcpy(d+7, suffix, n);
  return commit(target, d);
}
