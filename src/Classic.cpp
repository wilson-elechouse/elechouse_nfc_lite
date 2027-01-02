#include "NfcLite.h"
#include <string.h>

bool NfcLite::startPassiveTargetIDDetection(uint8_t type, bool wakeAll) {
  if (type != ISO14443A) return fail(Error::Argument);
  if (polling_) return fail(Error::Busy);
  if ((wakeAll && active_) || vMode_ || bMode_ || fMode_ || selected_.length) {
    if (!inRelease()) return false;
  }
  if (vMode_ && !configure(false)) return false;
  invalidate();
  wakeAll_ = wakeAll;
  level_ = 0;
  polling_ = true;
  frame_.stage = Stage::FieldWait;
  frame_.started = millis();
  return ok();
}

bool NfcLite::startAnti() {
  uint8_t tx[6] = {uint8_t(0x93 + 2 * level_), 0x20};
  const uint8_t bytes = (known_ + 7) / 8;
  const uint8_t bits = known_ % 8;
  tx[1] += ((known_ / 8) << 4) | bits;
  memcpy(tx + 2, part_, bytes);
  startFrame(Op::Anti, tx, 2 + bytes, (bits << 4) | bits);
  return true;
}

bool NfcLite::selectPart() {
  const uint8_t offset = known_ / 8;
  const uint8_t keep = (1u << (known_ % 8)) - 1;
  const uint8_t saved = part_[offset] & keep;
  if (frame_.count > 5 - offset) return fail(Error::Frame);
  memcpy(part_ + offset, frame_.data, frame_.count);
  part_[offset] = saved | (part_[offset] & ~keep);
  if (frame_.collision) {
    // CollPos is one-based, relative to this aligned reply. Follow the '1'
    // branch. HLTA + REQA subsequently selects the remaining cards.
    const uint8_t pos = offset * 8 + frame_.collision;
    if (pos <= known_ || pos > 32 || frame_.count * 8 < frame_.collision - 1)
      return fail(Error::Collision);
    known_ = pos;
    const uint8_t bit = (pos - 1) % 8;
    uint8_t &last = part_[(pos - 1) / 8];
    last = (last & ((1u << bit) - 1)) | (1u << bit);
    if (known_ < 32) return startAnti();
    part_[4] = part_[0] ^ part_[1] ^ part_[2] ^ part_[3];
  } else if (frame_.bits || offset + frame_.count != 5 ||
             (part_[0] ^ part_[1] ^ part_[2] ^ part_[3]) != part_[4]) {
    return fail(Error::Frame);
  }
  uint8_t tx[7] = {uint8_t(0x93 + 2 * level_), 0x70};
  memcpy(tx + 2, part_, 5);
  startFrame(Op::Select, tx, sizeof(tx));
  return true;
}

bool NfcLite::acceptPart() {
  if (frame_.count != 1 || frame_.bits) return fail(Error::Frame);
  selected_.sak = frame_.data[0];
  bool more = (selected_.sak & 4) != 0;
  if (more && (level_ == 2 || part_[0] != 0x88)) return fail(Error::Frame);
  const uint8_t length = more ? 3 : 4;
  memcpy(selected_.uid + selected_.length, part_ + (more ? 1 : 0), length);
  selected_.length += length;
  if (!more) {
    polling_ = false;
    return ok();
  }
  ++level_;
  known_ = 0;
  return startAnti();
}

NfcLite::Poll NfcLite::pollStep() {
  if (!polling_) { fail(Error::Argument); return Poll::Failed; }
  if (frame_.stage == Stage::FieldWait) {
    if (!active_) {
      if (millis() - frame_.started < 6) return Poll::Pending;
      if (!wr(0x14, fieldOff_ | 3)) { invalidate(); return Poll::Failed; }
      active_ = true;
      frame_.started = millis();
      return Poll::Pending;
    }
    if (millis() - frame_.started < 8) return Poll::Pending;
    uint8_t cmd = wakeAll_ ? 0x52 : 0x26;
    startFrame(Op::Wake, &cmd, 1, 7);
    return Poll::Pending;
  }

  advance();
  if (frame_.stage != Stage::Done) return Poll::Pending;
  const bool collision = error_ == Error::Collision && (frame_.op == Op::Wake ||
                         (frame_.op == Op::Anti && frame_.collision));
  if (error_ == Error::None || collision) {
    if (frame_.op == Op::Wake) {
      if (collision || (frame_.count == 2 && !frame_.bits)) {
        if (!collision) memcpy(selected_.atqa, frame_.data, 2);
        known_ = 0;
        startAnti();
        return Poll::Pending;
      }
      fail(Error::Frame);
    } else if (frame_.op == Op::Anti && selectPart()) {
      return Poll::Pending;
    } else if (frame_.op == Op::Select && acceptPart()) {
      return polling_ ? Poll::Pending : Poll::Found;
    }
  }
  const bool empty = error_ == Error::NoCard && frame_.op == Op::Wake;
  invalidate();
  return empty ? Poll::Empty : Poll::Failed;
}

bool NfcLite::poll(Card &result, bool wakeAll) {
  result = Card{};
  if (!startPassiveTargetIDDetection(ISO14443A, wakeAll)) return false;
  Poll state;
  do {
    state = pollStep();
    if (state == Poll::Pending) delay(1);
  } while (state == Poll::Pending);
  if (state != Poll::Found) return false;
  result = selected_;
  return true;
}
bool NfcLite::readPassiveTargetID(uint8_t type, uint8_t *uid, uint8_t *uidLen,
                                  uint16_t timeoutMs) {
  if (!uid || !uidLen || type != ISO14443A) return fail(Error::Argument);
  *uidLen = 0;
  const uint32_t start = millis();
  Card found;
  uint16_t attempts = 0;
  do {
    if (poll(found)) {
      memcpy(uid, found.uid, found.length);
      *uidLen = found.length;
      return true;
    }
    if (error_ != Error::NoCard || (retries_ != 255 && attempts >= retries_)) break;
    ++attempts;
  } while (millis() - start < timeoutMs);
  return false;
}

bool NfcLite::halt() {
  if (!selected_.length) return fail(Error::NotSelected);
  const uint8_t cmd[] = {0x50, 0};
  const bool silent = !run(Op::Halt, cmd, 2, 0) && error_ == Error::NoCard;
  invalidate();
  if (!wr(1, 0) || !wr(8, 0)) return false;
  if (silent) return ok();
  return error_ == Error::None ? fail(Error::Frame) : false;
}
uint8_t NfcLite::listCards(Card *cards, uint8_t capacity) {
  if (!cards || !capacity) { fail(Error::Argument); return 0; }
  if (polling_) { fail(Error::Busy); return 0; }
  uint8_t count = 0;
  while (count < capacity) {
    Card current;
    if (!poll(current, count == 0)) break;
    for (uint8_t i = 0; i < count; ++i) {
      if (cards[i].length == current.length &&
          !memcmp(cards[i].uid, current.uid, current.length)) {
        fail(Error::Collision);
        return count;
      }
    }
    cards[count++] = current;
    if (!halt()) break;
  }
  if (count && error_ == Error::NoCard) ok();
  return count;
}

bool NfcLite::authenticate(uint8_t block, Key key, const uint8_t keyBytes[6]) {
  if (polling_) return fail(Error::Busy);
  if (!keyBytes || block >= 64 || uint8_t(key) > 1) return fail(Error::Argument);
  if (!selected_.length) return fail(Error::NotSelected);
  if (!selected_.isS50()) return fail(Error::WrongCard);
  authSector_ = 0xFF;
  uint8_t tx[12] = {uint8_t(key == Key::A ? 0x60 : 0x61), block};
  memcpy(tx + 2, keyBytes, 6);
  memcpy(tx + 8, selected_.uid + selected_.length - 4, 4);
  if (!run(Op::Auth, tx, sizeof(tx), 0)) return false;
  authSector_ = block / 4;
  return true;
}
bool NfcLite::mifareclassic_AuthenticateBlock(const uint8_t *uid, uint8_t length,
                                             uint32_t block, uint8_t keyNumber,
                                             const uint8_t *key) {
  if (!uid || length != selected_.length || !length || block >= 64 || keyNumber > 1)
    return fail(Error::Argument);
  if (memcmp(uid, selected_.uid, length)) return fail(Error::WrongCard);
  return authenticate(uint8_t(block), Key(keyNumber), key);
}
bool NfcLite::mifareclassic_ReadDataBlock(uint8_t block, uint8_t *data) {
  if (!data || block >= 64) return fail(Error::Argument);
  if (authSector_ != block / 4) return fail(Error::Auth);
  const uint8_t cmd[] = {0x30, block};
  if (!run(Op::Read, cmd, sizeof(cmd), 16)) return false;
  memcpy(data, frame_.data, 16);
  return true;
}

bool NfcLite::writeBlock(uint8_t block, const uint8_t *data) {
  if (!data || !block || block >= 64) return fail(Error::Argument);
  if (authSector_ != block / 4) return fail(Error::Auth);
  const uint8_t cmd[] = {0xA0, block};
  return run(Op::Write, cmd, 2, 1) && run(Op::Write, data, 16, 1);
}
bool NfcLite::mifareclassic_WriteDataBlock(uint8_t block, const uint8_t *data) {
  if (block < 4 || mifareclassic_IsTrailerBlock(block)) return fail(Error::Protected);
  return writeBlock(block, data);
}
bool NfcLite::writeVerified(uint8_t block, const uint8_t *data) {
  uint8_t result[16];
  if (!mifareclassic_WriteDataBlock(block, data) ||
      !mifareclassic_ReadDataBlock(block, result)) return false;
  return !memcmp(data, result, 16) || fail(Error::Verify);
}
bool NfcLite::readSector(uint8_t sector, uint8_t *data) {
  if (sector >= 16 || !data) return fail(Error::Argument);
  for (uint8_t i = 0; i < 3; ++i)
    if (!mifareclassic_ReadDataBlock(4 * sector + i, data + 16 * i)) return false;
  return true;
}
bool NfcLite::transceive(const uint8_t *tx, uint8_t txLen, uint8_t *rx,
                         uint8_t capacity, uint8_t &length, bool crc) {
  length = 0;
  if (!rx || !capacity || !active_ || vMode_ || bMode_ || fMode_) return fail(Error::Argument);
  authSector_ = 0xFF; // a raw command may change the card state
  if (!run(crc ? Op::Read : Op::Raw, tx, txLen, 0)) return false;
  if (frame_.count > capacity) return fail(Error::Argument);
  length = frame_.count;
  memcpy(rx, frame_.data, length);
  return true;
}
