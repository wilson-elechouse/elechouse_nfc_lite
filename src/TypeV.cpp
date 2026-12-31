#include "NfcLite.h"
#include <string.h>

bool NfcLite::poll(Target &t) {
  t = Target{};
  if (poll(t.a)) t.protocol = Protocol::A;
  else if (error_ == Error::NoCard && iso15693_Inventory(t.v)) t.protocol = Protocol::V;
  return t.protocol != Protocol::None;
}

bool NfcLite::exchangeV(const uint8_t *cmd, uint8_t length) {
  if (!active_ || !vMode_) return fail(Error::NotSelected);
  if (!run(Op::V, cmd, length, 0)) return false;
  if (frame_.data[0] & 1) return fail(Error::Nack);
  return frame_.data[0] == 0 || fail(Error::Frame);
}

bool NfcLite::iso15693_Inventory(TagV &tag) {
  tag = TagV{};
  if (polling_) return fail(Error::Busy);
  if (!inRelease() || !configure(true)) return false;
  delay(6);
  if (!setRFField(true)) return false;
  delay(8);
  const uint8_t inventory[] = {0x26, 1, 0};
  if (!exchangeV(inventory, sizeof(inventory))) return false;
  if (frame_.count != 10 || frame_.data[9] != 0xE0) return fail(Error::Frame);
  tag.dsfid = frame_.data[1];
  for (uint8_t i = 0; i < 8; ++i) tag.uid[i] = frame_.data[9-i];
  return true;
}

static void address(uint8_t *cmd, const NfcLite::TagV &tag, uint8_t block) {
  for (uint8_t i = 0; i < 8; ++i) cmd[2+i] = tag.uid[7-i];
  cmd[10] = block;
}
bool NfcLite::iso15693_ReadSingleBlock(const TagV &tag, uint8_t block,
                                      uint8_t *data, uint8_t capacity, uint8_t &length) {
  length = 0;
  if (tag.uid[0] != 0xE0 || !data || !capacity) return fail(Error::Argument);
  uint8_t cmd[11] = {0x22, 0x20};
  address(cmd, tag, block);
  if (!exchangeV(cmd, sizeof(cmd))) return false;
  if (frame_.count < 2 || frame_.count > 33) return fail(Error::Frame);
  if (frame_.count - 1 > capacity) return fail(Error::Argument);
  length = frame_.count - 1;
  memcpy(data, frame_.data + 1, length);
  return true;
}
bool NfcLite::iso15693_WriteSingleBlock(const TagV &tag, uint8_t block,
                                       const uint8_t *data, uint8_t length) {
  if (!data || !length || length > 32 || tag.uid[0] != 0xE0) return fail(Error::Argument);
  uint8_t cmd[43] = {0x22, 0x21};
  address(cmd, tag, block);
  memcpy(cmd + 11, data, length);
  return exchangeV(cmd, 11 + length) && (frame_.count == 1 || fail(Error::Frame));
}
