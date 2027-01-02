#include "NfcLiteTypeB.h"
#include <string.h>

bool NfcLiteTypeB::Image::locked(uint8_t block) const {
  return block>15 || !(system[2+block/8] & (1u<<(block%8)));
}

bool NfcLiteTypeB::Image::factoryBlank() const {
  // ST SRT512 generic delivery values. Counter 5 starts at 0xFFFFFFFE.
  for (uint8_t i=0;i<16;++i)
    for (uint8_t j=0;j<4;++j)
      if (blocks[i][j]!=(i==5 && j==0 ? 0xFE : 0xFF)) return false;
  for (uint8_t v:system) if (v!=0xFF) return false;
  return true;
}

bool NfcLiteTypeB::setGain(uint8_t gain) {
  if (gain>7) return reader_.fail(Error::Argument);
  gain_=gain;
  return true;
}

bool NfcLiteTypeB::start() {
  if (reader_.polling_) return reader_.fail(Error::Busy);
  selected_=false;
  if (!reader_.inRelease() || !reader_.configure(false)) return false;
  reader_.bMode_=true;
  session_=reader_.selectionId_;
  // CRC-B seed, ASK, conductance, TypeB framing and receiver gain.
  const uint8_t config[][2]={
    {0x11,0x3F},{0x15,0},{0x27,0xF8},{0x36,0},{0x1E,0x13},{0x29,7},
    {0x26,uint8_t((gain_<<4)|4)}
  };
  for (const auto &p:config) if (!reader_.wr(p[0],p[1])) return false;
  delay(10);
  if (!reader_.setRFField(true)) return false;
  delay(16);
  return true;
}

bool NfcLiteTypeB::release() {
  selected_=false;
  if (!reader_.bMode_ || session_!=reader_.selectionId_) return reader_.fail(Error::NotSelected);
  return reader_.inRelease();
}

bool NfcLiteTypeB::crcError() const {
  return reader_.lastError()==Error::Frame && reader_.lastRfError()==4;
}

bool NfcLiteTypeB::exchange(const uint8_t *bytes,uint8_t length,uint8_t expected) {
  if (!reader_.active_ || !reader_.bMode_ || session_!=reader_.selectionId_)
    return reader_.fail(Error::NotSelected);
  // A failed CRC on a stateless read can be retried. Never replay Write_block.
  const bool canRepeat=bytes[0]==8 || bytes[0]==0x0B;
  for (uint8_t attempt=0;;attempt++) {
    if (reader_.run(NfcLite::Op::B,bytes,length,expected)) return true;
    if (!canRepeat || attempt>=2 || !crcError()) return false;
    ++retries_;
    delay(3);
  }
}

bool NfcLiteTypeB::request(Tag &tag,bool wake,uint8_t afi) {
  tag=Tag{};
  if (!start()) return false;
  const uint8_t cmd[]={0x05,afi,uint8_t(wake?8:0)};
  if (!exchange(cmd,3,12)) return false;
  if (reader_.frame_.data[0]!=0x50) return reader_.fail(Error::Frame);
  memcpy(tag.atqb,reader_.frame_.data,sizeof(tag.atqb));
  tag.kind=Kind::IsoB;
  return true;
}

bool NfcLiteTypeB::getUid(uint8_t uid[8]) {
  const uint8_t cmd=0x0B;
  if (!exchange(&cmd,1,8)) return false;
  for (uint8_t i=0;i<8;++i) uid[i]=reader_.frame_.data[7-i];
  return true;
}

bool NfcLiteTypeB::selectSR(Tag &tag) {
  if (selectOnce(tag)) return true;
  if (!crcError()) return false;
  ++retries_;
  return selectOnce(tag);
}

bool NfcLiteTypeB::selectOnce(Tag &tag) {
  tag=Tag{};
  if (!start()) return false;
  const uint8_t init[]={6,0};
  if (!exchange(init,2,1)) return false;
  const uint8_t select[]={0x0E,reader_.frame_.data[0]};
  if (!exchange(select,2,1)) return false;
  if (reader_.frame_.data[0]!=select[1]) return reader_.fail(Error::Frame);
  if (!getUid(uid_)) return false;
  tag.kind=Kind::SR;
  tag.chipId=select[1];
  memcpy(tag.uid,uid_,8);
  selected_=true;
  return true;
}

bool NfcLiteTypeB::poll(Tag &tag) {
  if (request(tag,true)) return true;
  if (reader_.lastError()!=Error::NoCard) return false;
  return selectSR(tag);
}

bool NfcLiteTypeB::check(const Tag &tag) {
  if (!selected_ || session_!=reader_.selectionId_ || !reader_.bMode_)
    return reader_.fail(Error::NotSelected);
  if (!tag.isSrt512() || memcmp(uid_,tag.uid,8)) return reader_.fail(Error::WrongCard);
  return true;
}

bool NfcLiteTypeB::read(uint8_t address,Block &out) {
  const uint8_t cmd[]={8,address};
  if (!exchange(cmd,2,4)) return false;
  memcpy(out,reader_.frame_.data,4);
  return true;
}

bool NfcLiteTypeB::readBlock(const Tag &tag,uint8_t address,Block &out) {
  if (address>15 && address!=0xFF) return reader_.fail(Error::Argument);
  return check(tag) && read(address,out);
}

bool NfcLiteTypeB::readImage(const Tag &tag,Image &out) {
  static_assert(sizeof(Image)==68,"SRT512 image");
  if (!check(tag)) return false;
  Image temp;
  for (uint8_t b=0;b<16;b++) if (!read(b,temp.blocks[b])) return false;
  if (!read(0xFF,temp.system)) return false;
  uint8_t current[8];
  if (!getUid(current)) return false;
  if (memcmp(current,uid_,8)) return reader_.fail(Error::WrongCard);
  out=temp;
  return true;
}

bool NfcLiteTypeB::writeVerified(const Tag &tag,uint8_t address,const Block &data) {
  if (address==5 || address==6 || address>15) return reader_.fail(Error::Protected);
  if (!check(tag)) return false;
  uint8_t current[8];
  if (!getUid(current)) return false;
  if (memcmp(current,uid_,8)) return reader_.fail(Error::WrongCard);
  Image state;
  if (!read(0xFF,state.system)) return false;
  if (state.locked(address)) return reader_.fail(Error::Protected);
  Block before;
  if (!read(address,before)) return false;
  if (!memcmp(before,data,4)) return true;
  const uint8_t cmd[]={9,address,data[0],data[1],data[2],data[3]};
  // Write_block is silent. Wait for TxIRQ and the receive timeout, then
  // independently read back. Never retry a write after a bus or RF error.
  bool replied=exchange(cmd,sizeof(cmd),0);
  delay(7);
  if (replied) return reader_.fail(Error::Frame);
  if (reader_.lastError()!=Error::NoCard || !(reader_.frame_.irq&0x40)) return false;
  Block after;
  if (!read(address,after)) return false;
  return !memcmp(after,data,4) || reader_.fail(Error::Verify);
}
