#include "NfcLiteNtag21x.h"
#include <string.h>

using Err21=NfcLite::Error;

const char *NfcLiteNtag21x::Model::name() const {
  switch (lastUser) {
    case 39: return "NTAG213";
    case 129: return "NTAG215";
    case 225: return "NTAG216";
    default: return "unknown";
  }
}

uint16_t NfcLiteNtag21x::Model::ccBytes() const {
  return lastUser==39 ? 144 : lastUser==129 ? 496 : lastUser==225 ? 872 : 0;
}

bool NfcLiteNtag21x::Access::locked(const Model &m,uint8_t page) const {
  if (page<4 || page>m.lastUser) return true;
  if (page<16) return (header[10+page/8] & (1u<<(page%8)))!=0;
  const uint8_t bit=(page-16)/(m.lastUser==39?2:16);
  return (tail[bit/8] & (1u<<(bit%8)))!=0;
}

bool NfcLiteNtag21x::current() {
  return (model_.lastUser && selected_==n_.selectionId_ && n_.selected_.length==7)
         || fail(Err21::NotSelected);
}

bool NfcLiteNtag21x::select() {
  NfcLite::Card card;
  return n_.poll(card) && attach();
}

bool NfcLiteNtag21x::attach() {
  model_=Model{};
  authenticated_=false;
  const auto &c=n_.selected_;
  if (c.length!=7 || c.sak || c.uid[0]!=4) return fail(Err21::WrongCard);
  const uint8_t getVersion=0x60,header[]={0,4,4,2,1,0};
  if (!n_.run(NfcLite::Op::Read,&getVersion,1,8)) return false;
  memcpy(model_.version,n_.frame_.data,8);
  const uint8_t *v=model_.version;
  if (memcmp(v,header,6) || v[7]!=3) return fail(Err21::WrongCard);
  switch (v[6]) {
    case 0x0F: model_.lastUser=39; break;
    case 0x11: model_.lastUser=129; break;
    case 0x13: model_.lastUser=225; break;
    default: return fail(Err21::WrongCard);
  }
  selected_=n_.selectionId_;
  return true;
}

bool NfcLiteNtag21x::exchange(const uint8_t *tx,uint8_t count,uint8_t *out,uint8_t size) {
  if (!current() || !n_.run(NfcLite::Op::Read,tx,count,size)) return false;
  memcpy(out,n_.frame_.data,size);
  return true;
}

bool NfcLiteNtag21x::readSignature(uint8_t (&signature)[32]) {
  const uint8_t cmd[]={0x3C,0};
  return exchange(cmd,2,signature,32);
}

bool NfcLiteNtag21x::readCounter(uint32_t &value) {
  const uint8_t cmd[]={0x39,2};
  if (!current()) return false;
  n_.tagError_=0;
  // The four-bit NAK has no CRC. Receive raw and verify CRC-A on data replies.
  if (!n_.run(NfcLite::Op::Counter,cmd,2,5)) return false;
  const uint8_t *data=n_.frame_.data;
  uint16_t crc=0x6363;
  for (uint8_t i=0;i<3;++i) {
    crc^=data[i];
    for (int bit=0;bit<8;++bit) crc=(crc&1)?(crc>>1)^0x8408:(crc>>1);
  }
  if (data[3]!=uint8_t(crc) || data[4]!=uint8_t(crc>>8)) return fail(Err21::Frame);
  value=data[0] | (uint32_t(data[1])<<8) | (uint32_t(data[2])<<16);
  return true;
}

bool NfcLiteNtag21x::authenticate(const Page &password,const uint8_t (&pack)[2]) {
  if (!current()) return false;
  authenticated_=false;
  uint8_t cmd[5]={0x1B};
  memcpy(cmd+1,password,4);
  const bool ok=n_.run(NfcLite::Op::Read,cmd,5,2);
  const bool match=ok && !memcmp(pack,n_.frame_.data,2);
  memset(n_.frame_.data,0,5);
  memset(cmd,0,5);
  if (!match) {
    model_=Model{};
    n_.inRelease();
    return fail(Err21::Auth);
  }
  authenticated_=true;
  return true;
}

bool NfcLiteNtag21x::readPage(uint8_t page,uint8_t *data) {
  if (!current()) return false;
  if (!data || page>=model_.pages()) return fail(Err21::Argument);
  // READ always returns four pages. Prevent the last group wrapping to page zero.
  const uint8_t start=page>=3 ? page-3 : 0;
  const uint8_t cmd[]={0x30,start};
  uint8_t pages[16];
  if (!exchange(cmd,2,pages,sizeof(pages))) return false;
  memcpy(data,pages+4*(page-start),4);
  return true;
}

bool NfcLiteNtag21x::fastRead(uint8_t first,uint8_t count,uint8_t *out,size_t capacity) {
  if (!current()) return false;
  if (!out || !count || first+count>model_.pages() || capacity<size_t(count)*4)
    return fail(Err21::Argument);
  while (count) {
    // 60 bytes of data plus CRC fit the 64-byte FIFO.
    const uint8_t take=count>15?15:count;
    const uint8_t cmd[]={0x3A,first,uint8_t(first+take-1)};
    if (!exchange(cmd,3,out,4*take)) return false;
    out+=4*take;
    first+=take;
    count-=take;
  }
  return true;
}

bool NfcLiteNtag21x::readAccess(Access &access) {
  if (!fastRead(0,4,access.header,16) || !fastRead(model_.lastUser+1,3,access.tail,12))
    return false;
  const uint8_t *uid=n_.selected_.uid;
  return (!memcmp(access.header,uid,3) && !memcmp(access.header+4,uid+3,4))
         || fail(Err21::WrongCard);
}

bool NfcLiteNtag21x::put(uint8_t page,const uint8_t *data) {
  uint8_t cmd[6]={0xA2,page},check[4];
  memcpy(cmd+2,data,4);
  if (!n_.run(NfcLite::Op::Write,cmd,6,1) || !fastRead(page,1,check,4)) return false;
  return !memcmp(check,data,4) || fail(Err21::Verify);
}

bool NfcLiteNtag21x::writeVerified(const Uid &uid,uint8_t page,const uint8_t *data) {
  return update(uid,page,1,data,4);
}

bool NfcLiteNtag21x::update(const Uid &uid,uint8_t first,uint8_t count,
                           const uint8_t *data,size_t bytes,int16_t lengthByte) {
  if (!current()) return false;
  if (memcmp(uid,n_.selected_.uid,7)) return fail(Err21::WrongCard);
  if (!data || !count || bytes!=size_t(count)*4 || lengthByte< -1 || lengthByte>=int(bytes))
    return fail(Err21::Argument);
  if (first<4 || first+count-1>model_.lastUser) return fail(Err21::Protected);
  Access a;
  if (!readAccess(a)) return false;
  if (a.mirrored() || a.counted() || a.header[12]!=0xE1 || a.header[13]!=0x10 ||
      a.header[14]*8!=model_.ccBytes() || a.header[15]!=0 ||
      (!authenticated_ && first+count>a.auth0())) return fail(Err21::Protected);
  for (int p=first;p<first+count;p++)
    if (a.locked(model_,uint8_t(p))) return fail(Err21::Protected);
  const int commit=lengthByte<0 ? -1 : lengthByte/4;
  Page empty={};
  if (commit>=0) {
    const uint8_t page=uint8_t(first+commit);
    if (!fastRead(page,1,empty,4)) return false;
    if (empty[lengthByte%4]) {
      empty[lengthByte%4]=0;
      if (!put(page,empty)) return false;
    }
  }
  // Compare in FIFO-sized batches. Each changed page still gets its own ACK and readback.
  uint8_t before[60];
  for (int start=0;start<count;start+=15) {
    const uint8_t take=uint8_t(count-start>15?15:count-start);
    if (!fastRead(uint8_t(first+start),take,before,sizeof(before))) return false;
    for (int i=start;i<start+take;++i) {
      if (i!=commit && memcmp(before+4*(i-start),data+4*i,4) &&
          !put(uint8_t(first+i),data+4*i)) return false;
    }
  }
  return commit<0 || !memcmp(empty,data+4*commit,4) ||
         put(uint8_t(first+commit),data+4*commit);
}

bool NfcLite::mifareultralight_ReadPage(uint8_t page,uint8_t *data) {
  NfcLiteNtag21x tag(*this);
  return tag.attach() && tag.readPage(page,data);
}

bool NfcLite::mifareultralight_WritePage(uint8_t page,const uint8_t *data) {
  NfcLiteNtag21x tag(*this);
  NfcLiteNtag21x::Uid uid;
  if (!tag.attach()) return false;
  memcpy(uid,selected_.uid,7);
  return tag.writeVerified(uid,page,data);
}
