#include "NfcLiteUltralightEV1.h"
#include <string.h>

using Err2=NfcLite::Error;

const char *NfcLiteType2::Model::name() const {
  if (ultralightAES()) return version[3]==2 ? "MF0AESH20" : "MF0AES20";
  switch (lastUser) {
    case 15: return version[3]==2 ? "MF0ULH11" : "MF0UL11";
    case 35: return version[3]==2 ? "MF0ULH21" : "MF0UL21";
    case 39: return "NTAG213";
    case 129: return "NTAG215";
    case 225: return "NTAG216";
    default: return "unknown";
  }
}

uint16_t NfcLiteType2::Model::ccBytes() const {
  if (ultralightEV1()) return userBytes();
  return lastUser==39 ? 144 : lastUser==129 ? 496 : lastUser==225 ? 872 : 0;
}

bool NfcLiteType2::Access::locked(const Model &m,uint8_t page) const {
  if (page<4 || page>m.lastUser) return true;
  if (page<16) return (header[10+page/8] & (1u<<(page%8)))!=0;
  const uint8_t bit=(page-16)/(m.lastUser<=39?2:16);
  return (tail[bit/8] & (1u<<(bit%8)))!=0;
}

bool NfcLiteType2::current() {
  return (model_.lastUser && selected_==n_.selectionId_ && n_.selected_.length==7)
         || fail(Err2::NotSelected);
}

bool NfcLiteType2::select() {
  NfcLite::Card card;
  return n_.poll(card) && attach();
}

bool NfcLiteType2::attach() {
  model_=Model{};
  clearSession();
  const auto &c=n_.selected_;
  if (c.length!=7 || c.sak || c.uid[0]!=4) return fail(Err2::WrongCard);
  const uint8_t getVersion=0x60;
  if (!n_.run(NfcLite::Op::Read,&getVersion,1,8)) return false;
  const uint8_t *v=n_.frame_.data;
  if (v[0] || v[1]!=4 || v[5] || v[7]!=3) return fail(Err2::WrongCard);
  if ((family_==Family::Ntag || family_==Family::Any) && v[2]==4 && v[3]==2 && v[4]==1) {
    if (v[6]==0x0F) model_.lastUser=39;
    if (v[6]==0x11) model_.lastUser=129;
    if (v[6]==0x13) model_.lastUser=225;
  } else if (v[2]==3 && (v[3]==1 || v[3]==2)) {
    if ((family_==Family::Ultralight || family_==Family::Any) && v[4]==1) {
      if (v[6]==0x0B) model_.lastUser=15;
      if (v[6]==0x0E) model_.lastUser=35;
    }
    if ((family_==Family::Aes || family_==Family::Any) && v[4]==4 && v[6]==0x0F)
      model_.lastUser=39;
  }
  if (!model_.lastUser) return fail(Err2::WrongCard);
  memcpy(model_.version,v,8);
  selected_=n_.selectionId_;
  return true;
}

bool NfcLiteType2::exchange(const uint8_t *tx,uint8_t count,uint8_t *out,uint8_t size) {
  if (!current() || !n_.run(NfcLite::Op::Read,tx,count,size)) return false;
  memcpy(out,n_.frame_.data,size);
  return true;
}

bool NfcLiteType2::readSignature(uint8_t (&signature)[32]) {
  if (model_.ultralightAES()) return fail(Err2::WrongCard);
  const uint8_t cmd[]={0x3C,0};
  return exchange(cmd,2,signature,32);
}

bool NfcLiteUltralightEV1::virtualCardSelect(const uint8_t (&iid)[16],
                                            const uint8_t (&capabilities)[4],uint8_t &vctid) {
  uint8_t cmd[21]={0x4B};
  memcpy(cmd+1,iid,16);
  memcpy(cmd+17,capabilities,4);
  return exchange(cmd,sizeof(cmd),&vctid,1);
}

bool NfcLiteUltralightEV1::checkTearingEvent(uint8_t index,uint8_t &flag) {
  if (!current()) return false;
  if (index>2) return fail(Err2::Argument);
  const uint8_t cmd[]={0x3E,index};
  return exchange(cmd,2,&flag,1);
}

bool NfcLiteType2::counter(uint8_t index,uint32_t &value) {
  if (!current()) return false;
  if (index>2 || (index!=2 && !model_.ultralightEV1() && !model_.ultralightAES()))
    return fail(Err2::Argument);
  const uint8_t cmd[]={0x39,index};
  if (macActive()) {
    uint8_t data[3];
    if (!exchange(cmd,2,data,3)) return false;
    value=data[0] | (uint32_t(data[1])<<8) | (uint32_t(data[2])<<16);
    return true;
  }
  n_.tagError_=0;
  // The four-bit NAK has no CRC. Receive raw and verify CRC-A on data replies.
  if (!n_.run(NfcLite::Op::Counter,cmd,2,5)) return false;
  const uint8_t *data=n_.frame_.data;
  uint16_t crc=0x6363;
  for (uint8_t i=0;i<3;++i) {
    crc^=data[i];
    for (int bit=0;bit<8;++bit) crc=(crc&1)?(crc>>1)^0x8408:(crc>>1);
  }
  if (data[3]!=uint8_t(crc) || data[4]!=uint8_t(crc>>8)) return fail(Err2::Frame);
  value=data[0] | (uint32_t(data[1])<<8) | (uint32_t(data[2])<<16);
  return true;
}

bool NfcLiteType2::authenticate(const Page &password,const uint8_t (&pack)[2]) {
  if (!current()) return false;
  if (model_.ultralightAES()) return fail(Err2::WrongCard);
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
    return fail(Err2::Auth);
  }
  authenticated_=true;
  return true;
}

bool NfcLiteType2::readPage(uint8_t page,uint8_t *data) {
  if (!current()) return false;
  if (!data || page>=model_.pages()) return fail(Err2::Argument);
  // READ always returns four pages. Prevent the last group wrapping to page zero.
  const uint8_t start=page>=3 ? page-3 : 0;
  const uint8_t cmd[]={0x30,start};
  uint8_t pages[16];
  if (!exchange(cmd,2,pages,sizeof(pages))) return false;
  memcpy(data,pages+4*(page-start),4);
  return true;
}

bool NfcLiteType2::fastRead(uint8_t first,uint8_t count,uint8_t *out,size_t capacity) {
  if (!current()) return false;
  if (!out || !count || first+count>model_.pages() || capacity<size_t(count)*4)
    return fail(Err2::Argument);
  while (count) {
    // 60 bytes of data plus CRC fit the 64-byte FIFO.
    const uint8_t limit=macActive()?13:15;
    const uint8_t take=count>limit?limit:count;
    const uint8_t cmd[]={0x3A,first,uint8_t(first+take-1)};
    if (!exchange(cmd,3,out,4*take)) return false;
    out+=4*take;
    first+=take;
    count-=take;
  }
  return true;
}

bool NfcLiteType2::readAccess(Access &access) {
  access.aes=model_.ultralightAES();
  // MF0UL11 goes directly from user pages to CFG0 without a dynamic lock page.
  const uint8_t skip=model_.lastUser==15 ? 4 : 0;
  memset(access.tail,0,4);
  if (!fastRead(0,4,access.header,16) ||
      !fastRead(model_.lastUser+1,3-skip/4,access.tail+skip,12-skip))
    return false;
  const uint8_t *uid=n_.selected_.uid;
  return (!memcmp(access.header,uid,3) && !memcmp(access.header+4,uid+3,4))
         || fail(Err2::WrongCard);
}

bool NfcLiteType2::put(uint8_t page,const uint8_t *data) {
  uint8_t cmd[6]={0xA2,page},check[4];
  memcpy(cmd+2,data,4);
  if (macActive()) {
    if (!exchange(cmd,6,nullptr,0)) return false;
  } else if (!n_.run(NfcLite::Op::Write,cmd,6,1)) return false;
  if (!fastRead(page,1,check,4)) return false;
  return !memcmp(check,data,4) || fail(Err2::Verify);
}

bool NfcLiteType2::writeVerified(const Uid &uid,uint8_t page,const uint8_t *data) {
  return update(uid,page,1,data,4);
}

bool NfcLiteType2::update(const Uid &uid,uint8_t first,uint8_t count,
                           const uint8_t *data,size_t bytes,int16_t lengthByte) {
  if (!current()) return false;
  if (memcmp(uid,n_.selected_.uid,7)) return fail(Err2::WrongCard);
  if (!data || !count || bytes!=size_t(count)*4 || lengthByte< -1 || lengthByte>=int(bytes))
    return fail(Err2::Argument);
  if (first<4 || first+count-1>model_.lastUser) return fail(Err2::Protected);
  Access a;
  if (!readAccess(a)) return false;
  // Ultralight page 3 is OTP. Raw pages also work without a Type 2 CC.
  const bool ntag=!model_.ultralightEV1() && !model_.ultralightAES();
  const bool checkCC=ntag || a.header[12]==0xE1;
  if ((checkCC && (a.header[12]!=0xE1 || a.header[13]!=0x10 ||
                   a.header[14]*8!=model_.ccBytes() || a.header[15]!=0)) ||
      (ntag && (a.mirrored() || a.counted())) ||
      (!authenticated_ && first+count>a.auth0())) return fail(Err2::Protected);
  for (int p=first;p<first+count;p++)
    if (a.locked(model_,uint8_t(p))) return fail(Err2::Protected);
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
  NfcLiteType2 tag(*this,NfcLiteType2::Family::Any);
  return tag.attach() && tag.readPage(page,data);
}

bool NfcLite::mifareultralight_WritePage(uint8_t page,const uint8_t *data) {
  NfcLiteType2 tag(*this,NfcLiteType2::Family::Any);
  NfcLiteType2::Uid uid;
  if (!tag.attach()) return false;
  memcpy(uid,selected_.uid,7);
  return tag.writeVerified(uid,page,data);
}
