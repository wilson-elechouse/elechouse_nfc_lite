#include "NfcLiteFelicaLiteS.h"
#include <string.h>

namespace {
uint16_t be16(const uint8_t *p) { return uint16_t(p[0])<<8 | p[1]; }
uint16_t le16(const uint8_t *p) { return uint16_t(p[1])<<8 | p[0]; }
uint16_t checksum(const uint8_t *attr) {
  uint16_t sum=0;
  for (int i=0;i<14;i++) sum+=attr[i];
  return sum;
}
void setChecksum(uint8_t *attr) {
  const uint16_t sum=checksum(attr);
  attr[14]=uint8_t(sum>>8);
  attr[15]=uint8_t(sum);
}

bool attribute(const uint8_t *a,bool allowBusy=false) {
  return (a[0]>>4)==1 && a[1] && a[1]<=4 && a[2]==1 && !a[3] && a[4] && a[4]<=13 &&
         (a[9]==0 || (allowBusy && a[9]==15)) && a[10]<=1 && !a[11] && !a[12] &&
         a[13]<=a[4]*16 && checksum(a)==be16(a+14);
}
bool readable(uint8_t b) {
  return b<=14 || (b>=0x82 && b<=0x85) || b==0x87 || b==0x88 ||
         b==0x90 || b==0x92 || b==0xA0;
}
}

static_assert(sizeof(NfcLiteFelicaLiteS::Image)==400,"Lite-S image layout");

uint32_t NfcLiteFelicaLiteS::Image::counter() const {
  return le16(wcnt) | uint32_t(wcnt[2])<<16;
}
bool NfcLiteFelicaLiteS::Image::writable(uint8_t block) const {
  if (block>=14 || crc[0]!=0) return false;
  const uint16_t bit=uint16_t(1u<<block);
  return (le16(mc)&bit) && !(bit&(le16(mc+6)|le16(mc+8)|le16(mc+10)));
}
bool NfcLiteFelicaLiteS::Image::ndef(size_t &length,size_t &capacity) const {
  length=capacity=0;
  if (mc[3]!=1 || !attribute(user[0])) return false;
  length=user[0][13];
  capacity=size_t(user[0][4])*16;
  return true;
}

bool NfcLiteFelicaLiteS::current() {
  return (selected_ && n_.active_ && n_.fMode_ && session_==n_.selectionId_) ||
         fail(Error::NotSelected);
}

bool NfcLiteFelicaLiteS::exchange(const uint8_t *cmd,uint8_t size,uint8_t reply) {
  status_=0;
  if (!n_.active_ || !n_.fMode_ || session_!=n_.selectionId_) return fail(Error::NotSelected);
  const auto op=rate_==Rate::K212?NfcLite::Op::F212:NfcLite::Op::F424;
  if (!n_.run(op,cmd,size,0)) return false;
  const auto *p=n_.frame_.data;
  const uint8_t len=n_.frame_.count;
  if (len<10 || p[0]!=len || p[1]!=cmd[1]+1) return fail(Error::Frame);
  if (cmd[1]) {
    if (memcmp(card_.idm,p+2,8)) return fail(Error::WrongCard);
    if (len<12) return fail(Error::Frame);
    status_=be16(p+10);
    // FF71 is a successful write with a WCNT warning. Never retry a write.
    if (status_ && !(cmd[1]==8 && status_==0xFF71)) return fail(Error::Nack);
  }
  return len==reply || fail(Error::Frame);
}

bool NfcLiteFelicaLiteS::poll(uint16_t system,Rate rate,uint8_t gain) {
  if (n_.polling_) return fail(Error::Busy);
  if ((system!=0x88B4 && system!=0x12FC && system!=0xFFFF) || gain>7 ||
      (rate!=Rate::K212 && rate!=Rate::K424)) return fail(Error::Argument);
  selected_=false;
  card_=Card{};
  if (!n_.inRelease() || !n_.configure(false)) return false;
  n_.fMode_=true;
  session_=n_.selectionId_;
  rate_=rate;
  const uint8_t config[][2]={
    {0x50,0x11},{0x11,0x3D},{0x15,0},{0x28,0x24},{0x29,7},
    {0x26,uint8_t(4|(gain<<4))},{0x45,0x44},{0x61,0x16}
  };
  for (const auto &r:config) if (!n_.writeRegister(r[0],r[1])) return false;
  delay(8);
  if (!n_.setRFField(true)) return false;
  delay(16);
  const uint8_t cmd[]={6,0,uint8_t(system>>8),uint8_t(system),1,0};
  if (!exchange(cmd,6,20)) return false;
  const uint8_t *p=n_.frame_.data;
  const uint16_t expected=system==0xFFFF?0x88B4:system;
  if (p[11]!=0xF1 || be16(p+18)!=expected) return fail(Error::WrongCard);
  memcpy(card_.idm,p+2,8);
  memcpy(card_.pmm,p+10,8);
  card_.systemCode=expected;
  selected_=true;
  return true;
}

bool NfcLiteFelicaLiteS::release() {
  if (!n_.fMode_ || session_!=n_.selectionId_) return fail(Error::NotSelected);
  selected_=false;
  return n_.inRelease();
}

bool NfcLiteFelicaLiteS::performance(uint16_t &value) {
  if (!current()) return false;
  uint16_t sys=card_.systemCode;
  const uint8_t cmd[]={6,0,uint8_t(sys>>8),uint8_t(sys),2,0};
  if (!exchange(cmd,6,20)) return false;
  const auto *p=n_.frame_.data;
  if (memcmp(card_.idm,p+2,8) || memcmp(card_.pmm,p+10,8)) return fail(Error::WrongCard);
  value=be16(p+18);
  return true;
}

bool NfcLiteFelicaLiteS::readBlock(uint8_t block,Block &data) {
  return readBlocks(&block,1,data,16);
}

bool NfcLiteFelicaLiteS::readBlocks(const uint8_t *blocks,uint8_t count,
                                    uint8_t *data,size_t capacity) {
  if (!current()) return false;
  if (!blocks || !count || !data || capacity<size_t(count)*16) return fail(Error::Argument);
  for (int i=0;i<count;i++) if (!readable(blocks[i])) return fail(Error::Argument);
  // Three 16-byte blocks plus the response header and RF CRC fit the 64-byte FIFO.
  uint8_t cmd[20]={0,6};
  memcpy(cmd+2,card_.idm,8);
  cmd[10]=1; cmd[11]=0x0B;
  while (count) {
    uint8_t take=count>3?3:count;
    cmd[0]=14+2*take; cmd[13]=take;
    for (int i=0;i<take;i++) { cmd[14+2*i]=0x80; cmd[15+2*i]=blocks[i]; }
    if (!exchange(cmd,cmd[0],13+16*take)) return false;
    if (n_.frame_.data[12]!=take) return fail(Error::Frame);
    memcpy(data,n_.frame_.data+13,16*take);
    blocks+=take; data+=16*take; count-=take;
  }
  return true;
}

bool NfcLiteFelicaLiteS::snapshot(Image &image,bool single) {
  if (!current()) return false;
  const uint8_t blocks[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,
                          0x82,0x83,0x84,0x85,0x87,0x88,0x90,0x92,0xA0};
  memcpy(image.idm,card_.idm,8);
  memcpy(image.pmm,card_.pmm,8);
  auto *out=reinterpret_cast<uint8_t*>(&image)+16;
  if (single) {
    for (size_t i=0;i<sizeof(blocks);i++)
      if (!readBlocks(blocks+i,1,out+i*16,16)) return false;
  } else if (!readBlocks(blocks,sizeof(blocks),out,sizeof(image)-16)) return false;
  if (memcmp(image.device,card_.idm,8) || memcmp(image.device+8,card_.pmm,8) ||
      be16(image.system)!=0x88B4) return fail(Error::WrongCard);
  return true;
}

bool NfcLiteFelicaLiteS::readNdef(uint8_t *message,size_t capacity,size_t &length) {
  length=0;
  Block a,mc;
  if (!readBlock(0x88,mc) || !readBlock(0,a)) return false;
  if (mc[3]!=1 || !attribute(a)) return fail(Error::Frame);
  if (a[13]>capacity || (a[13] && !message)) return fail(Error::Argument);
  for (uint8_t i=1,offset=0;offset<a[13];) {
    uint8_t list[3],buf[48],take=uint8_t((a[13]-offset+15)/16);
    if (take>3) take=3;
    if (take>a[1]) take=a[1];
    for (int j=0;j<take;j++) list[j]=i++;
    if (!readBlocks(list,take,buf,sizeof(buf))) return false;
    size_t n=a[13]-offset;
    if (n>16u*take) n=16u*take;
    memcpy(message+offset,buf,n);
    offset+=uint8_t(n);
  }
  length=a[13];
  return true;
}

bool NfcLiteFelicaLiteS::put(uint8_t block,const uint8_t *data) {
  if (!current()) return false;
  if (block>=14) return fail(Error::Protected);
  uint8_t cmd[32]={32,8};
  memcpy(cmd+2,card_.idm,8);
  cmd[10]=1; cmd[11]=9; cmd[13]=1; cmd[14]=0x80; cmd[15]=block;
  memcpy(cmd+16,data,16);
  if (!exchange(cmd,sizeof(cmd),12)) return false;
  Block check;
  if (!readBlock(block,check)) return false;
  return !memcmp(data,check,16) || fail(Error::Verify);
}

bool NfcLiteFelicaLiteS::writeVerified(const Idm &uid,uint8_t block,const Block &data) {
  if (!current()) return false;
  if (memcmp(uid,card_.idm,8)) return fail(Error::WrongCard);
  if (block>=14) return fail(Error::Protected);
  Image before;
  if (!snapshot(before)) return false;
  if (!before.writable(block)) return fail(Error::Protected);
  return !memcmp(before.user[block],data,16) || put(block,data);
}

bool NfcLiteFelicaLiteS::writeNdef(const Idm &uid,const uint8_t *message,size_t length) {
  if (!current()) return false;
  if (memcmp(uid,card_.idm,8)) return fail(Error::WrongCard);
  if (length>208 || (length && !message)) return fail(Error::Argument);
  Image before;
  if (!snapshot(before)) return false;
  size_t previous,capacity;
  if (!before.ndef(previous,capacity)) return fail(Error::Frame);
  if (length>capacity) return fail(Error::Argument);
  uint8_t user[224];
  memcpy(user,before.user,sizeof(user));
  user[13]=uint8_t(length);
  setChecksum(user);
  if (length) memcpy(user+16,message,length);
  return update(before,user,sizeof(user),true);
}

bool NfcLiteFelicaLiteS::update(const Image &before,const uint8_t *user,size_t size,bool ndefUpdate) {
  if (!current()) return false;
  if (!user || size!=sizeof(before.user)) return fail(Error::Argument);
  if (memcmp(before.idm,card_.idm,8)) return fail(Error::WrongCard);
  Image actual;
  if (!snapshot(actual)) return false;
  if (memcmp(&actual,&before,sizeof(before))) return fail(Error::Verify);
  if (!memcmp(before.user,user,size)) return true;
  // Check all permissions before the first write. REG and system blocks are never targets.
  for (int i=0;i<14;i++)
    if (memcmp(before.user[i],user+16*i,16) && !before.writable(uint8_t(i)))
      return fail(Error::Protected);
  if (ndefUpdate) {
    const auto *a=before.user[0];
    if (!before.writable(0) || before.mc[3]!=1 || !attribute(a,true) || !attribute(user) ||
        !a[10] || !user[10] || memcmp(a,user,9)) return fail(Error::Protected);
    for (int i=user[4]+1;i<14;i++)
      if (memcmp(before.user[i],user+16*i,16)) return fail(Error::Argument);
    if (!a[9]) {
      Block busy;
      memcpy(busy,a,16);
      busy[9]=0x0F;
      setChecksum(busy);
      if (!put(0,busy)) return false;
    }
  }
  for (int i=1;i<14;i++)
    if (memcmp(before.user[i],user+16*i,16) && !put(uint8_t(i),user+16*i)) return false;
  return (!ndefUpdate && !memcmp(before.user[0],user,16)) || put(0,user);
}
