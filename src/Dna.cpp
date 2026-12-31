#include "NfcLiteDna.h"
#include <string.h>

namespace {
void clearBytes(void *p, size_t size) {
  volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
  while (size--) *v++ = 0;
}
}

bool NfcLiteDna::identify(NfcLite::VSystemInfo &info) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  if (!n_.iso15693_GetSystemInformation(tag_,info)) return false;
  return (info.blockCount==64 && info.blockSize==4) || bad(Error::WrongCard);
}

bool NfcLiteDna::read(uint8_t first, uint8_t count, uint8_t *data, size_t capacity) {
  if (!tag_.isIcodeDna() || first>=63 || count>63-first) return bad(Error::Argument);
  return n_.iso15693_ReadMultipleBlocks(tag_,first,count,4,data,capacity);
}
bool NfcLiteDna::write(uint8_t block, const uint8_t *data) {
  if (!tag_.isIcodeDna() || block>=63) return bad(Error::Protected);
  return n_.iso15693_WriteVerified(tag_,block,data,4);
}
bool NfcLiteDna::readCounter(Counter &out) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  Block d;
  uint8_t length;
  if (!n_.iso15693_ReadSingleBlock(tag_,63,d,sizeof(d),length)) return false;
  if (length!=4) return bad(Error::Frame);
  out.value=d[0] | (uint16_t(d[1])<<8);
  out.protection=d[3];
  return true;
}
bool NfcLiteDna::readSignature(uint8_t (&signature)[32]) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  if (!n_.commandV(&tag_,0xBD,nullptr,0,32)) return false;
  memcpy(signature,n_.frame_.data+1,32);
  return true;
}
bool NfcLiteDna::config(uint8_t reg, Block &data) {
  uint8_t args[]={reg,0};
  if (!n_.commandV(&tag_,0xC0,args,2,4)) return false;
  memcpy(data,n_.frame_.data+1,4);
  clearBytes(n_.frame_.data,sizeof(n_.frame_.data));
  return true;
}
bool NfcLiteDna::store(uint8_t reg, const Block &data) {
  uint8_t payload[5]={reg};
  memcpy(payload+1,data,4);
  const bool sent=n_.commandV(&tag_,0xC1,payload,5,0);
  clearBytes(payload,sizeof(payload));
  clearBytes(n_.frame_.data,sizeof(n_.frame_.data));
  // A missing write acknowledgement is not a reason to replay the write.
  if (!sent && n_.lastError()==Error::Nack) return false;
  Block actual;
  if (!config(reg,actual)) return false;
  const bool matches=!memcmp(data,actual,4);
  clearBytes(actual,4);
  return matches || bad(Error::Verify);
}

bool NfcLiteDna::inspect(uint8_t slot, State &s) {
  s=State{};
  if (slot>2) return bad(Error::Argument);
  NfcLite::VSystemInfo info;
  Block d;
  if (!identify(info) || !config(0x0C,d)) return false;
  s.global=d[1];
  if (!config(0x10+slot*2,d)) return false;
  s.header=d[1];
  if (!config(0x11+slot*2,d)) return false;
  s.privileges=d[0];
  if (!n_.commandV(&tag_,0xAB,nullptr,0)) return false;
  if (n_.frame_.count<4) return bad(Error::Frame);
  s.boundary=n_.frame_.data[1];
  s.policy=n_.frame_.data[2];
  return true;
}

bool NfcLiteDna::credential(uint8_t slot, const Key &key, uint8_t priv, bool lock) {
  if (slot>2 || !priv || priv>3) return bad(Error::Argument);
  State state;
  if (!inspect(slot,state)) return false;
  if ((state.global!=Inactive && state.global!=Enabled) ||
      state.header!=Inactive || (lock && state.privileges!=priv)) return bad(Error::Protected);
  for (uint8_t i=0;i<4;++i) {
    const uint8_t reg=0x20+slot*4+i;
    Block part={};
    bool pass;
    if (lock) {
      if (!config(reg,part)) return false;
      uint8_t diff=0;
      for (uint8_t j=0;j<4;++j) diff|=part[j]^key[15-i*4-j];
      pass=diff==0 || bad(Error::Verify);
    } else {
      for (uint8_t j=0;j<4;++j) part[j]=key[15-i*4-j];
      pass=store(reg,part);
    }
    clearBytes(part,4);
    if (!pass) return false;
  }
  Block data;
  const uint8_t reg=(lock?0x10:0x11)+slot*2;
  if (!config(reg,data)) return false;
  if (lock && data[1]!=Inactive) return bad(Error::Protected);
  data[lock?1:0]=lock?Locked:priv;
  return store(reg,data);
}
bool NfcLiteDna::stageKey(uint8_t slot, const Key &key, uint8_t privileges) {
  return credential(slot,key,privileges,false);
}
bool NfcLiteDna::activateKey(uint8_t slot, const Key &key, uint8_t privileges) {
  return credential(slot,key,privileges,true);
}
bool NfcLiteDna::stageProtection(uint8_t first) {
  if (first>=63) return bad(Error::Argument);
  State s;
  if (!inspect(0,s)) return false;
  if (s.global!=Inactive) return bad(Error::Protected);
  uint8_t args[]={first,0x30};
  if (!n_.commandV(&tag_,0xB6,args,2,0) || !inspect(0,s)) return false;
  return (s.boundary==first && s.policy==0x30) || bad(Error::Verify);
}
bool NfcLiteDna::enableProtection(uint8_t first, uint8_t slot, const Key &key, const Nonce &nonce) {
  State s;
  if (first>=63 || slot>2) return bad(Error::Argument);
  if (!inspect(slot,s)) return false;
  if (s.header!=Locked || s.global!=Inactive || s.privileges!=3 ||
      s.boundary!=first || s.policy!=0x30) return bad(Error::Protected);
  Block header;
  if (!config(0x0C,header)) return false;
  if (header[1]!=Inactive) return bad(Error::Protected);
  if (!beginMutual(slot,key,nonce)) return false;
  header[1]=Enabled;
  return close(store(0x0C,header));
}
