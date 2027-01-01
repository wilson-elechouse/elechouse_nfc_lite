#include "NfcLiteDna.h"
#include <string.h>

bool NfcLiteDna::readIdentityConfig(Block (&blocks)[10]) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  for (uint8_t i=0;i<10;i++) if (!config(i,blocks[i])) return false;
  return true;
}

bool NfcLiteDna::writeCustomerId(uint16_t cid) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  if ((cid&0xC000)!=0xC000) return bad(Error::Argument);
  Block h,b;
  if (!config(8,h) || !config(9,b)) return false;
  if (h[0]!=Inactive) return bad(Error::Protected);
  b[0]=uint8_t(cid);
  b[1]=uint8_t(cid>>8);
  return store(9,b);
}

bool NfcLiteDna::writeSignature(const uint8_t (&signature)[32]) {
  Block c[10];
  if (!readIdentityConfig(c)) return false;
  if (c[8][0]!=Inactive) return bad(Error::Protected);
  for (uint8_t i=0;i<8;i++) {
    if (!memcmp(c[i],signature+i*4,4)) continue;
    memcpy(c[i],signature+i*4,4);
    if (!store(i,c[i])) return false;
  }
  uint8_t check[32];
  if (!readSignature(check)) return false;
  return !memcmp(signature,check,32) || bad(Error::Verify);
}

bool NfcLiteDna::lockIdentity(const uint8_t (&expected)[32], uint16_t cid) {
  Block c[10];
  if (!readIdentityConfig(c)) return false;
  if (c[8][0]!=Inactive || memcmp(c,expected,32) ||
      (c[9][0] | (uint16_t(c[9][1])<<8))!=cid) return bad(Error::Protected);
  c[8][0]=Locked;
  return store(8,c[8]);
}

bool NfcLiteDna::features(Features &s) {
  s=Features{};
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  if (!n_.commandV(&tag_,0xAB,nullptr,0,7)) return false;
  const uint8_t *p=n_.frame_.data;
  s.boundary=p[1];
  s.policy=p[2];
  s.locks=p[3];
  for (uint8_t i=0;i<4;i++) s.flags|=uint32_t(p[4+i])<<(8*i);
  return true;
}

bool NfcLiteDna::writeBlocks(uint8_t first,uint8_t count,const uint8_t *data,
                             size_t length,uint8_t &completed) {
  completed=0;
  if (!data || !count || first>=63 || count>63-first || length!=size_t(count)*4)
    return bad(Error::Argument);
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  uint8_t locks[63];
  if (!n_.iso15693_GetMultipleBlockSecurityStatus(tag_,first,count,locks,count)) return false;
  for (uint8_t i=0;i<count;i++) if (locks[i]&1) return bad(Error::Protected);
  Features s;
  if (!features(s)) return false;
  if (((s.policy&3) && first<s.boundary) || ((s.policy&0x30) && first+count>s.boundary))
    return bad(Error::Protected);
  // Verified single-block writes. On failure the current block may have changed.
  for (;completed<count;completed++)
    if (!write(first+completed,data+4*completed)) return false;
  return true;
}

bool NfcLiteDna::stayQuietPersistent() {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  if (n_.commandV(&tag_,0xBC,nullptr,0)) return bad(Error::Frame);
  return n_.lastError()==Error::NoCard && n_.ok();
}

bool NfcLiteDna::inventoryRead(uint8_t first,uint8_t count,uint8_t *data,size_t capacity) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  if (!data || !count || count>12 || first>=63 || count>63-first || capacity<size_t(count)*4)
    return bad(Error::Argument);
  // Option requests UID with the data. Ignore other cards.
  const uint8_t request[]={0x66,0xA0,4,0,first,uint8_t(count-1)};
  if (!n_.exchangeV(request,sizeof(request))) return false;
  if (n_.frame_.count!=9+4*count) return bad(Error::Frame);
  for (uint8_t i=0;i<8;i++)
    if (tag_.uid[i]!=n_.frame_.data[8-i]) return bad(Error::WrongCard);
  memcpy(data,n_.frame_.data+9,4*count);
  return true;
}

bool NfcLiteDna::setEas(bool enabled) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  return n_.commandV(authenticated()?nullptr:&tag_,enabled?0xA2:0xA3,nullptr,0,0);
}
bool NfcLiteDna::easAlarm(uint8_t (&sequence)[32]) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  if (!n_.commandV(&tag_,0xA5,nullptr,0,32)) return false;
  memcpy(sequence,n_.frame_.data+1,32);
  return true;
}
bool NfcLiteDna::readEasId(uint16_t &id) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  const uint8_t mask=0;
  if (!n_.commandV(&tag_,0xA5,&mask,1,2,true)) return false;
  id=n_.frame_.data[1] | (uint16_t(n_.frame_.data[2])<<8);
  return true;
}
bool NfcLiteDna::writeEasId(uint16_t id) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  uint8_t p[]={uint8_t(id),uint8_t(id>>8)};
  return n_.commandV(authenticated()?nullptr:&tag_,0xA7,p,2,0);
}

bool NfcLiteDna::changeCounter(uint16_t value,uint8_t protection,Counter &after) {
  uint8_t request[]={63,uint8_t(value),uint8_t(value>>8),0,protection};
  // Never retransmit a counter operation, even if the ACK is lost.
  if (!n_.commandV(authenticated()?nullptr:&tag_,0x21,request,sizeof(request),0)) return false;
  return readCounter(after);
}
bool NfcLiteDna::incrementCounter(Counter &after) {
  Counter before;
  if (!readCounter(before)) return false;
  if (before.value==0xFFFF || (before.protection && !authenticated())) return bad(Error::Protected);
  if (!changeCounter(1,0,after)) return false;
  return (after.value==before.value+1 && after.protection==before.protection) || bad(Error::Verify);
}
bool NfcLiteDna::presetCounter(uint16_t value,uint8_t protection) {
  if (!authenticated()) return bad(Error::Auth);
  if (value==1 || protection>1) return bad(Error::Argument);
  Counter after;
  if (!changeCounter(value,protection,after)) return false;
  return (after.value==value && after.protection==protection) || bad(Error::Verify);
}

bool NfcLiteDna::lockUserBlock(uint8_t block) {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  if (block>=63) return bad(Error::Protected);
  uint8_t state;
  if (!n_.commandV(&tag_,0x22,&block,1,0) ||
      !n_.iso15693_GetMultipleBlockSecurityStatus(tag_,block,1,&state,1)) return false;
  return (state&1) || bad(Error::Verify);
}
bool NfcLiteDna::lockAfi() {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  return n_.commandV(authenticated()?nullptr:&tag_,0x28,nullptr,0,0);
}
bool NfcLiteDna::lockDsfid() {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  return n_.commandV(&tag_,0x2A,nullptr,0,0);
}
bool NfcLiteDna::lockEas() {
  if (!tag_.isIcodeDna()) return bad(Error::WrongCard);
  return n_.commandV(authenticated()?nullptr:&tag_,0xA4,nullptr,0,0);
}
