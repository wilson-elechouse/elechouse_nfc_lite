#include "NfcLiteSlix.h"
#include <string.h>

static_assert(sizeof(NfcLiteSlix::Image)==153,"SLIX snapshot format");

bool NfcLiteSlix::identify(NfcLite::VSystemInfo &info) {
  if (!tag_.isIcodeSlix()) return bad(Error::WrongCard);
  if (!n_.iso15693_GetSystemInformation(tag_,info)) return false;
  return ((info.flags&4) && info.blockCount==28 && info.blockSize==4) || bad(Error::WrongCard);
}
bool NfcLiteSlix::check() {
  NfcLite::VSystemInfo info;
  return identify(info);
}
bool NfcLiteSlix::read(uint8_t first,uint8_t count,uint8_t *data,size_t capacity) {
  if (!tag_.isIcodeSlix()) return bad(Error::WrongCard);
  if (!count || first>=28 || count>28-first) return bad(Error::Argument);
  return n_.iso15693_ReadMultipleBlocks(tag_,first,count,4,data,capacity);
}
bool NfcLiteSlix::inventoryRead(uint8_t first,uint8_t count,uint8_t *data,size_t capacity) {
  if (!tag_.isIcodeSlix()) return bad(Error::WrongCard);
  if (!data || !count || first>=28 || count>28-first || capacity<4u*count)
    return bad(Error::Argument);
  while (count) {
    const uint8_t batch=count>12?12:count;
    const uint8_t cmd[]={0x66,0xA0,4,0,first,uint8_t(batch-1)};
    if (!n_.exchangeV(cmd,sizeof(cmd))) return false;
    if (n_.frame_.count!=9+4*batch) return bad(Error::Frame);
    for (int i=0;i<8;i++)
      if (tag_.uid[i]!=n_.frame_.data[8-i]) return bad(Error::WrongCard);
    memcpy(data,n_.frame_.data+9,4*batch);
    data+=4*batch;
    count-=batch;
    first+=batch;
  }
  return true;
}

bool NfcLiteSlix::easAlarm(uint8_t (&sequence)[32],bool &responded) {
  responded=false;
  memset(sequence,0,32);
  if (!check()) return false;
  if (!n_.commandV(&tag_,0xA5,nullptr,0,32)) {
    if (n_.lastError()!=Error::NoCard) return false;
    // A disabled EAS flag gives no response. Require a live addressed tag afterwards.
    return check();
  }
  memcpy(sequence,n_.frame_.data+1,32);
  responded=true;
  return true;
}

bool NfcLiteSlix::snapshot(Image &image,bool compareSingles) {
  NfcLite::VSystemInfo info;
  if (!identify(info)) return false;
  if ((info.flags&3)!=3) return bad(Error::Frame);
  memcpy(image.uid,tag_.uid,8);
  image.flags=info.flags;
  image.ic=info.icReference;
  image.dsfid=info.dsfid;
  image.afi=info.afi;
  if (!n_.iso15693_GetMultipleBlockSecurityStatus(tag_,0,28,image.locks,28) ||
      !read(0,28,image.user,sizeof(image.user))) return false;
  if (compareSingles) {
    for (uint8_t i=0;i<28;i++) {
      Block block;
      uint8_t length;
      if (!n_.iso15693_ReadSingleBlock(tag_,i,block,4,length)) return false;
      if (length!=4 || memcmp(block,image.user+4*i,4)) return bad(Error::Verify);
    }
  }
  uint8_t seq[32],again[32];
  bool first,second;
  if (!easAlarm(seq,first) || !easAlarm(again,second)) return false;
  if (first!=second || memcmp(seq,again,32)) return bad(Error::Verify);
  image.alarm=first?1:0;
  return true;
}

bool NfcLiteSlix::writeBlocks(uint8_t first,uint8_t count,const uint8_t *data,size_t size,
                             uint8_t &completed) {
  completed=0;
  if (!data || !count || first>=28 || count>28-first || size!=4u*count) return bad(Error::Argument);
  uint8_t locks[28];
  if (!check() || !n_.iso15693_GetMultipleBlockSecurityStatus(tag_,first,count,locks,28)) return false;
  for (int i=0;i<count;i++) if (locks[i]) return bad(Error::Protected);
  for (;completed<count;completed++)
    if (!n_.iso15693_WriteVerified(tag_,first+completed,data+4*completed,4)) return false;
  return true;
}
bool NfcLiteSlix::write(uint8_t block,const Block &data) {
  uint8_t completed;
  return writeBlocks(block,1,data,4,completed);
}

bool NfcLiteSlix::metadata(bool afi,uint8_t value) {
  NfcLite::VSystemInfo info;
  if (!identify(info)) return false;
  if (!(info.flags&(afi?2:1))) return bad(Error::Frame);
  if ((afi?info.afi:info.dsfid)==value) return true;
  if (!(afi?n_.iso15693_WriteAFI(tag_,value):n_.iso15693_WriteDSFID(tag_,value))) return false;
  if (!identify(info)) return false;
  return (afi?info.afi:info.dsfid)==value || bad(Error::Verify);
}
bool NfcLiteSlix::writeAFI(uint8_t value) { return metadata(true,value); }
bool NfcLiteSlix::writeDSFID(uint8_t value) { return metadata(false,value); }
bool NfcLiteSlix::setEas(bool enabled) {
  if (!check() || !n_.commandV(&tag_,enabled?0xA2:0xA3,nullptr,0,0)) return false;
  uint8_t seq[32];
  bool responded;
  if (!easAlarm(seq,responded)) return false;
  return responded==enabled || bad(Error::Verify);
}
bool NfcLiteSlix::getRandom(uint8_t (&random)[2]) {
  if (!check() || !n_.commandV(&tag_,0xB2,nullptr,0,2)) return false;
  memcpy(random,n_.frame_.data+1,2);
  return true;
}
bool NfcLiteSlix::presentPassword(const Password &password) {
  uint8_t nonce[2],args[5]={0x10};
  if (!getRandom(nonce)) return false;
  for (int i=0;i<4;i++) args[i+1]=password[i]^nonce[i%2];
  const bool ok=n_.commandV(&tag_,0xB3,args,5,0);
  volatile uint8_t *p=args;
  for (int i=0;i<5;i++) p[i]=0;
  volatile uint8_t *f=n_.frame_.data;
  for (size_t i=0;i<sizeof(n_.frame_.data);i++) f[i]=0;
  return ok;
}

// Modern Type 5 MLEN excludes the CC. Older ICODE layouts count it.
// Never extend an advertised area past the 112 physical user bytes.
namespace {
bool layout(const uint8_t *p,uint8_t &length,uint8_t &capacity) {
  length=capacity=0;
  if (p[0]!=0xE1 || (p[1]&0xFC)!=0x40 || !p[2] || p[2]>14 || p[4]!=3) return false;
  uint8_t area=p[2]==14?108:uint8_t(8*p[2]);
  if (p[5]>area-2 || (p[5]!=area-2 && p[6+p[5]]!=0xFE)) return false;
  length=p[5];
  capacity=area-2;
  return true;
}
}

bool NfcLiteSlix::Image::ndef(uint8_t &length,uint8_t &capacity) const {
  return layout(user,length,capacity);
}

bool NfcLiteSlix::readNdef(uint8_t *data,size_t capacity,uint8_t &length) {
  length=0;
  User user;
  uint8_t size,limit;
  if (!read(0,28,user,sizeof(user))) return false;
  if (!layout(user,size,limit)) return bad(Error::Frame);
  if (size>capacity || (!data && size)) return bad(Error::Argument);
  if (size) memcpy(data,user+6,size);
  length=size;
  return true;
}

bool NfcLiteSlix::replaceUser(const User &before,const User &after) {
  User actual;
  uint8_t locks[28];
  if (!check() || !read(0,28,actual,sizeof(actual)) ||
      !n_.iso15693_GetMultipleBlockSecurityStatus(tag_,0,28,locks,28)) return false;
  if (memcmp(actual,before,112)) return bad(Error::Verify);
  if (!memcmp(before,after,112)) return true;
  // Preflight the entire update including the temporary empty length.
  if (locks[1]) return bad(Error::Protected);
  for (int i=0;i<28;i++)
    if (locks[i] && memcmp(before+4*i,after+4*i,4)) return bad(Error::Protected);
  const Block empty={3,0,0xFE,0};
  if (memcmp(before+4,empty,4) && !n_.iso15693_WriteVerified(tag_,1,empty,4)) return false;
  for (uint8_t i=2;i<28;i++)
    if (memcmp(before+4*i,after+4*i,4) && !n_.iso15693_WriteVerified(tag_,i,after+4*i,4))
      return false;
  if (memcmp(after+4,empty,4) && !n_.iso15693_WriteVerified(tag_,1,after+4,4)) return false;
  if (memcmp(before,after,4) && !n_.iso15693_WriteVerified(tag_,0,after,4)) return false;
  return true;
}

bool NfcLiteSlix::formatNdef() {
  User before,after;
  if (!read(0,28,before,sizeof(before))) return false;
  if (before[0]==0xE1 && (before[1]&3)) return bad(Error::Protected);
  const uint8_t header[]={0xE1,0x40,13,1,3,0,0xFE,0};
  memcpy(after,before,112);
  memcpy(after,header,8);
  return replaceUser(before,after);
}

bool NfcLiteSlix::writeNdef(const uint8_t *data,size_t length) {
  if (length>106 || (length && !data)) return bad(Error::Argument);
  User before,after;
  uint8_t old,limit;
  if (!read(0,28,before,sizeof(before))) return false;
  if (!layout(before,old,limit)) return bad(Error::Frame);
  if (before[1]&3) return bad(Error::Protected);
  if (length>limit) return bad(Error::Argument);
  memcpy(after,before,112);
  after[5]=uint8_t(length);
  if (length) memcpy(after+6,data,length);
  if (length<limit) after[6+length]=0xFE;
  return replaceUser(before,after);
}

bool NfcLiteSlix::writeText(const char *text,const char *language) {
  if (!text || !language) return bad(Error::Argument);
  size_t a=strlen(language),b=strlen(text);
  if (!a || a>63 || b>101-a) return bad(Error::Argument);
  uint8_t message[106]={0xD1,1,uint8_t(1+a+b),'T',uint8_t(a)};
  memcpy(message+5,language,a);
  memcpy(message+5+a,text,b);
  return writeNdef(message,5+a+b);
}
bool NfcLiteSlix::writeURI(uint8_t prefix,const char *suffix) {
  if (!suffix || prefix>0x23 || strlen(suffix)>101) return bad(Error::Argument);
  size_t length=strlen(suffix);
  uint8_t message[106]={0xD1,1,uint8_t(1+length),'U',prefix};
  memcpy(message+5,suffix,length);
  return writeNdef(message,5+length);
}
