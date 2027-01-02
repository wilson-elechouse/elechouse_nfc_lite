#include "NfcLiteType2.h"
#include <string.h>

// Type 2 layout: optional Lock Control TLV, padding and one NDEF TLV.
// Read only the declared message. Check trailing bytes separately before writing.
bool NfcLiteType2::loadNdef(uint8_t *buf,size_t size,size_t &offset,size_t &length) {
  using E=NfcLite::Error;
  if (!current()) return false;
  const size_t cap=model_.ccBytes();
  if (!buf || size<cap) return fail(E::Argument);
  uint8_t cc[4];
  if (!readPage(3,cc)) return false;
  if (cc[0]!=0xE1 || cc[1]!=0x10 || cc[2]*8u!=cap || (cc[3]&0xF0))
    return fail(E::Protected);
  if (!fastRead(4,uint8_t(cap/4),buf,size)) return false;
  const uint8_t lock[]={1,3,0xA0,0x0C,0x34};
  const uint8_t ev1Lock[]={1,3,0x90,0x0A,0x34};
  const bool control=(model_.lastUser==39 && !memcmp(buf,lock,5)) ||
                     (model_.lastUser==35 && !memcmp(buf,ev1Lock,5));
  offset=control?5:0;
  while (offset<cap && buf[offset]==0) ++offset;
  if (offset+2>cap || buf[offset]!=3) return fail(E::Frame);
  length=buf[offset+1];
  size_t header=2;
  if (length==255) {
    if (offset+4>cap) return fail(E::Frame);
    length=(uint16_t(buf[offset+2])<<8)|buf[offset+3];
    if (length<255) return fail(E::Frame);
    header=4;
  }
  if (length>cap-offset-header) return fail(E::Frame);
  return true;
}

bool NfcLiteType2::readNdef(uint8_t *message,size_t capacity,size_t &length,
                              uint8_t *scratch,size_t size) {
  length=0;
  size_t pos,n;
  if (!loadNdef(scratch,size,pos,n)) return false;
  if (n>capacity || (n && !message)) return fail(NfcLite::Error::Argument);
  if (n) memmove(message,scratch+pos+(n>=255?4:2),n);
  length=n;
  return true;
}

bool NfcLiteType2::writeNdef(const Uid &uid,const uint8_t *message,size_t length,
                               uint8_t *scratch,size_t size,bool replaceTail) {
  if ((length && !message) || message==scratch) return fail(NfcLite::Error::Argument);
  if (!current()) return false;
  if (memcmp(uid,n_.selected_.uid,7)) return fail(NfcLite::Error::WrongCard);
  size_t pos,old;
  if (!loadNdef(scratch,size,pos,old)) return false;
  const size_t cap=model_.ccBytes(), header=length>=255?4:2;
  size_t tail=pos+(old>=255?4:2)+old;
  while (tail<cap && !scratch[tail]) ++tail;
  if (!replaceTail && tail<cap && scratch[tail]!=0xFE) return fail(NfcLite::Error::Protected);
  if (pos+header>cap || length>cap-pos-header) return fail(NfcLite::Error::Argument);
  scratch[pos+1]=length>=255?255:uint8_t(length);
  if (length>=255) {
    scratch[pos+2]=uint8_t(length>>8);
    scratch[pos+3]=uint8_t(length);
  }
  if (length) memcpy(scratch+pos+header,message,length);
  size_t end=pos+header+length;
  if (end<cap) scratch[end++]=0xFE;
  const size_t start=(pos+1)/4, pages=(end+3)/4-start;
  return update(uid,uint8_t(4+start),uint8_t(pages),scratch+4*start,4*pages,
                int16_t((pos+1)%4));
}
