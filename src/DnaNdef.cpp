#include "NfcLiteDna.h"
#include <string.h>

bool NfcLiteDna::formatNdef(uint8_t blocks) {
  if (blocks<3 || blocks>63) return bad(Error::Argument);
  State s;
  if (!inspect(0,s)) return false;
  if (s.global==Enabled && (s.policy!=0x30 || blocks>s.boundary)) return bad(Error::Protected);
  uint8_t locks[63];
  if (!n_.iso15693_GetMultipleBlockSecurityStatus(tag_,0,blocks,locks,sizeof(locks))) return false;
  for (uint8_t i=0;i<blocks;++i) if (locks[i]&1) return bad(Error::Protected);
  // MLEN excludes the CC. Round down so the area never enters a reserved block.
  const Block cc={0xE1,0x40,uint8_t((blocks-1)/2),1};
  const Block empty={3,0,0xFE,0};
  return write(1,empty) && write(0,cc);
}

bool NfcLiteDna::layout(uint8_t *image, uint8_t &size, bool writing) {
  if (!read(0,1,image,4)) return false;
  if (image[0]!=0xE1 || (image[1]&0xFC)!=0x40 || !image[2] || image[2]>31)
    return bad(Error::Frame);
  if (writing && (image[1]&3)) return bad(Error::Protected);
  size=image[2]*8;
  if (!read(1,size/4,image,size)) return false;
  // This profile supports a single NDEF message TLV at offset 4.
  if (image[0]!=3 || image[1]>size-2) return bad(Error::Frame);
  if (image[1]<size-2 && image[2+image[1]]!=0xFE) return bad(Error::Frame);
  return true;
}
bool NfcLiteDna::readNdef(uint8_t *data, size_t capacity, uint8_t &length) {
  uint8_t image[248], size;
  length=0;
  if (!layout(image,size,false)) return false;
  if (image[1]>capacity || (!data && image[1])) return bad(Error::Argument);
  length=image[1];
  if (length) memcpy(data,image+2,length);
  return true;
}
bool NfcLiteDna::writeNdef(const uint8_t *data, uint8_t length) {
  if ((!data && length) || length>246) return bad(Error::Argument);
  uint8_t image[248], size;
  if (!layout(image,size,true)) return false;
  if (length>size-2) return bad(Error::Argument);
  if (length==image[1] && (!length || !memcmp(image+2,data,length))) return true;
  uint8_t next[248]={3,length};
  if (length) memcpy(next+2,data,length);
  if (length<size-2) next[2+length]=0xFE;
  const Block empty={3,0,0xFE,0};
  if (image[1] && !write(1,empty)) return false;
  // Change only blocks spanning the old or new TLV. Commit length last.
  const uint16_t span=3u+(length>image[1]?length:image[1]);
  for (uint16_t i=4;i<size && i<span;i+=4)
    if (memcmp(next+i,image+i,4) && !write(uint8_t(1+i/4),next+i)) return false;
  return length==0 || write(1,next);
}

bool NfcLiteDna::writeText(const char *text, const char *lang) {
  if (!text || !lang) return bad(Error::Argument);
  const size_t a=strlen(lang), b=strlen(text);
  if (!a || a>15 || b>241-a) return bad(Error::Argument);
  uint8_t d[246]={0xD1,1,uint8_t(b+a+1),'T',uint8_t(a)};
  memcpy(d+5,lang,a);
  memcpy(d+5+a,text,b);
  return writeNdef(d,uint8_t(5+a+b));
}
bool NfcLiteDna::writeURI(uint8_t prefix, const char *suffix) {
  if (!suffix || prefix>0x23) return bad(Error::Argument);
  const size_t len=strlen(suffix);
  if (len>241) return bad(Error::Argument);
  uint8_t d[246]={0xD1,1,uint8_t(1+len),'U',prefix};
  memcpy(d+5,suffix,len);
  return writeNdef(d,uint8_t(5+len));
}
bool NfcLiteDna::readRecord(Record &record) {
  record=Record{};
  uint8_t d[246], length;
  if (!readNdef(d,sizeof(d),length)) return false;
  if (!length) return true;
  if (length<5 || d[0]!=0xD1 || d[1]!=1 || d[2]!=length-4)
    return bad(Error::Frame);
  size_t start=5;
  if (d[3]=='T') {
    if (!d[4] || d[4]>=sizeof(record.language) || start+d[4]>length) return bad(Error::Frame);
    memcpy(record.language,d+start,d[4]);
    start+=d[4];
    record.kind=Record::Text;
  } else if (d[3]=='U') {
    record.kind=Record::URI;
    record.prefix=d[4];
  } else return bad(Error::Frame);
  memcpy(record.value,d+start,length-start);
  return true;
}
