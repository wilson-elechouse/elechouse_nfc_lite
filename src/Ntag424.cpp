#include "NfcLiteNtag424.h"
#include <string.h>

bool NfcLiteNtag424::Info::fixedUid() const {
  return card.length==7 && card.uid[0]==4 && !memcmp(card.uid,version+14,7);
}

bool NfcLiteNtag424::iso(const uint8_t *cmd,uint8_t len,uint8_t *data,size_t size) {
  size_t used=0;
  if (!dep_.apdu(cmd,len,data,size,used)) return false;
  if (dep_.status()!=0x9000) return dep_.fail(Error::Status);
  return used==size || dep_.stop(Error::Protocol);
}

bool NfcLiteNtag424::activate() {
  clearSession();
  info_=Info{};
  if (!dep_.activate(info_.card)) return false;
  size_t n=0;
  uint8_t *v=info_.version;
  if (!dep_.command(0x60,nullptr,0,v,sizeof(info_.version),n)) return false;
  info_.versionLength=uint8_t(n);
  if ((n!=28 && n!=29) || v[0]!=4 || v[1]!=4 || (v[2]&15)!=2 ||
      v[3]!=0x30 || v[5]!=0x11 || v[6]!=5 || v[7]!=4 || v[8]!=4 ||
      v[9]!=2 || v[12]!=0x11 || v[13]!=5) return dep_.stop(Error::Protocol);
  const uint8_t select[]={0,0xA4,4,0,7,0xD2,0x76,0,0,0x85,1,1,0};
  if (!iso(select,sizeof(select))) return false;
  const uint16_t sizes[]={32,256,128};
  for (uint8_t i=0;i<3;++i) {
    File &f=info_.files[i];
    if (!dep_.fileSettings(i+1,f.raw,sizeof(f.raw),n)) return false;
    f.length=uint8_t(n);
    if (n<7 || f.raw[0]!=0 || f.raw[6]!=0 || f.size()!=sizes[i])
      return dep_.stop(Error::Protocol);
  }
  active_=true;
  return true;
}

bool NfcLiteNtag424::keyVersion(uint8_t slot,uint8_t &value) {
  if (!active_ || secure_ || slot>4) return reject();
  return dep_.keyVersion(slot,value);
}

bool NfcLiteNtag424::readSignature(uint8_t (&signature)[56]) {
  if (!active_ || secure_ || !info_.fixedUid()) return reject();
  const uint8_t zero=0;
  size_t used=0;
  if (!dep_.exchange(0x3C,&zero,1,signature,56,used)) return false;
  // AN12196 shows 9190 for Read_Sig. The product data sheet lists 9100.
  if (status()!=0x9190 && status()!=0x9100) return dep_.fail(Error::Status);
  return used==56 || dep_.stop(Error::Protocol);
}

bool NfcLiteNtag424::readable(uint8_t file,uint16_t offset,uint8_t *data,size_t length) {
  if (!active_ || secure_ || file<1 || file>3 || !data || !length) return reject();
  const File &f=info_.files[file-1];
  return (f.plain() && f.freeRead() && offset<f.size() && length<=size_t(f.size()-offset))
         || reject();
}

bool NfcLiteNtag424::readData(uint8_t file,uint16_t offset,uint8_t *data,size_t length) {
  if (!readable(file,offset,data,length)) return false;
  uint8_t args[]={file,uint8_t(offset),0,0,uint8_t(length),uint8_t(length>>8),0};
  return dep_.exact(0xAD,args,sizeof(args),data,length);
}

bool NfcLiteNtag424::readBinary(uint8_t file,uint16_t offset,uint8_t *data,size_t length) {
  if (!readable(file,offset,data,length)) return false;
  const uint8_t select[]={0,0xA4,2,0x0C,2,0xE1,uint8_t(file+2)};
  const uint8_t read[]={0,0xB0,0,uint8_t(offset),uint8_t(length)};
  return iso(select,sizeof(select)) && iso(read,sizeof(read),data,length);
}

bool NfcLiteNtag424::writeNdefBytes(const uint8_t (&uid)[7],uint16_t offset,
                                   const uint8_t *data,size_t length) {
  const File &f=info_.files[1];
  if (!active_ || secure_ || !info_.fixedUid() || memcmp(uid,info_.card.uid,7) ||
      !f.plain() || !f.freeRead() || !f.freeWrite() || !data || !length ||
      offset>=256 || length>size_t(256-offset) || length>48 || length+7>dep_.maxPayload())
    return reject();
  uint8_t args[55]={2,uint8_t(offset),0,0,uint8_t(length),0,0};
  memcpy(args+7,data,length);
  return dep_.exact(0x8D,args,uint8_t(length+7),nullptr,0);
}

bool NfcLiteNtag424::readNdef(uint8_t *message,size_t capacity,size_t &length) {
  length=0;
  uint8_t header[2];
  if (!readData(2,0,header,2)) return false;
  const size_t n=(uint16_t(header[0])<<8)|header[1];
  if (n>254) return reject(Error::Protocol);
  if (n>capacity) return reject(Error::Capacity);
  if (n && !readData(2,2,message,n)) return false;
  length=n;
  return true;
}

bool NfcLiteNtag424::writeNdef(const uint8_t (&uid)[7],const uint8_t *message,size_t length) {
  if (length>254 || (length && !message) || dep_.maxPayload()<9) return reject();
  const size_t chunk=dep_.maxPayload()-7;
  uint8_t buf[48]={};
  if (length+2<=chunk) {
    buf[1]=uint8_t(length);
    if (length) memcpy(buf+2,message,length);
    return writeNdefBytes(uid,0,buf,length+2);
  }
  // Publish NLEN last for multi-command messages. Keep a backup in case of interruption.
  if (!writeNdefBytes(uid,0,buf,2)) return false;
  for (size_t pos=0;pos<length;) {
    size_t n=length-pos;
    if (n>chunk) n=chunk;
    if (!writeNdefBytes(uid,uint16_t(pos+2),message+pos,n)) return false;
    pos+=n;
  }
  buf[1]=uint8_t(length);
  return writeNdefBytes(uid,0,buf,2);
}
