#include "NfcLiteDesfire.h"
#include <string.h>

bool NfcLiteDesfire::activate(NfcLite::Card &card) {
  error_=Error::None;
  selectedTest_=false;
  number_=limit_=atsLength_=0;
  sw_=0;
  if (!reader_.poll(card)) return fail(Error::Transport);
  if (!(card.sak & 0x20)) return fail(Error::Protocol);
  // FSDI=5 advertises a 64-byte receive frame. CID=0.
  const uint8_t rats[]={0xE0,0x50};
  if (!reader_.transceive(rats,2,ats_,sizeof(ats_),atsLength_)) return fail(Error::Transport);
  if (atsLength_<1 || ats_[0]!=atsLength_) return fail(Error::Protocol);
  const uint8_t t0=atsLength_>1?ats_[1]:2;
  const uint8_t fsci=t0&15;
  if (fsci>8 || (atsLength_>1 && atsLength_<2+bool(t0&16)+bool(t0&32)+bool(t0&64)))
    return fail(Error::Protocol);
  // TB(1) follows the optional TA(1). One reader timer tick is about 302 us.
  fwi_=(t0&0x20)?ats_[2+bool(t0&0x10)]>>4:4;
  if (fwi_>14) return fail(Error::Protocol);
  static const uint8_t frameSize[]={16,24,32,40,48,64,64,64,64};
  limit_=frameSize[fsci];
  selection_=reader_.selectionId_;
  return true;
}

bool NfcLiteDesfire::release() {
  limit_=0;
  if (!reader_.inRelease()) return fail(Error::Transport);
  delay(8);
  return true;
}

// Exchange one wrapped APDU. ISO-DEP chaining and native 91AF are distinct.
// Never resend an I-block after a lost response.
bool NfcLiteDesfire::exchange(uint8_t op,const uint8_t *args,uint8_t len,uint8_t *out,
                              size_t capacity,size_t &used) {
  if (!limit_ || reader_.selectionId_!=selection_) return stop(Error::Inactive);
  if (len>maxPayload() || (len && !args) || (!out && capacity)) return fail(Error::Argument);
  uint8_t tx[61]={0x90,op,0,0,len};
  uint8_t n=5;
  if (len) { memcpy(tx+n,args,len); n+=len; tx[n++]=0; }
  if (!apdu(tx,n,out,capacity,used)) return false;
  if ((sw_>>8)!=0x91) return stop(Error::Protocol);
  return true;
}

// Shared ISO-DEP transport. Append data to out, retain both status bytes in sw_.
bool NfcLiteDesfire::apdu(const uint8_t *request,uint8_t length,uint8_t *out,
                          size_t capacity,size_t &used) {
  error_=Error::None;
  sw_=0;
  if (!limit_ || reader_.selectionId_!=selection_) return stop(Error::Inactive);
  if (!request || length<4 || length+3>limit_ || (!out && capacity) || used>capacity)
    return fail(Error::Argument);
  uint8_t tx[64]={uint8_t(0x02|number_)};
  memcpy(tx+1,request,length);
  uint8_t n=length+1;
  uint8_t tail[2]={},queued=0;
  uint8_t multiplier=1;
  for (uint8_t step=0;step<32;step++) {
    // Use FWT or the requested WTX interval, plus a small timing margin.
    // Allow slow first replies after a card has lost power during an operation.
    uint32_t ticks=(uint32_t(multiplier)<<fwi_)+16;
    if (ticks<512) ticks=512;
    if (ticks>16400) ticks=16400;
    if (!reader_.run(NfcLite::Op::Dep,tx,n,0,uint16_t(ticks))) return stop(Error::Transport);
    multiplier=1;
    const uint8_t *rx=reader_.frame_.data;
    const uint8_t size=reader_.frame_.count;
    if (size==2 && rx[0]==0xF2 && rx[1]>=1 && rx[1]<=59) {
      tx[0]=0xF2; tx[1]=multiplier=rx[1]; n=2;
      continue;
    }
    if (!size || size>62 || (rx[0]&0xEF)!=(0x02|number_)) return stop(Error::Protocol);
    number_^=1;
    for (uint8_t i=1;i<size;i++) {
      if (queued<2) { tail[queued++]=rx[i]; continue; }
      if (used>=capacity) return stop(Error::Capacity);
      out[used++]=tail[0]; tail[0]=tail[1]; tail[1]=rx[i];
    }
    if (rx[0]&0x10) {
      tx[0]=0xA2|number_; n=1;
      continue;
    }
    if (queued!=2) return stop(Error::Protocol);
    sw_=(uint16_t(tail[0])<<8)|tail[1];
    return true;
  }
  return stop(Error::Protocol);
}

bool NfcLiteDesfire::command(uint8_t op,const uint8_t *args,uint8_t len,uint8_t *out,
                             size_t capacity,size_t &used) {
  used=0;
  error_=Error::None;
  for (uint8_t part=0;part<32;part++) {
    sw_=0;
    if (!exchange(op,args,len,out,capacity,used)) return false;
    if (sw_==0x9100) return true;
    if (sw_!=0x91AF) return fail(Error::Status);
    if (!capacity) return stop(Error::Protocol);  // Never continue a write.
    op=0xAF; args=nullptr; len=0;
  }
  return stop(Error::Protocol);
}
bool NfcLiteDesfire::exact(uint8_t op,const uint8_t *args,uint8_t len,uint8_t *out,size_t count) {
  size_t used;
  if (!command(op,args,len,out,count,used)) return false;
  return used==count || stop(Error::Protocol);
}
bool NfcLiteDesfire::getVersion(Version &version) {
  static_assert(sizeof(Version)==28,"DESFire version layout");
  version=Version{};
  return exact(0x60,nullptr,0,reinterpret_cast<uint8_t*>(&version),sizeof(version));
}
bool NfcLiteDesfire::freeMemory(uint32_t &bytes) {
  uint8_t data[3];
  if (!exact(0x6E,nullptr,0,data,3)) return false;
  bytes=data[0]|(uint32_t(data[1])<<8)|(uint32_t(data[2])<<16);
  return true;
}
bool NfcLiteDesfire::keySettings(uint8_t &settings,uint8_t &keys) {
  uint8_t data[2];
  if (!exact(0x45,nullptr,0,data,2)) return false;
  settings=data[0]; keys=data[1];
  return true;
}
bool NfcLiteDesfire::keyVersion(uint8_t keyNo,uint8_t &version) {
  return exact(0x64,&keyNo,1,&version,1);
}
bool NfcLiteDesfire::listApplications(uint8_t *ids,size_t capacity,size_t &count) {
  size_t used;
  count=0;
  if (!command(0x6A,nullptr,0,ids,capacity,used)) return false;
  if (used%3) return stop(Error::Protocol);
  count=used/3;
  return true;
}
bool NfcLiteDesfire::selectApplication(const uint8_t aid[3]) {
  selectedTest_=false;
  if (!exact(0x5A,aid,3,nullptr,0)) return false;
  selectedTest_=sameCard() && !memcmp(testAid_,aid,3);
  return true;
}
bool NfcLiteDesfire::listFiles(uint8_t *files,size_t capacity,size_t &count) {
  return command(0x6F,nullptr,0,files,capacity,count);
}
bool NfcLiteDesfire::fileSettings(uint8_t file,uint8_t *data,size_t capacity,size_t &length) {
  return command(0xF5,&file,1,data,capacity,length);
}

static void put24(uint8_t *p,uint32_t n) {
  p[0]=uint8_t(n); p[1]=uint8_t(n>>8); p[2]=uint8_t(n>>16);
}

bool NfcLiteDesfire::readData(uint8_t file,uint32_t offset,uint8_t *data,size_t length) {
  sw_=0;
  if (!data || !length || length>256 || offset>0xFFFFFFUL-length) return fail(Error::Argument);
  uint8_t args[7]={file};
  put24(args+1,offset);
  put24(args+4,uint32_t(length));
  return exact(0xBD,args,7,data,length);
}

bool NfcLiteDesfire::ndefInfo(NdefInfo &info) {
  info=NdefInfo{};
  uint8_t cc[15],nlen[2];
  if (!readData(1,0,cc,sizeof(cc))) return false;
  if (cc[0] || cc[1]!=15 || (cc[2]>>4)!=2 || cc[7]!=4 || cc[8]!=6 ||
      cc[9]!=0xE1 || cc[10]!=4 || cc[13]!=0) return fail(Error::Protocol);
  if (!readData(2,0,nlen,2)) return false;
  const uint16_t size=(uint16_t(cc[11])<<8)|cc[12];
  const uint16_t length=(uint16_t(nlen[0])<<8)|nlen[1];
  if (size<2 || length>size-2) return fail(Error::Protocol);
  info={0xE104,size,length,cc[2],cc[13],cc[14]};
  return true;
}

bool NfcLiteDesfire::sameCard() const {
  return owned_ && reader_.selected_.length==7 && !memcmp(testUid_,reader_.selected_.uid,7);
}

static const uint8_t picc[3]={};

bool NfcLiteDesfire::createTestApplication(const uint8_t aid[3]) {
  sw_=0;
  if (!aid || !memcmp(aid,picc,3) || owned_ || reader_.selected_.length!=7)
    return fail(Error::Argument);
  if (!selectApplication(picc)) return false;
  uint8_t settings,keys;
  if (!keySettings(settings,keys)) return false;
  if ((settings&6)!=6) return fail(Error::Argument); // Free listing and creation.
  uint32_t freeBytes;
  if (!freeMemory(freeBytes)) return false;
  if (freeBytes<MinTestBytes) return fail(Error::Capacity);
  uint8_t args[]={aid[0],aid[1],aid[2],0x0F,0x01};
  // The PICC rejects duplicate AIDs. Only a confirmed creation grants ownership.
  if (!exact(0xCA,args,5,nullptr,0)) return false;
  memcpy(testUid_,reader_.selected_.uid,7);
  memcpy(testAid_,aid,3);
  owned_=true;
  return true;
}

bool NfcLiteDesfire::createTestFile(uint8_t file,uint32_t size) {
  sw_=0;
  if (!selectedTest_ || !sameCard() || file>31 || !size || size>0xFFFFFFUL)
    return fail(Error::Argument);
  uint8_t args[7]={file,0,0xEE,0xEE}; // Standard data, plain communication, free access.
  put24(args+4,size);
  return exact(0xCD,args,7,nullptr,0);
}

bool NfcLiteDesfire::writeTestData(uint8_t file,uint32_t offset,const uint8_t *data,size_t length) {
  sw_=0;
  if (!selectedTest_ || !sameCard() || !data || !length || length>48 ||
      length+7>maxPayload() || offset>0xFFFFFFUL-length) return fail(Error::Argument);
  uint8_t args[55]={file};
  put24(args+1,offset);
  put24(args+4,uint32_t(length));
  memcpy(args+7,data,length);
  return exact(0x3D,args,uint8_t(7+length),nullptr,0);
}

bool NfcLiteDesfire::deleteTestApplication(Proof proof) {
  sw_=0;
  if (!sameCard() || !proof) return fail(Error::Argument);
  if (!selectApplication(testAid_)) return false;
  uint8_t slot=0,challenge[8],token[16],expected[8],response[8];
  size_t n=0;
  if (!exchange(0x0A,&slot,1,challenge,8,n)) return false;
  if (sw_!=0x91AF || n!=8 || !proof(challenge,token,expected)) return stop(Error::Auth);
  n=0;
  if (!exchange(0xAF,token,16,response,8,n)) return false;
  if (sw_!=0x9100 || n!=8 || memcmp(response,expected,8)) return stop(Error::Auth);
  if (!exact(0xDA,testAid_,3,nullptr,0)) return false;
  owned_=selectedTest_=false;
  return true;
}
