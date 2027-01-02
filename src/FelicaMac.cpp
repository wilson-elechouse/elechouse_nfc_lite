#include "NfcLiteFelicaMac.h"
#include <string.h>

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_idf_version.h>
#include <mbedtls/des.h>
#if !defined(MBEDTLS_DES_C) && ESP_IDF_VERSION_MAJOR==5 && ESP_IDF_VERSION_MINOR==5 && defined(CONFIG_ESP_WIFI_ENTERPRISE_SUPPORT)
// The stock Arduino ESP32 3.3.8 core disables mbedTLS DES. Use the existing
// ESP-IDF 5.5 supplicant implementation. ABI from src/crypto/des_i.h.
#define NFC_LITE_IDF_DES
extern "C" {
struct des3_key_s { uint32_t ek[3][32],dk[3][32]; };
void des3_key_setup(const uint8_t *,des3_key_s *);
void des3_encrypt(const uint8_t *,const des3_key_s *,uint8_t *);
}
#endif
#endif

namespace {
using Mac=NfcLiteFelicaMac;
using Block=Mac::Block;
void wipe(void *p,size_t n) {
  volatile uint8_t *v=static_cast<volatile uint8_t*>(p);
  while (n--) *v++=0;
}
bool equal8(const uint8_t *a,const uint8_t *b) {
  volatile uint8_t diff=0;
  for (int i=0;i<8;i++) diff=uint8_t(diff|(a[i]^b[i]));
  return diff==0;
}
void reverse8(uint8_t *out,const uint8_t *in) {
  for (int i=0;i<8;i++) out[i]=in[7-i];
}

// Lite-S stores the least significant byte of each DES word first.
// Keep the chaining value and session key in cipher order between operations.
struct Chain {
  Mac::Encrypt enc;
  uint8_t key[16],cv[8],input[8];
  explicit Chain(Mac::Encrypt f) : enc(f),cv{} {}
  ~Chain() { wipe(this,sizeof(*this)); }
  bool add(const uint8_t *p) {
    for (int i=0;i<8;i++) input[i]=p[7-i]^cv[i];
    return enc && enc(key,input,cv);
  }
  bool derive(const uint8_t *ck,const uint8_t *rc,uint8_t *sk) {
    reverse8(key,ck);
    reverse8(key+8,ck+8);
    if (!add(rc)) return false;
    memcpy(sk,cv,8);
    if (!add(rc+8)) return false;
    memcpy(sk+8,cv,8);
    return true;
  }
  bool sign(const uint8_t *sk,const uint8_t *iv,const uint8_t *blocks,int count,
            const uint8_t *data,uint8_t *out,const uint8_t *counter=nullptr) {
    reverse8(cv,iv);
    if (counter) {
      // Write With MAC uses SK2, SK1 and the current 24-bit WCNT.
      memcpy(key,sk+8,8);
      memcpy(key+8,sk,8);
      const uint8_t header[]={counter[0],counter[1],counter[2],0,blocks[0],0,0x91,0};
      if (!add(header)) return false;
    } else {
      memcpy(key,sk,16);
      if (blocks) {
        uint8_t header[8];
        memset(header,0xFF,8);
        for (int i=0;i<=count;i++) {
          header[i*2]=i<count?blocks[i]:0x91;
          header[i*2+1]=0;
        }
        if (!add(header)) return false;
      }
    }
    for (int i=0;i<count*2;i++) if (!add(data+8*i)) return false;
    reverse8(out,cv);
    return true;
  }
};
bool allowed(uint8_t block) {
  return block<=14 || (block>=0x82 && block<=0x85) || block==0x87 ||
         block==0x88 || block==0x90 || block==0x92 || block==0xA0;
}
uint32_t counter(const uint8_t *p) {
  return uint32_t(p[0])|(uint32_t(p[1])<<8)|(uint32_t(p[2])<<16);
}
bool headroom(const uint8_t *mc,const uint8_t *wcnt) {
  return (mc[2]==255 && counter(wcnt)<0xFFFFFF) ||
         (!mc[2] && counter(wcnt)<0xFFFE00);
}
}

bool Mac::platformEncrypt(const uint8_t *key,const uint8_t *in,uint8_t *out) {
#if defined(ARDUINO_ARCH_ESP32) && defined(MBEDTLS_DES_C)
  mbedtls_des3_context ctx;
  mbedtls_des3_init(&ctx);
  bool ok=!mbedtls_des3_set2key_enc(&ctx,key) && !mbedtls_des3_crypt_ecb(&ctx,in,out);
  mbedtls_des3_free(&ctx);
  return ok;
#elif defined(NFC_LITE_IDF_DES)
  des3_key_s ctx;
  uint8_t k[24];
  memcpy(k,key,16);
  memcpy(k+16,key,8);
  des3_key_setup(k,&ctx);
  des3_encrypt(in,&ctx,out);
  wipe(&ctx,sizeof(ctx));
  wipe(k,sizeof(k));
  return true;
#else
  (void)key; (void)in; (void)out;
  return false; // Supply a platform-specific Encrypt callback.
#endif
}

bool Mac::selfTest(Encrypt encrypt) {
  // Sony Lite-S User's Manual v1.4, Table 6-12. Compute in RAM only.
  const Block rc={0xF1,0x87,0x5A,1,0xF9,0xB2,0x9E,0x4C,6,0xA1,0xCE,0xC4,0x16,0x55,0x85,0xCF};
  const Block id={0x29,0x9F,0xFA,0x53,0xAB,0x75,0x87,0x6E,0x57,0x4E,0x10,0x2A,0x94,0x16,0xBC,0x8E};
  const uint8_t sony[][8]={{0xEE,0xF4,0xB0,0xBB,0x5E,0x3B,0x6C,0x8B},
                           {0x4E,0xC7,0xC5,0x5A,0x17,0x29,0xCA,0xAE},
                           {0xD9,0x9A,0xE9,0x6E,0x0C,0x48,0x2C,0xE4}};
  Block ck,sk;
  uint8_t data[48],result[8],blocks[]={0x82,0x82,0x82};
  memset(ck,0xFF,16);
  if (!Chain(encrypt).derive(ck,rc,sk)) return false;
  for (int i=0;i<3;i++) {
    memcpy(data+16*i,id,16);
    if (!Chain(encrypt).sign(sk,rc,blocks,i+1,data,result) || !equal8(sony[i],result)) return false;
  }
  // Independent synthetic vectors with distinct key halves and a nonzero WCNT.
  for (int i=0;i<16;i++) ck[i]=uint8_t(i);
  const uint8_t legacy[]={0xF7,0xB2,0x53,0xF9,0x7D,0x6E,0xCA,0x9E};
  const uint8_t read[]={0xF4,0x40,0xFA,0x4C,0xF1,0xA3,0x78,0xD8};
  const uint8_t write[]={0xBF,0x8C,0x5E,0x51,0xFC,0x70,0xC6,0x63};
  const uint8_t state=0x92,wcnt[]={0x56,0x34,0x12};
  Block value={1};
  blocks[1]=0x87;
  memset(data+16,0,16);
  return Chain(encrypt).derive(ck,rc,sk) &&
         Chain(encrypt).sign(sk,rc,nullptr,1,id,result) && equal8(legacy,result) &&
         Chain(encrypt).sign(sk,rc,blocks,2,data,result) && equal8(read,result) &&
         Chain(encrypt).sign(sk,rc,&state,1,value,result,wcnt) && equal8(write,result);
}

void Mac::clear() {
  valid_=mutual_=false;
  wipe(sessionKey_,sizeof(sessionKey_));
  wipe(iv_,sizeof(iv_));
  wipe(id_,sizeof(id_));
}
bool Mac::fail(Error error) {
  clear();
  return tag_.fail(error);
}
bool Mac::authenticated() const {
  const auto &n=tag_.n_;
  return valid_ && tag_.selected_ && n.active_ && n.fMode_ &&
         selection_==n.selectionId_ && tag_.session_==selection_ && challenge_==tag_.challengeId_;
}
bool Mac::release() {
  clear();
  if (tag_.session_!=selection_ || tag_.challengeId_!=challenge_) return tag_.fail(Error::NotSelected);
  return tag_.release();
}

bool Mac::challenge(const Idm &idm,const Block &rc) {
  clear();
  if (!tag_.current()) return false;
  if (memcmp(tag_.card_.idm,idm,8)) return fail(Error::WrongCard);
  uint8_t cmd[32]={32,8};
  memcpy(cmd+2,idm,8);
  cmd[10]=1; cmd[11]=9; cmd[13]=1; cmd[14]=0x80; cmd[15]=0x80;
  memcpy(cmd+16,rc,16);
  // A lost reply can still mean the card has replaced its session key.
  selection_=tag_.session_;
  challenge_=++tag_.challengeId_;
  return tag_.exchange(cmd,sizeof(cmd),12);
}

// Use a single RF command. Splitting the block list would change the authenticator.
bool Mac::readFrame(uint8_t first,uint8_t second,bool legacy,uint8_t *response) {
  if (!tag_.current() || selection_!=tag_.session_ || challenge_!=tag_.challengeId_)
    return fail(Error::NotSelected);
  const uint8_t count=second==0xFF?2:3;
  uint8_t cmd[20]={uint8_t(14+count*2),6};
  memcpy(cmd+2,tag_.card_.idm,8);
  cmd[10]=1; cmd[11]=11; cmd[13]=count; cmd[14]=0x80; cmd[15]=first;
  cmd[16]=0x80; cmd[17]=second;
  cmd[cmd[0]-2]=0x80; cmd[cmd[0]-1]=legacy?0x81:0x91;
  if (!tag_.exchange(cmd,cmd[0],uint8_t(13+16*count))) { clear(); return false; }
  const auto *p=tag_.n_.frame_.data;
  const uint8_t zero[8]={};
  if (p[12]!=count || !equal8(p+13+16*count-8,zero)) return fail(Error::Frame);
  memcpy(response,p+13,16*count);
  return true;
}

bool Mac::checkResponses(const Tag::Image &expected,const Block &a,const Block &b) {
  clear();
  if (!memcmp(a,b,16)) return fail(Error::Argument);
  // Check repeatability within each challenge and change across challenges.
  const uint8_t pairs[][2]={{0x82,0xFF},{0x82,0xFF},{0x82,0x87},{0x82,0x90},{0,1}};
  const uint8_t *first[]={expected.id,expected.id,expected.id,expected.id,expected.user[0]};
  const uint8_t *second[]={nullptr,nullptr,expected.keyVersion,expected.wcnt,expected.user[1]};
  uint8_t previous[5][8],one[48],two[48],zero[8]={};
  for (int round=0;round<2;round++) {
    if (!(round?challenge(expected.idm,b):challenge(expected.idm,a))) return false;
    for (int i=0;i<5;i++) {
      const auto *q=pairs[i];
      const int size=second[i]?32:16;
      if (!readFrame(q[0],q[1],i==0,one) || !readFrame(q[0],q[1],i==0,two)) return false;
      if (memcmp(first[i],one,16) || (second[i] && memcmp(second[i],one+16,16)) ||
          memcmp(one,two,size+16) || equal8(one+size,zero) ||
          (round && equal8(one+size,previous[i]))) return fail(Error::Verify);
      memcpy(previous[i],one+size,8);
    }
    if (equal8(previous[0],previous[1])) return fail(Error::Verify);
  }
  return true;
}

bool Mac::requestProof(const Idm &idm,const Block &rc,uint8_t (&reply)[48]) {
  return challenge(idm,rc) && readFrame(0x82,0x87,false,reply);
}

bool Mac::checked(uint8_t first,uint8_t second,uint8_t *response) {
  if (!readFrame(first,second,false,response)) return false;
  const uint8_t blocks[]={first,second};
  const int count=second==0xFF?1:2;
  uint8_t code[8];
  if (!Chain(encrypt_).sign(sessionKey_,iv_,blocks,count,response,code) ||
      !equal8(code,response+16*count)) return fail(Error::Auth);
  return true;
}

bool Mac::authenticate(const Idm &idm,const Block &expectedId,const Block &ck,Random random) {
  clear();
  Block rc;
  if (!random || !encrypt_ || !random(rc)) return fail(Error::Argument);
  if (!challenge(idm,rc)) return false;
  if (!Chain(encrypt_).derive(ck,rc,sessionKey_)) return fail(Error::Auth);
  memcpy(iv_,rc,8);
  uint8_t data[48];
  if (!checked(0x82,0x87,data)) return false;
  if (memcmp(expectedId,data,16)) return fail(Error::WrongCard);
  memcpy(id_,data,16);
  valid_=true;
  return true;
}

bool Mac::readVerified(uint8_t block,Block &out) {
  if (!authenticated()) return fail(Error::NotSelected);
  if (!allowed(block)) return fail(Error::Argument);
  uint8_t data[32];
  if (!checked(block,0xFF,data)) return false;
  memcpy(out,data,16);
  return true;
}

bool Mac::readVerified(uint8_t first,uint8_t second,Block &a,Block &b) {
  if (!authenticated()) return fail(Error::NotSelected);
  if (!allowed(first) || !allowed(second) || &a==&b) return fail(Error::Argument);
  uint8_t data[48];
  if (!checked(first,second,data)) return false;
  memcpy(a,data,16);
  memcpy(b,data+16,16);
  return true;
}

bool Mac::writeMac(uint8_t block,const Block &data,const uint8_t *wcnt) {
  if (!authenticated()) return fail(Error::NotSelected);
  if (block>=14 && block!=0x92) return fail(Error::Protected);
  uint8_t cmd[50]={50,8};
  memcpy(cmd+2,tag_.card_.idm,8);
  cmd[10]=1; cmd[11]=9; cmd[13]=2; cmd[14]=0x80; cmd[15]=block; cmd[16]=0x80; cmd[17]=0x91;
  memcpy(cmd+18,data,16);
  if (!Chain(encrypt_).sign(sessionKey_,iv_,&block,1,data,cmd+34,wcnt)) return fail(Error::Auth);
  memcpy(cmd+42,wcnt,3);
  if (!tag_.exchange(cmd,sizeof(cmd),12)) { clear(); return false; }
  return true;
}

bool Mac::authenticateReader() {
  if (!authenticated()) return fail(Error::NotSelected);
  if (mutual_) return fail(Error::Argument);
  Block mc,state,id,wcnt,after;
  if (!readVerified(0x88,0x92,mc,state)) return false;
  if (mc[12]!=1 || state[0] || state[8]) return fail(Error::Protected);
  if (!readVerified(0x82,0x90,id,wcnt)) return false;
  if (memcmp(id,id_,16)) return fail(Error::WrongCard);
  if (!headroom(mc,wcnt)) return fail(Error::Protected);
  const Block enable={1};
  if (!writeMac(0x92,enable,wcnt) || !readVerified(0x92,0x90,state,after)) return false;
  if (memcmp(state,enable,16) || counter(after)!=counter(wcnt)+1) return fail(Error::Verify);
  mutual_=true;
  return true;
}

bool Mac::writeVerified(uint8_t block,const Block &data) {
  if (!authenticated()) return fail(Error::NotSelected);
  if (block>=14) return fail(Error::Protected);
  Block mc,crc,old,wcnt,after;
  if (!readVerified(0x88,0xA0,mc,crc)) return false;
  const int byte=block/8,bit=1<<(block%8);
  if (crc[0] || !(mc[byte]&bit) || (!mutual_ && ((mc[6+byte]|mc[8+byte])&bit)))
    return fail(Error::Protected);
  if (!readVerified(block,0x90,old,wcnt)) return false;
  if (!memcmp(old,data,16)) return true;
  if (!headroom(mc,wcnt)) return fail(Error::Protected);
  if (!writeMac(block,data,wcnt) || !readVerified(block,0x90,old,after)) return false;
  if (memcmp(old,data,16) || counter(after)!=counter(wcnt)+1) return fail(Error::Verify);
  return true;
}
