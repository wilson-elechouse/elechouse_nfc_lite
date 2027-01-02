#include "NfcLiteUltralightAES.h"
#include <string.h>
#if defined(ARDUINO_ARCH_ESP32)
#include <mbedtls/aes.h>
#include <mbedtls/cmac.h>
#include <mbedtls/platform_util.h>

namespace {
struct Handshake {
  uint8_t b[16],request[33],response[17],message[32],sv[32],rotated[16];
  ~Handshake() { mbedtls_platform_zeroize(this,sizeof(*this)); }
};

bool cbc(const uint8_t *key,bool encrypt,const uint8_t *in,uint8_t *out,size_t n) {
  uint8_t iv[16]={}; // A fresh zero IV for each of the three protocol messages.
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  int rc=encrypt ? mbedtls_aes_setkey_enc(&ctx,key,128) : mbedtls_aes_setkey_dec(&ctx,key,128);
  if (!rc) rc=mbedtls_aes_crypt_cbc(&ctx,encrypt?MBEDTLS_AES_ENCRYPT:MBEDTLS_AES_DECRYPT,n,iv,in,out);
  mbedtls_aes_free(&ctx);
  return rc==0;
}

bool cmac(const uint8_t *key,const uint8_t *input,size_t n,uint8_t *out) {
  const auto *cipher=mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
  return cipher && mbedtls_cipher_cmac(cipher,key,128,input,n,out)==0;
}

bool challenge(Handshake &h,const uint8_t *key,const uint8_t *a,const uint8_t *encB) {
  if (!cbc(key,false,encB,h.b,16)) return false;
  memcpy(h.message,a,16);
  memcpy(h.message+16,h.b+1,15);
  h.message[31]=h.b[0];
  h.request[0]=0xAF;
  return cbc(key,true,h.message,h.request+1,32);
}

bool confirm(Handshake &h,const uint8_t *key,const uint8_t *a,const uint8_t *reply) {
  if (!cbc(key,false,reply,h.rotated,16)) return false;
  uint8_t diff=0;
  for (int i=0;i<16;i++) diff|=uint8_t(h.rotated[i]^a[(i+1)%16]);
  return !diff;
}

bool sessionKey(Handshake &h,const uint8_t *key,const uint8_t *a,uint8_t *out) {
  const uint8_t prefix[]={0x5A,0xA5,0,1,0,0x80};
  memcpy(h.sv,prefix,6);
  memcpy(h.sv+6,a,2);
  for (int i=0;i<6;i++) h.sv[8+i]=a[2+i]^h.b[i];
  memcpy(h.sv+14,h.b+6,10);
  memcpy(h.sv+24,a+8,8);
  return cmac(key,h.sv,sizeof(h.sv),out);
}

// AN13452 section 4.1. Number each command and reply separately, including ACKs.
bool mac8(const uint8_t *key,uint16_t sequence,const uint8_t *data,size_t n,uint8_t *out) {
  uint8_t input[54]={uint8_t(sequence),uint8_t(sequence>>8)},full[16];
  if (n>sizeof(input)-2) return false;
  if (n) memcpy(input+2,data,n);
  if (!cmac(key,input,2+n,full)) return false;
  for (int i=0;i<8;i++) out[i]=full[2*i+1];
  mbedtls_platform_zeroize(full,sizeof(full));
  return true;
}
}
#endif

using ErrorAES=NfcLite::Error;

void NfcLiteUltralightAES::clearSession() {
  authenticated_=session_=mac_=false;
  sequence_=0;
#if defined(ARDUINO_ARCH_ESP32)
  mbedtls_platform_zeroize(macKey_,sizeof(macKey_));
#endif
}

bool NfcLiteUltralightAES::abortSession(ErrorAES error) {
  clearSession();
  model_=Model{};
  n_.inRelease();
  return fail(error);
}

bool NfcLiteUltralightAES::readSignature(uint8_t (&signature)[48]) {
  const uint8_t cmd[]={0x3C,0};
  return exchange(cmd,2,signature,48);
}

bool NfcLiteUltralightAES::virtualCardSelect(const uint8_t (&iid)[16],
                                            const uint8_t (&capabilities)[4],uint8_t &vctid) {
  if (session_) return fail(ErrorAES::Argument);
  uint8_t cmd[21]={0x4B};
  memcpy(cmd+1,iid,16);
  memcpy(cmd+17,capabilities,4);
  return exchange(cmd,sizeof(cmd),&vctid,1);
}

bool NfcLiteUltralightAES::authenticate(Key slot,const Block &key,const Block &a,Messaging mode) {
  if (!current()) return false;
  if (session_ || uint8_t(slot)>1 || uint8_t(mode)>1) return fail(ErrorAES::Argument);
#if defined(ARDUINO_ARCH_ESP32)
  Handshake h={};
  const uint8_t cmd[]={0x1A,uint8_t(slot)};
  if (!n_.run(NfcLite::Op::Dep,cmd,2,17,64)) return abortSession(n_.lastError());
  memcpy(h.response,n_.frame_.data,17);
  if (h.response[0]!=0xAF || !challenge(h,key,a,h.response+1)) return abortSession(ErrorAES::Auth);
  if (!n_.run(NfcLite::Op::Dep,h.request,33,17,64)) return abortSession(n_.lastError());
  memcpy(h.response,n_.frame_.data,17);
  if (h.response[0] || !confirm(h,key,a,h.response+1)) return abortSession(ErrorAES::Auth);
  if (mode==Messaging::Mac && !sessionKey(h,key,a,macKey_)) return abortSession(ErrorAES::Auth);
  session_=true;
  authenticated_=slot==Key::DataProtection;
  mac_=mode==Messaging::Mac;
  sequence_=0;
  return true;
#else
  (void)key; (void)a;
  return fail(ErrorAES::Argument);
#endif
}

bool NfcLiteUltralightAES::exchange(const uint8_t *tx,uint8_t count,uint8_t *out,uint8_t size) {
  if (!current()) { clearSession(); return false; }
  if (!mac_) {
    if (NfcLiteType2::exchange(tx,count,out,size)) return true;
    return session_ ? abortSession(n_.lastError()) : false;
  }
#if defined(ARDUINO_ARCH_ESP32)
  uint8_t packet[14],expected[8];
  if (count>6 || size>52 || sequence_>=0xFFFE) return abortSession(ErrorAES::Argument);
  memcpy(packet,tx,count);
  if (!mac8(macKey_,sequence_,tx,count,packet+count)) return abortSession(ErrorAES::Auth);
  if (!n_.run(NfcLite::Op::Dep,packet,count+8,size+8,64)) return abortSession(n_.lastError());
  const auto *p=n_.frame_.data;
  if (!mac8(macKey_,sequence_+1,p,size,expected)) return abortSession(ErrorAES::Auth);
  uint8_t diff=0;
  for (int i=0;i<8;i++) diff|=uint8_t(expected[i]^p[size+i]);
  if (diff) return abortSession(ErrorAES::Auth);
  sequence_+=2;
  if (size) memcpy(out,p,size);
  return true;
#else
  return fail(ErrorAES::Argument);
#endif
}

bool NfcLiteUltralightAES::selfTest() {
#if defined(ARDUINO_ARCH_ESP32)
  // Public interoperability examples from NXP AN13452, sections 3 and 4.
  const uint8_t key[16]={},cmd=0x60;
  const uint8_t rndA[]={0x42,0xBD,0xF7,0xE0,0x8E,0x11,0x0F,0x14,0xB6,0xD3,0x32,0x3D,0x14,0xF1,0xC2,0xB9};
  const uint8_t encB[]={0x37,0x41,0x42,0xDA,0xFB,0x0A,0xB9,0x71,0x83,0xD8,0x46,0xEB,0x7E,0xD3,0x79,0xE0};
  const uint8_t part2[]={0x79,0x46,0x93,0xB2,0xA3,0x1E,0x7F,0x10,0x96,0x4A,0x2B,0xD8,0x34,0x59,0x0A,0xC4,0x85,0xF8,0x4E,0x9F,0x8B,0x13,0x19,0x7A,0xB3,0x24,0x33,0x34,0x6F,0x60,0xB8,0x21};
  const uint8_t reply[]={0xA1,0x76,0x73,0xDC,0xC2,0x0D,0x27,0xEE,0x80,0x58,0x4A,0xCC,0xFC,0x39,0xE0,0xA3};
  const uint8_t session[]={0xD6,0xB4,0xF8,0xAC,0x7A,0x66,0xCF,0xA0,0x41,0xDC,0x17,0x9A,0x15,0x45,0x43,0xBF};
  const uint8_t version[]={0x00,0x04,0x03,0x01,0x04,0x00,0x0F,0x03};
  const uint8_t read[]={0x30,0x04};
  const uint8_t page[]={0xAA,0xBB,0xCC,0xDD,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00};
  const uint8_t write[]={0xA2,0x04,0xAA,0xBB,0xCC,0xDD};
  const uint8_t expected[6][8]={
    {0x1D,0x5D,0xE8,0x02,0xD6,0x75,0x16,0x70},
    {0x23,0x5C,0x94,0x03,0x15,0xBE,0x9A,0x12},
    {0xFD,0x9F,0xC1,0x3E,0xCF,0xD0,0xFD,0xF2},
    {0x76,0x17,0x2B,0x2C,0x9F,0x4B,0x12,0x3C},
    {0x87,0x6B,0xA2,0xAC,0xF9,0x9B,0x33,0xA8},
    {0xEA,0x81,0xF8,0x7A,0x65,0xA8,0x0B,0x91}
  };
  Handshake h={};
  uint8_t computed[16],tag[8];
  if (!challenge(h,key,rndA,encB) || memcmp(h.request+1,part2,32) ||
      !confirm(h,key,rndA,reply) || !sessionKey(h,key,rndA,computed) ||
      memcmp(computed,session,16)) return false;
  const uint8_t *messages[]={&cmd,version,read,page,write,nullptr};
  const uint8_t lengths[]={1,8,2,16,6,0};
  for (uint8_t i=0;i<6;i++)
    if (!mac8(computed,i,messages[i],lengths[i],tag) || memcmp(tag,expected[i],8)) return false;
  return true;
#else
  return false;
#endif
}
