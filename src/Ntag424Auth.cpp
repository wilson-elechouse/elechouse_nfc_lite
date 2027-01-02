#include "NfcLiteNtag424.h"
#include <string.h>
#if defined(ARDUINO_ARCH_ESP32)
#include <mbedtls/aes.h>
#include <mbedtls/cmac.h>
#include <mbedtls/platform_util.h>

namespace {
struct AuthBuffer {
  uint8_t b[16],token[32],cipher[32],reply[32],sv[32];
  ~AuthBuffer() { mbedtls_platform_zeroize(this,sizeof(*this)); }
};
struct Message {
  uint8_t clear[144],body[152],iv[16],input[16],mac[16];
  ~Message() { mbedtls_platform_zeroize(this,sizeof(*this)); }
};
bool aes(const uint8_t *key,bool enc,const uint8_t *in,uint8_t *out,
         size_t n,uint8_t *iv=nullptr) {
  uint8_t zero[16]={};
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  int rc=enc?mbedtls_aes_setkey_enc(&ctx,key,128):mbedtls_aes_setkey_dec(&ctx,key,128);
  if (!rc) rc=mbedtls_aes_crypt_cbc(&ctx,enc?MBEDTLS_AES_ENCRYPT:MBEDTLS_AES_DECRYPT,
                                    n,iv?iv:zero,in,out);
  mbedtls_aes_free(&ctx);
  return rc==0;
}
bool cmac(const uint8_t *key,const uint8_t *input,size_t n,uint8_t *out) {
  const auto *cipher=mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
  return cipher && mbedtls_cipher_cmac(cipher,key,128,input,n,out)==0;
}
}
#endif

void NfcLiteNtag424::clearSession() {
  active_=secure_=false;
#if defined(ARDUINO_ARCH_ESP32)
  mbedtls_platform_zeroize(&session_,sizeof(session_));
#else
  session_=Session{};
#endif
}

bool NfcLiteNtag424::authenticate(uint8_t slot,const Block &key,const Block &rndA) {
  if (!active_ || secure_ || slot>4 || dep_.maxPayload()<32) return reject();
#if defined(ARDUINO_ARCH_ESP32)
  const uint8_t req[]={slot,0};
  AuthBuffer w={};
  size_t used=0;
  if (!dep_.exchange(0x71,req,2,w.cipher,16,used)) return abortSession(lastError());
  if (used!=16 || status()!=0x91AF || !aes(key,false,w.cipher,w.b,16))
    return abortSession(Error::Auth);
  memcpy(w.token,rndA,16);
  memcpy(w.token+16,w.b+1,15);
  w.token[31]=w.b[0];
  if (!aes(key,true,w.token,w.cipher,32)) return abortSession(Error::Auth);
  used=0;
  if (!dep_.exchange(0xAF,w.cipher,32,w.token,32,used)) return abortSession(lastError());
  if (used!=32 || status()!=0x9100 || !aes(key,false,w.token,w.reply,32))
    return abortSession(Error::Auth);
  uint8_t diff=0;
  for (unsigned i=0;i<16;i++) diff|=w.reply[i+4]^rndA[(i+1)%16];
  for (unsigned i=26;i<32;i++) diff|=w.reply[i];
  if (diff) return abortSession(Error::Auth);
  memcpy(session_.ti,w.reply,4);
  session_.slot=slot;
  session_.counter=0;
  // NT4H2421Gx section 9.1.7. The two session vectors differ only by the label.
  w.sv[0]=0xA5; w.sv[1]=0x5A; w.sv[3]=1; w.sv[5]=0x80;
  memcpy(w.sv+6,rndA,2);
  for (unsigned i=0;i<6;i++) w.sv[8+i]=rndA[2+i]^w.b[i];
  memcpy(w.sv+14,w.b+6,10);
  memcpy(w.sv+24,rndA+8,8);
  if (!cmac(key,w.sv,32,session_.enc)) return abortSession(Error::Auth);
  w.sv[0]=0x5A; w.sv[1]=0xA5;
  if (!cmac(key,w.sv,32,session_.mac)) return abortSession(Error::Auth);
  secure_=true;
  return true;
#else
  (void)key; (void)rndA;
  return reject();
#endif
}

bool NfcLiteNtag424::readSecure(uint8_t offset,uint8_t *data,size_t n) {
  return data ? secureTransfer(offset,data,nullptr,n) : reject();
}

bool NfcLiteNtag424::writeSecure(const uint8_t (&uid)[7],uint8_t offset,
                                const uint8_t *data,size_t n) {
  if (!data || !info_.fixedUid() || memcmp(info_.card.uid,uid,7)) return reject();
  return secureTransfer(offset,nullptr,data,n);
}

bool NfcLiteNtag424::secureTransfer(uint8_t offset,uint8_t *out,const uint8_t *in,size_t n) {
  const File &f=info_.files[2];
  if (!active_ || !secure_ || f.length!=7 || f.raw[1]!=3 ||
      ((f.raw[2]>>4)!=session_.slot &&
       (in?(f.raw[3]&15):(f.raw[3]>>4))!=session_.slot) ||
      session_.counter==0xFFFF || offset>=128 || !n || n>size_t(128-offset) ||
      (in && (n>31 || (n/16+1)*16+15>dep_.maxPayload()))) return reject();
#if defined(ARDUINO_ARCH_ESP32)
  Message w={};
  const uint8_t op=in?0x8D:0xAD;
  const size_t padded=(n/16+1)*16;
  const size_t req=7+(in?padded:0);
  uint8_t args[55]={3,offset,0,0,uint8_t(n),0,0};
  // The response uses the incremented command counter. Never retry a failed exchange.
  auto iv=[&](bool cmd) {
    w.input[0]=cmd?0xA5:0x5A; w.input[1]=cmd?0x5A:0xA5;
    memcpy(w.input+2,session_.ti,4);
    w.input[6]=uint8_t(session_.counter); w.input[7]=uint8_t(session_.counter>>8);
    return aes(session_.enc,true,w.input,w.iv,16);
  };
  auto mac=[&](uint8_t code,const uint8_t *data,size_t count) {
    uint8_t signedData[151]={code,uint8_t(session_.counter),uint8_t(session_.counter>>8)};
    memcpy(signedData+3,session_.ti,4);
    memcpy(signedData+7,data,count);
    return cmac(session_.mac,signedData,count+7,w.mac);
  };
  if (in) {
    memcpy(w.clear,in,n);
    w.clear[n]=0x80;
    if (!iv(true) || !aes(session_.enc,true,w.clear,args+7,padded,w.iv))
      return abortSession(Error::Auth);
  }
  if (!mac(op,args,req)) return abortSession(Error::Auth);
  for (unsigned i=0;i<8;i++) args[req+i]=w.mac[2*i+1];
  const size_t expected=in?0:padded;
  size_t used=0;
  if (!dep_.exchange(op,args,uint8_t(req+8),w.body,sizeof(w.body),used))
    return abortSession(lastError());
  if (status()!=0x9100) return abortSession(Error::Status);
  ++session_.counter;
  if (used!=expected+8 || !mac(0,w.body,expected)) return abortSession(Error::Auth);
  uint8_t diff=0;
  for (unsigned i=0;i<8;i++) diff|=w.mac[2*i+1]^w.body[expected+i];
  if (diff) return abortSession(Error::Auth);
  if (out) {
    if (!iv(false) || !aes(session_.enc,false,w.body,w.clear,padded,w.iv))
      return abortSession(Error::Auth);
    diff=w.clear[n]^0x80;
    for (size_t i=n+1;i<padded;++i) diff|=w.clear[i];
    if (diff) return abortSession(Error::Auth);
    memcpy(out,w.clear,n);
  }
  return true;
#else
  (void)out;
  return reject();
#endif
}
