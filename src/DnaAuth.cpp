#include "NfcLiteDna.h"
#include <string.h>
#if defined(ARDUINO_ARCH_ESP32)
#include <mbedtls/aes.h>
#include <mbedtls/platform_util.h>

namespace {
bool decrypt(const uint8_t *key, const uint8_t *in, uint8_t *out) {
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  bool ok=mbedtls_aes_setkey_dec(&ctx,key,128)==0 &&
          mbedtls_aes_crypt_ecb(&ctx,MBEDTLS_AES_DECRYPT,in,out)==0;
  mbedtls_aes_free(&ctx);
  return ok;
}
struct Scratch {
  uint8_t request[18], cipher[16], response[16], proof[16];
  ~Scratch() { mbedtls_platform_zeroize(this,sizeof(*this)); }
};
}
#endif

bool NfcLiteDna::authenticate(uint8_t slot, const Key &key, const Nonce &nonce, bool mutual) {
  if (slot>2) return bad(Error::Argument);
#if defined(ARDUINO_ARCH_ESP32)
  NfcLite::VSystemInfo info;
  if (!identify(info) || !n_.iso15693_Select(tag_)) return false;
  Scratch s={};
  s.request[1]=mutual?2:0;
  s.request[2]=slot;
  for (uint8_t i=0;i<10;++i) s.request[3+i]=nonce[9-i];
  if (!n_.commandV(nullptr,0x35,s.request,13)) return false;
  uint8_t *r=n_.frame_.data;
  if (n_.frame_.count==2 && r[1]==0x27) return bad(Error::Timeout);
  const uint8_t expected=mutual?24:18;
  if (n_.frame_.count!=expected || r[1]!=0xA7) return bad(Error::Frame);
  for (uint8_t i=0;i<16;++i) s.cipher[i]=r[expected-1-i];
  if (!decrypt(key,s.cipher,s.response)) return bad(Error::Auth);
  uint8_t diff=(s.response[0]^(mutual?0xDA:0x96)) | (s.response[1]^(mutual?0x83:0xC5));
  for (uint8_t i=0;i<10;++i) diff|=s.response[6+i]^nonce[i];
  if (diff) return bad(Error::Auth);
  if (!mutual) return true;
  // MAM2, ordinary purpose. The reader performs AES decryption for this proof.
  s.proof[0]=0xDA;
  s.proof[1]=0x80;
  memcpy(s.proof+2,nonce+6,4);
  for (uint8_t i=0;i<6;++i) s.proof[6+i]=r[7-i];
  memcpy(s.proof+12,s.response+2,4);
  if (!decrypt(key,s.proof,s.cipher)) return bad(Error::Auth);
  s.request[1]=6;
  for (uint8_t i=0;i<16;++i) s.request[2+i]=s.cipher[15-i];
  if (!n_.commandV(nullptr,0x35,s.request,18,1)) return false;
  return r[1]==0xA7 || bad(Error::Auth);
#else
  (void)key; (void)nonce; (void)mutual;
  return bad(Error::Argument);
#endif
}

bool NfcLiteDna::close(bool success) {
  session_=false;
  Error result=n_.lastError();
  if (!n_.inRelease()) return false;
  return success || bad(result);
}
bool NfcLiteDna::endSession() { return close(true); }
bool NfcLiteDna::authenticateTag(uint8_t slot, const Key &key, const Nonce &nonce) {
  return close(authenticate(slot,key,nonce,false));
}
bool NfcLiteDna::beginMutual(uint8_t slot, const Key &key, const Nonce &nonce) {
  if (!authenticate(slot,key,nonce,true)) return close(false);
  session_=true;
  selectionId_=n_.selectionId_;
  return true;
}
bool NfcLiteDna::protectedRead(uint8_t first, uint8_t count, uint8_t *data, size_t capacity) {
  if (!authenticated()) return bad(Error::Auth);
  if (first>=63 || count>63-first) return bad(Error::Protected);
  return n_.bulkV(nullptr,0x23,first,count,4,data,capacity);
}
bool NfcLiteDna::protectedWriteOnly(uint8_t block, const uint8_t *data) {
  if (!authenticated()) return bad(Error::Auth);
  if (!data || block>=63) return bad(Error::Protected);
  uint8_t args[5]={block};
  memcpy(args+1,data,4);
  return n_.commandV(nullptr,0x21,args,sizeof(args),0);
}
bool NfcLiteDna::protectedWrite(uint8_t block, const uint8_t *data) {
  uint8_t check[4];
  if (!protectedWriteOnly(block,data) || !protectedRead(block,1,check,4)) return false;
  return !memcmp(check,data,4) || bad(Error::Verify);
}
