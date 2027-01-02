// Synthetic card, independent PyCryptodome response fixtures, Windows CNG reader cipher.
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")

namespace felica_mac_test {
using M=NfcLiteFelicaMac;
bool encrypt(const U *key,const U *in,U *out) {
  BCRYPT_ALG_HANDLE alg=nullptr;
  BCRYPT_KEY_HANDLE handle=nullptr;
  ULONG n=0;
  assert(!BCryptOpenAlgorithmProvider(&alg,BCRYPT_3DES_112_ALGORITHM,nullptr,0));
  assert(!BCryptSetProperty(alg,BCRYPT_CHAINING_MODE,(PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                            sizeof(BCRYPT_CHAIN_MODE_ECB),0));
  assert(!BCryptGenerateSymmetricKey(alg,&handle,nullptr,0,const_cast<U*>(key),16,0));
  assert(!BCryptEncrypt(handle,const_cast<U*>(in),8,nullptr,nullptr,0,out,8,&n,0) && n==8);
  BCryptDestroyKey(handle);
  BCryptCloseAlgorithmProvider(alg,0);
  return true;
}
bool randomFixture(M::Block &rc) {
  const U data[]={0xF1,0x87,0x5A,1,0xF9,0xB2,0x9E,0x4C,6,0xA1,0xCE,0xC4,0x16,0x55,0x85,0xCF};
  memcpy(rc,data,16);
  return true;
}
V digestBytes(const char *s) {
  V data(8);
  for(int i=0;i<8;i++) {
    auto digit=[](char c) {return c<='9'?c-'0':10+c-'a';};
    data[i]=U(16*digit(s[2*i])+digit(s[2*i+1]));
  }
  return data;
}
}

void felicaMacTests() {
  using namespace felica_mac_test;
  assert(M::selfTest(encrypt) && !M::selfTest(nullptr));
  Device dev;
  dev.fMemory.resize(4096);
  dev.fMemory[0x83*16]=4;
  dev.fMemory[0x83*16+9]=0xF1;
  NfcLite n(dev);
  NfcLiteFelicaLiteS tag(n);
  M mac(tag,encrypt);
  assert(n.begin() && tag.poll());
  M::Block ck,id,rc,mc={255,255},zero={},wcnt={0x56,0x34,0x12},one={1},value,out;
  mc[12]=1;
  randomFixture(rc);
  for(int i=0;i<16;i++) { ck[i]=U(i); id[i]=U(i+16); value[i]=U(i+32); }
  auto script=[&](V tx,V rx) {
    if(!rx.empty()) rx[0]=U(rx.size());
    tx[0]=U(tx.size());
    dev.fScript.emplace_back(tx,rx);
  };
  auto read=[&](U a,const U *first,U b,const U *second,const char *hex) {
    U count=second?3:2;
    V cmd={0,6,4,0,0,0,0,0,0,0,1,11,0,count,128,a};
    if(second) cmd.insert(cmd.end(),{128,b});
    cmd.insert(cmd.end(),{128,145});
    V resp={0,7,4,0,0,0,0,0,0,0,0,0,count};
    resp.insert(resp.end(),first,first+16);
    if(second) resp.insert(resp.end(),second,second+16);
    auto sig=digestBytes(hex);
    resp.insert(resp.end(),sig.begin(),sig.end());
    resp.resize(resp.size()+8);
    script(cmd,resp);
  };
  auto write=[&](U block,const U *data,const char *hex,bool lost=false) {
    V cmd={0,8,4,0,0,0,0,0,0,0,1,9,0,U(hex?2:1),128,block};
    if(hex) cmd.insert(cmd.end(),{128,145});
    cmd.insert(cmd.end(),data,data+16);
    if(hex) {
      auto sig=digestBytes(hex);
      cmd.insert(cmd.end(),sig.begin(),sig.end());
      cmd.insert(cmd.end(),wcnt,wcnt+3);
      cmd.resize(cmd.size()+5);
    }
    script(cmd,lost?V{}:V{0,9,4,0,0,0,0,0,0,0,0,0});
  };
  auto start=[&]() {
    write(0x80,rc,nullptr);
    read(0x82,id,0x87,zero,"7b57c2ff3352c54e");
    return mac.authenticate(tag.card().idm,id,ck,randomFixture);
  };
  assert(!mac.authenticated() && !mac.readVerified(13,out));
  assert(!mac.authenticate(tag.card().idm,id,ck,nullptr));
  ck[0]^=0x80;
  assert(!start() && n.lastError()==Error::Auth && !mac.authenticated());
  ck[0]^=0x80;
  assert(start() && mac.authenticated() && !mac.mutual());
  read(0x82,id,0,nullptr,"10bfadc29ad0317f");
  assert(mac.readVerified(0x82,out) && !memcmp(out,id,16));
  read(0x88,mc,0x92,zero,"eb91fabeda7155dc");
  read(0x82,id,0x90,wcnt,"bd46bc3a235c0457");
  write(0x92,one,"bf8c5e51fc70c663");
  wcnt[0]++;
  read(0x92,one,0x90,wcnt,"09d0e2125904ffbf");
  assert(mac.authenticateReader() && mac.mutual());
  read(0x88,mc,0xA0,zero,"6bf38ed865ecaf22");
  read(13,zero,0x90,wcnt,"fa37ce886da9165e");
  write(13,value,"7c7fa22f4b3843cb");
  wcnt[0]++;
  read(13,value,0x90,wcnt,"e230fa7c936646e7");
  assert(mac.writeVerified(13,value));
  read(13,value,0,nullptr,"e1bc121e146eedb3");
  assert(mac.readVerified(13,out) && !memcmp(out,value,16));
  read(13,zero,0,nullptr,"e1bc121e146eedb3");
  assert(!mac.readVerified(13,out) && !memcmp(out,value,16) && !mac.authenticated());
  assert(start() && !mac.writeVerified(0x87,value) && !mac.authenticated());
  assert(start());
  wcnt[0]=0x56;
  read(0x88,mc,0x92,zero,"eb91fabeda7155dc");
  read(0x82,id,0x90,wcnt,"bd46bc3a235c0457");
  write(0x92,one,"bf8c5e51fc70c663",true);
  assert(!mac.authenticateReader() && !mac.authenticated() && dev.fScript.empty());
  assert(start() && tag.poll() && !mac.authenticated() && !mac.release());
  assert(start() && mac.release() && !mac.authenticated() && dev.fScript.empty());
  puts("PASS FeliCa MAC_A / internal and mutual auth / verified I/O / bad data / lost reply");
}
