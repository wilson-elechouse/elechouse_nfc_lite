#include "NfcLite.h"
#include "NfcLiteDna.h"
#include "NfcLiteSlix.h"
#include "NfcLiteDesfire.h"
#include "NfcLiteNtag424.h"
#include "NfcLiteNtag21x.h"
#include "NfcLiteUltralightEV1.h"
#include "NfcLiteUltralightAES.h"
#include "NfcLiteFelicaLiteS.h"
#include "NfcLiteFelicaMac.h"
#include "NfcLiteTypeB.h"
#include "NfcLiteI2C.h"
#include "NfcLiteSPI.h"
#include "NfcLiteNdef.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <vector>

using U = uint8_t;
using V = std::vector<U>;
using Error = NfcLite::Error;
using Card = NfcLite::Card;
using Key = NfcLite::Key;
using Kind = NfcLiteNdef::Kind;
uint32_t testTime=0;
int testCS=-1;
const U ff[6]={255,255,255,255,255,255};

struct Port : Stream {
  V tx;
  int reply=-1;
  bool timeout=false, bad=false;
  int available() override { return reply>=0; }
  int read() override { int b=reply; reply=-1; return b; }
  size_t write(U b) override { tx.push_back(b); return 1; }
  void flush() override { if (!timeout) reply=bad ? 0 : tx.size()==1 ? 0x82 : tx[0]; }
};
void transports() {
  U b;
  Port port;
  NfcLiteUART uart(port);
  assert(uart.read(0x37,b) && b==0x82 && port.tx==V{0xB7});
  port.tx.clear();
  assert(uart.write(0x14,0x83) && (port.tx==V{0x14,0x83}));
  port.tx.clear(); port.bad=true;
  assert(!uart.write(0x14,0x83));
  testTime=0xFFFFFFF8; port.timeout=true;
  assert(!uart.read(1,b) && testTime<100);
  SPIClass spi;
  NfcLiteSPI s(spi,5);
  s.begin();
  assert(s.read(0x37,b) && b==0x82 && (spi.tx==V{0xEE,0}));
  assert(s.write(0x14,0x83) && (spi.tx==V{0x28,0x83}));
  TwoWire wire;
  NfcLiteI2C w(wire);
  assert(w.read(0x37,b) && b==0x82 && wire.tx==V{0x37});
  assert(w.write(0x14,0x83) && (wire.tx==V{0x14,0x83}));
  wire.count=0;
  assert(!w.read(1,b));
  wire.status=2;
  assert(!w.write(0x14,0x83));
  puts("PASS UART / SPI / I2C");
}

// A register-level card model. The test never opens a physical port.
struct Device : NfcLiteBus {
  enum Fault { OK, BUS, TIMEOUT, ABSENT, BCC, BAD_SAK, NAK, BAD_READ, BAD_AUTH, FIFO_OVER };
  Fault fault=OK;
  U regs[3][64]={}, page=0, next=0;
  V fifo, vData={11,12,13,14};
  V fMemory;
  std::vector<std::pair<V,V>> fScript;
  bool fWarning=false;
  void typeF(const V &tx);
  V srUid={1,2,3,4,5,0x31,2,0xD0}, srMemory=V(68,0xFF);
  bool standardB=false, wrongEcho=false, dropSrWrite=false;
  int srCrc=0;
  std::array<std::array<U,16>,64> mem{};
  int writes=0, failedWrite=0, lostAck=0, ops=0;
  int levels=1, halted=0, sector=-1;
  bool multi=false, keyB=false, typeV=false, dropResetEcho=false;
  U uid=1,firstUid=5;
  U ntagSize=0,type2Product=4,type2Subtype=2,type2Major=1,tearingFlag=0xBD;
  V pages;
  bool cntNak=false, corruptCount=false;
  void type2(const V &tx) {
    auto &r=regs[0];
    assert(r[0x12]==128);
    switch (tx.at(0)) {
      case 0x60: fifo={0,4,type2Product,type2Subtype,type2Major,0,ntagSize,3}; break;
      case 0x3C: fifo.assign(type2Major==4?48:32,0xAB); break;
      case 0x4B:
        assert(type2Product==3 && tx.size()==21 && tx[1]==0x12 && tx[16]==0x34 &&
               tx[17]==0x56 && tx[20]==0x78 && r[0x13]==128);
        fifo={5};
        break;
      case 0x3E:
        assert(type2Product==3 && tx.size()==2 && tx[1]<3 && r[0x13]==128);
        fifo={tearingFlag};
        break;
      case 0x39:
        assert(tx.size()==2 && (type2Product==3 ? tx[1]<3 : tx[1]==2) && !r[0x13]);
        if (cntNak) { r[12]=4; fifo={0}; }
        else fifo={1,2,3,0xE3,U(corruptCount?0:0xFE)};
        break;
      case 0x1B:
        assert(tx.size()==5);
        fifo={0x12,0x34};
        break;
      case 0x30: case 0x3A: {
        int start=tx.at(1), end=tx[0]==0x30?start+3:tx.at(2);
        assert(start<=end && end-start<15 && size_t(4*(end+1))<=pages.size());
        fifo.assign(pages.begin()+4*start,pages.begin()+4*(end+1));
        break;
      }
      case 0xA2: {
        assert(!r[0x13] && tx.size()==6);
        U p=tx.at(1);
        const size_t reserved=type2Major==4?20:(type2Product==3 && ntagSize==11)?4:5;
        assert(p>=4 && size_t(p)+reserved<pages.size()/4);
        ++writes;
        if (writes!=failedWrite) std::copy(tx.begin()+2,tx.end(),pages.begin()+4*p);
        if (writes==lostAck) { r[4]=1; return; }
        r[12]=4;
        fifo={U(writes==failedWrite?0:10)};
        break;
      }
      default: assert(false);
    }
  }
  // Scripted on-air ISO-DEP exchanges after anticollision.
  std::vector<std::pair<V,V>> dep;
  std::vector<unsigned> depTicks;
  int delayIrq=0;
  Device() {
    regs[0][0x37]=0x82;
    regs[2][4]=0x31;
    for(int i=3;i<64;i+=4)
      mem[i]={255,255,255,255,255,255,255,7,128,105,255,255,255,255,255,255};
    mem[4][2]=42; mem[6][3]=123;
  }
  bool read(U reg,U &v) override {
    ++ops;
    if(fault==BUS) return false;
    v=regs[page][reg];
    if(!page && reg==4 && delayIrq>0) { --delayIrq; v=0; }
    if(!page && reg==9) {
      assert(!fifo.empty());
      v=fifo.front(); fifo.erase(fifo.begin());
    }
    if(!page && reg==10) v=U(fifo.size());
    return true;
  }
  bool write(U reg,U v) override {
    ++ops;
    if(fault==BUS) return false;
    if(reg==63) { page=v; assert(page<3); return true; }
    regs[page][reg]=v;
    if(page) return true;
    if(reg==1 && v==15 && dropResetEcho) return false;
    if(reg==1 && v==6) regs[1][14]=0x80;
    if(reg==4 || reg==5) regs[0][reg]=0;
    if(reg==8 && !v) { sector=-1; next=0; }
    if(reg==9) fifo.push_back(v);
    if(reg==10 && (v&128)) fifo.clear();
    if((reg==1 && v==14) || (reg==13 && (v&128))) frame();
    return true;
  }
  bool dna=false, badInfo=false, lockedBlock=false;
  bool slix=false,eas=false;
  U afi=0,dsfid=0,limit=63,policy=0;
  V image=V(256);
  std::array<std::array<U,4>,48> config{};
  void dnaCommand(const V &tx) {
    const V uidBytes={8,7,6,5,U(slix?0x10:0x18),1,4,0xE0};
    fifo={0};
    const U code=tx[1];
    if(code==1) {
      if (tx[0]==0x26 && tx[2]) {
        assert(tx[2]<=64 && tx.size()==size_t(3+(tx[2]+7)/8));
        for (int i=0;i<tx[2];i++) {
          if ((uidBytes[i/8]^tx[3+i/8])&(1u<<(i%8))) {regs[0][4]=1; return;}
        }
      } else assert(tx==V({0x26,1,0}) || tx==V({0x36,1,afi,0}));
      fifo.push_back(dsfid);
      fifo.insert(fifo.end(),uidBytes.begin(),uidBytes.end());
      return;
    }
    if (code==0xA0) {
      assert(tx[0]==0x66 && tx[2]==4 && tx[3]==0);
      fifo.insert(fifo.end(),uidBytes.begin(),uidBytes.end());
      fifo.insert(fifo.end(),image.begin()+4*tx[4],image.begin()+4*(tx[4]+tx[5]+1));
      return;
    }
    const int start=code>=0xA0 ? 3:2;
    if(start==3) assert(tx[2]==4);
    assert(tx[0]==0x22 && V(tx.begin()+start,tx.begin()+start+8)==uidBytes);
    V args(tx.begin()+start+8,tx.end());
    switch(code) {
      case 0x2B:
        fifo.push_back(15);
        fifo.insert(fifo.end(),uidBytes.begin(),uidBytes.end());
        fifo.insert(fifo.end(),{dsfid,afi,U(slix?27:63),3,1});
        if(badInfo) fifo.pop_back();
        break;
      case 0x25: case 0x26: break;
      case 2: regs[0][4]=1; break;
      case 0x27: afi=args.at(0); break;
      case 0x29: dsfid=args.at(0); break;
      case 0x2C:
        assert(args.size()==2 && args[1]<48);
        fifo.resize(2+args[1],0);
        if(lockedBlock) fifo.back()=1;
        break;
      case 0x20: case 0x23: {
        int first=args.at(0), count=code==0x20?1:args.at(1)+1;
        assert(first+count<=(slix?28:64) && count<=12);
        if(config[12][1]==0xC1 && first<63 && first+count>limit) {
          fifo={1,15}; break;
        }
        fifo.insert(fifo.end(),image.begin()+4*first,image.begin()+4*(first+count));
        break;
      }
      case 0x21:
        assert(args.size()==5 && args[0]<(slix?28:63));
        ++writes;
        if(writes==failedWrite) { fifo={1,0x13}; break; }
        std::copy(args.begin()+1,args.end(),image.begin()+args[0]*4);
        if (slix && writes==lostAck) { fifo.clear(); regs[0][4]=1; }
        break;
      case 0xB2: assert(slix && args.empty()); fifo={0,0x12,0x34}; break;
      case 0xB3: assert(slix && args==V({16,0x13,0x36,0x11,0x30})); break;
      case 0xA2: case 0xA3:
        assert(slix && args.empty()); eas=code==0xA2; break;
      case 0xA5:
        assert(slix && args.empty());
        if(eas) fifo.resize(33,0x5A);
        else regs[0][4]=1;
        break;
      case 0xAB: fifo={0,limit,policy,0,0xFF,0x75,7,4}; break;
      case 0xBC: regs[0][4]=1; break;
      case 0x22: lockedBlock=true; break;
      case 0xBD:
        for (int i=0;i<8;i++) fifo.insert(fifo.end(),config[i].begin(),config[i].end());
        break;
      case 0xB6: limit=args.at(0); policy=args.at(1); break;
      case 0xC0: {
        assert(args.size()==2 && !args[1]);
        auto &b=config.at(args[0]);
        fifo.insert(fifo.end(),b.begin(),b.end()); break;
      }
      case 0xC1:
        assert(args.size()==5);
        std::copy(args.begin()+1,args.end(),config.at(args[0]).begin()); break;
      default: assert(false);
    }
  }
  void frame() {
    V tx; tx.swap(fifo);
    U *r=regs[0];
    r[4]=0x20; r[6]=0; r[12]=0;
    if(fault==TIMEOUT) { r[4]=0; return; }
    if(fault==FIFO_OVER) { fifo.resize(65); return; }
    if(dna || slix) { dnaCommand(tx); return; }
    if(ntagSize && tx[0]!=0x52 && tx[0]!=0x26 && tx[0]!=0x93 && tx[0]!=0x95) {
      type2(tx); return;
    }
    if(r[0x12]==0x91 || r[0x12]==0xA1) {
      typeF(tx); return;
    }
    if(r[0x12]==0x83) {
      assert(r[0x13]==0x83 && r[0x11]==0x3F && !r[0x15] && r[0x1E]==0x13);
      assert((r[0x26]&0x8F)==4 && regs[1][16]==0 && (r[0x14]&3)==3);
      if(tx[0]==8 && srCrc>0) { --srCrc; r[6]=4; return; }
      if(tx[0]==5) {
        assert(tx.size()==3 && (tx[2]==0 || tx[2]==8));
        if(standardB) fifo={0x50,1,2,3,4,5,6,7,8,0,0x81,0x81};
        else r[4]=0x45;
      } else if(tx==V{6,0}) fifo={42};
      else if(tx==V{14,42}) fifo={U(wrongEcho?21:42)};
      else if(tx==V{11}) fifo=srUid;
      else {
        U b=tx.at(1);
        assert(b<16 || b==255);
        auto p=srMemory.begin()+4*(b==255?16:b);
        if(tx[0]==8) {assert(tx.size()==2);fifo.assign(p,p+4);}
        else {
          assert(tx[0]==9 && tx.size()==6 && b!=5 && b!=6 && b<16);
          ++writes;
          if(!dropSrWrite) std::copy(tx.begin()+2,tx.end(),p);
          r[4]=0x45;
        }
      }
      return;
    }
    if(fault==BAD_SAK && !dep.empty() && tx[0]!=0x52 && tx[0]!=0x93 && tx[0]!=0x95) {
      assert(dep.front().first==tx);
      if(tx[0]!=0xE0) depTicks.push_back((unsigned(r[0x2C])<<8)|r[0x2D]);
      if(tx[0]==0xF2) delayIrq=120; // A long response to the echoed WTX.
      fifo=dep.front().second;
      dep.erase(dep.begin());
      if(fifo.empty()) r[4]=1;
      return;
    }
    if(tx==V{0x26,1,0}) {
      assert(regs[1][16]==0x22 && r[0x12]==0x82);
      if(!typeV) { r[4]=1; return; }
      fifo={0,1,8,7,6,5,4,3,2,0xE0};
    } else if(tx.size()>=11 && tx[0]==0x22) {
      assert((V(tx.begin()+2,tx.begin()+11)==V{8,7,6,5,4,3,2,0xE0,4}));
      fifo={0};
      if(tx[1]==0x20) fifo.insert(fifo.end(),vData.begin(),vData.end());
      else { assert(tx[1]==0x21); vData.assign(tx.begin()+11,tx.end()); }
    } else if(tx==V{0x52} || tx==V{0x26}) {
      assert((r[13]&7)==7 && !r[0x12] && !r[0x13] && (r[0x14]&3)==3);
      assert(regs[1][16]==0);
      if(tx[0]==0x52) halted=0;
      if(fault==ABSENT || typeV || halted>=(multi?2:1)) { r[4]=1; return; }
      fifo={4,0};
    } else if(tx.size()==2 && tx[0]==0x50) {
      ++halted; r[4]=1;
    } else if(tx.size()>=2 && (tx[0]==0x93 || tx[0]==0x95 || tx[0]==0x97)) {
      bool more=(tx[0]-0x93)/2+1<levels;
      if(tx[1]==0x70) {
        assert(tx.size()==7 && r[0x12]==128 && r[0x13]==128);
        fifo={U(more?4:ntagSize?0:fault==BAD_SAK?0x20:8)};
      } else {
        assert(!r[0x12] && !r[0x13]);
        if(multi && !halted && tx[1]==0x20) {
          r[6]=8; r[14]=1; fifo={0}; return;
        }
        if(multi && !halted) assert(tx[1]==0x21 && tx[2]==1 && r[13]==0x91);
        U a=multi?U(halted?0:1):uid;
        fifo=more?V{0x88,firstUid,6,7,U(0x89^firstUid)}:V{a,2,3,4,U(a^5)};
        if(fault==BCC) fifo[4]^=1;
      }
    } else if(tx.size()==12 && r[1]==14) {
      assert(tx[8]==uid && tx[9]==2 && tx[10]==3 && tx[11]==4);
      keyB=tx[0]==0x61;
      sector=tx[1]/4;
      auto &t=mem[4*sector+3];
      bool match=!memcmp(tx.data()+2,t.data()+(keyB?10:0),6);
      if(keyB && t[6]==0xFF) match=false;
      r[4]=0x10; r[8]=match && fault!=BAD_AUTH ? 8:0;
    } else if(tx.size()==2 && tx[0]==0x30) {
      U b=tx[1];
      assert(sector==b/4 && r[8]==8 && r[0x12]==128 && r[0x13]==128);
      fifo.assign(mem[b].begin(),mem[b].end());
      if(b%4==3) {
        std::fill_n(fifo.begin(),6,U(0));
        if(fifo[6]!=0xFF) std::fill_n(fifo.begin()+10,6,U(0));
      }
      if(fault==BAD_READ) fifo[13]^=1;
    } else if(tx.size()==2 && tx[0]==0xA0) {
      assert(tx[1] && tx[1]<=7 && r[8]==8 && tx[1]/4==sector && !r[0x13]);
      next=tx[1];
      assert(mem[sector*4+3][6]==0xFF || keyB || (sector==1 && next<7));
      r[12]=4; fifo={U(fault==NAK?0:10)};
    } else if(tx.size()==16 && next) {
      ++writes;
      r[12]=4; fifo={U(writes==failedWrite?0:10)};
      if(writes!=failedWrite) std::copy(tx.begin(),tx.end(),mem[next].begin());
      if(writes==lostAck) r[4]=1;
      next=0;
    } else assert(false);
  }
};
void classic() {
  Device dev;
  NfcLite n(dev);
  dev.fault=Device::BUS;
  assert(!n.begin() && n.lastError()==Error::Bus);
  dev.fault=Device::OK; dev.dropResetEcho=true;
  assert(n.begin() && n.getChipVersion()==0x82 && n.selfTest());
  assert(n.setReceiveGain(5) && dev.regs[0][0x26]==0x54);
  assert(!n.setReceiveGain(8) && !n.writeRegister(0xBF,0));
  assert(n.startPassiveTargetIDDetection() && !n.startPassiveTargetIDDetection());
  assert(n.lastError()==Error::Busy);
  for(;;) {
    int before=dev.ops;
    auto p=n.pollStep();
    assert(dev.ops-before<=1);
    if(p!=NfcLite::Poll::Pending) { assert(p==NfcLite::Poll::Found); break; }
    delay(1);
  }
  assert(n.card().isS50());
  Card c;
  U buf[48]={}, len;
  assert(!n.mifareclassic_ReadDataBlock(4,buf) && n.lastError()==Error::Auth);
  assert(!n.mifareclassic_AuthenticateBlock(buf,4,4,0,ff) && n.lastError()==Error::WrongCard);
  assert(n.authenticate(4,Key::A,ff) && n.readSector(1,buf) && buf[2]==42);
  assert(!n.readSector(2,buf) && !n.readSector(16,buf));
  for(U b : V{0,1,2,3,7,63,64}) assert(!n.mifareclassic_WriteDataBlock(b,buf));
  assert(dev.writes==0 && !n.authenticate(64,Key::A,ff));
  assert(n.writeVerified(4,buf));
  dev.fault=Device::NAK;
  assert(!n.writeVerified(4,buf) && n.lastError()==Error::Nack);
  dev.fault=Device::BAD_READ;
  assert(n.poll(c) && n.authenticate(4,Key::A,ff));
  assert(!n.writeVerified(4,buf) && n.lastError()==Error::Verify);
  dev.fault=Device::BAD_AUTH;
  assert(n.poll(c) && !n.authenticate(4,Key::A,ff) && n.lastError()==Error::Auth);
  dev.fault=Device::BUS;
  assert(!n.poll(c) && n.lastError()==Error::Bus);
  dev.fault=Device::ABSENT;
  n.setPassiveActivationRetries(0);
  assert(!n.readPassiveTargetID(0,buf,&len) && !len && n.lastError()==Error::NoCard);
  dev.fault=Device::TIMEOUT;
  assert(!n.poll(c) && n.lastError()==Error::Timeout);
  for(auto error : {Device::BCC,Device::FIFO_OVER}) {
    dev.fault=error;
    assert(!n.poll(c) && n.lastError()==Error::Frame);
  }
  dev.fault=Device::BAD_SAK;
  assert(n.poll(c) && !n.authenticate(4,Key::A,ff) && n.lastError()==Error::WrongCard);
  dev.fault=Device::OK;
  dev.levels=2;
  assert(n.poll(c) && c.length==7 && n.authenticate(4,Key::A,ff));
  dev.levels=3;
  assert(n.poll(c) && c.length==10 && !c.isS50());
  dev.levels=1; dev.multi=true;
  Card cards[3];
  assert(n.listCards(cards,3)==2 && cards[0].uid[0]==1 && cards[1].uid[0]==0);
  assert(n.lastError()==Error::None);
  assert(NfcLite::mifareclassic_IsFirstBlock(124) && NfcLite::mifareclassic_IsFirstBlock(128));
  assert(!NfcLite::mifareclassic_IsFirstBlock(132) && NfcLite::mifareclassic_IsTrailerBlock(127));
  assert(NfcLite::mifareclassic_IsTrailerBlock(143) && !NfcLite::mifareclassic_IsTrailerBlock(131));
  Print out;
  U str[]={1,'A'};
  NfcLite::PrintHexChar(out,str,2);
  assert(out.output=="01 41  .A");
  puts("PASS S50 / errors / 4,7,10 byte UIDs / collision / sector helpers");
}

void ndef() {
  Device d;
  NfcLite n(d);
  NfcLiteNdef tag(n);
  NfcLiteNdef::Backup b;
  NfcLiteNdef::Record r;
  Card c;
  assert(n.begin() && n.poll(c) && tag.backup(b));
  auto orig=d.mem;
  d.uid=9;
  assert(!tag.format(b) && n.lastError()==Error::WrongCard && !tag.restore(b) && !d.writes);
  d.uid=1; d.mem[4][0]=99;
  assert(!tag.format(b) && n.lastError()==Error::Verify && !d.writes);
  d.mem=orig; d.mem[7][8]=0;
  assert(!tag.format(b) && n.lastError()==Error::Protected && !d.writes);
  d.mem=orig;
  assert(tag.format(b) && d.mem[1][0]==0xDB && d.mem[1][2]==3 && d.mem[1][3]==0xE1);
  assert(tag.read(n.card(),r) && r.kind==Kind::Empty);
  std::string t(39,'t');
  assert(tag.writeText(c,t.c_str()) && tag.read(c,r) && r.kind==Kind::Text && r.value==t);
  int writes=d.writes;
  assert(!tag.writeText(c,(t+"X").c_str()) && d.writes==writes);
  assert(tag.writeURI(c,4,"example.org") && tag.read(c,r) && r.kind==Kind::URI);
  assert(r.prefix==4 && !strcmp(r.value,"example.org"));
  d.mem[4][1]=254;
  assert(!tag.read(c,r) && n.lastError()==Error::Frame);
  assert(tag.restore(b) && d.mem==orig && tag.restore(b));
  for (int fault=0;fault<2;++fault) {
    for (int step=1;step<=5;++step) {
      Device broken;
      NfcLite reader(broken);
      NfcLiteNdef f(reader);
      assert(reader.begin() && f.backup(b));
      if (fault) broken.lostAck=step;
      else broken.failedWrite=step;
      assert(!f.format(b));
      assert(f.restore(b) && broken.mem==orig);
    }
  }
  puts("PASS MAD, text, URI, changed card / data / permissions and 10 interrupted formats");
}

void powerAndV() {
  Device dev;
  NfcLite n(dev);
  U com, div;
  assert(n.begin() && n.setIRQ(true) && dev.regs[0][2]==0xB3);
  assert(n.irqStatus(com,div) && n.powerDown() && dev.regs[0][1]==0x10 && n.wakeup());
  assert(n.startLPCD(7,3) && n.baseline()==0x31 && dev.regs[2][11]==7);
  assert(dev.regs[2][14]==0x34 && dev.regs[2][15]==0x2E);
  dev.regs[0][5]=0x20;
  assert(n.stopLPCD(com,div) && com==0x31 && div==0x20);
  dev.regs[2][4]=0;
  assert(!n.startLPCD() && n.lastError()==Error::Calibration);
  NfcLite::Target t;
  dev.typeV=true;
  assert(n.poll(t) && t.protocol==NfcLite::Protocol::V && t.v.uid[0]==0xE0);
  U buf[32],len;
  assert(n.iso15693_ReadSingleBlock(t.v,4,buf,32,len) && len==4 && buf[0]==11);
  assert(!n.iso15693_ReadSingleBlock(t.v,4,buf,2,len) && !len);
  buf[0]=21;
  assert(n.iso15693_WriteSingleBlock(t.v,4,buf,4) && dev.vData[0]==21);
  dev.typeV=false;
  assert(n.poll(t) && t.protocol==NfcLite::Protocol::A);
  puts("PASS IRQ / power / calibration / Type V / switch back to A");
}
void dnaTests() {
  Device dev;
  dev.dna=true;
  dev.config[12][1]=dev.config[16][1]=0x81;
  dev.config[8][0]=0x81;
  for (int i=0;i<8;i++) for (int j=0;j<4;j++) dev.config[i][j]=17;
  NfcLite n(dev);
  NfcLite::TagV t={};
  assert(n.begin() && n.iso15693_Inventory(t) && t.isIcodeDna());
  NfcLite::TagV found,wrong=t;
  wrong.uid[7]^=1;
  assert(!n.iso15693_InventoryMask(found,t,65));
  assert(n.iso15693_InventoryMask(found,t,13));
  assert(!n.iso15693_InventoryMask(found,wrong,13) && n.lastError()==Error::NoCard);
  assert(n.iso15693_InventoryMask(t,t,64) && t.isIcodeDna());
  NfcLiteDna d(n,t);
  NfcLite::VSystemInfo info;
  assert(d.identify(info) && info.blockSize==4 && info.blockCount==64);
  dev.badInfo=true;
  assert(!d.identify(info) && n.lastError()==Error::Frame);
  dev.badInfo=false;
  assert(n.iso15693_WriteAFI(t,0xA1) && n.iso15693_WriteDSFID(t,9));
  assert(n.iso15693_InventoryAFI(t,0xA1) && t.dsfid==9);
  assert(n.iso15693_Select(t) && n.iso15693_ResetToReady(t) && n.iso15693_StayQuiet(t));
  assert(n.iso15693_Inventory(t));
  uint8_t buf[256]={},sig[32];
  assert(d.read(0,63,buf,sizeof(buf)) && d.readSignature(sig) && sig[31]==17);
  assert(!d.read(0,63,buf,251) && !d.read(62,2,buf,sizeof(buf)));
  assert(!d.writeCustomerId(0x1234) && d.writeCustomerId(0xC123));
  sig[31]^=1;
  assert(!d.lockIdentity(sig,0xC123));
  assert(d.writeSignature(sig) && d.lockIdentity(sig,0xC123));
  assert(!d.writeCustomerId(0xC000) && !d.writeSignature(sig));
  assert(!d.write(63,buf) && !n.iso15693_WriteSingleBlock(t,63,buf,4));
  assert(!n.iso15693_ReadMultipleBlocks(t,255,2,4,buf,256));
  assert(n.iso15693_GetMultipleBlockSecurityStatus(t,0,64,buf,64));
  dev.image[252]=1; dev.image[253]=2;
  NfcLiteDna::Counter count;
  assert(d.readCounter(count) && count.value==513 && !dev.writes);
  assert(!d.presetCounter(10,0) && !d.lockUserBlock(63));
  NfcLiteDna::Features features;
  assert(d.features(features) && features.flags==0x040775FF);
  assert(d.inventoryRead(0,12,buf,sizeof(buf)) && !d.inventoryRead(0,13,buf,sizeof(buf)));
  assert(!d.inventoryRead(62,2,buf,sizeof(buf)) && !d.inventoryRead(0,1,buf,3));
  uint8_t completed=9;
  assert(!d.writeBlocks(61,3,buf,12,completed) && !completed);
  assert(!d.writeBlocks(2,2,buf,4,completed) && !completed);
  assert(d.stayQuietPersistent() && n.iso15693_ResetToReady(t));
  dev.lockedBlock=true;
  assert(!d.formatNdef(63) && !dev.writes);
  assert(!d.writeBlocks(2,2,buf,8,completed) && !completed && !dev.writes);
  dev.lockedBlock=false;
  assert(d.writeBlocks(2,2,buf,8,completed) && completed==2);
  dev.failedWrite=dev.writes+2;
  assert(!d.writeBlocks(2,2,buf,8,completed) && completed==1);
  dev.failedWrite=0;
  NfcLiteDna::Record r;
  assert(d.formatNdef(63) && d.readRecord(r) && r.kind==NfcLiteDna::Record::Empty);
  assert(dev.image[0]==0xE1 && dev.image[2]==31);
  std::string full(239,'z');
  assert(d.writeText(full.c_str()) && d.readRecord(r) && r.value==full);
  assert(!d.writeText((full+"!").c_str()));
  assert(d.writeURI(4,"example.com") && d.readRecord(r) && r.prefix==4);
  assert(!strcmp(r.value,"example.com"));
  dev.failedWrite=dev.writes+2;
  assert(!d.writeText("more than a block") && n.lastTagError()==0x13);
  assert(d.readRecord(r) && r.kind==NfcLiteDna::Record::Empty);
  dev.image[2]=32;
  assert(!d.readRecord(r));
  assert(d.readCounter(count) && count.value==513);
  NfcLiteDna::Key key={};
  key[0]=1; key[15]=2;
  assert(!d.stageKey(3,key,3) && d.stageKey(0,key,3));
  assert(dev.config[32][0]==2 && dev.config[35][3]==1);
  assert(!d.activateKey(0,key,1));
  key[2]=3;
  assert(!d.activateKey(0,key,3) && dev.config[16][1]==0x81);
  key[2]=0;
  assert(d.activateKey(0,key,3) && !d.stageKey(0,key,3));
  assert(!d.protectedRead(62,1,buf,4) && !d.stageProtection(63));
  assert(d.stageProtection(62));
  dev.config[12][1]=0xC1;
  assert(!d.formatNdef(63) && d.formatNdef(62) && dev.image[2]==30);
  assert(!d.read(62,1,buf,4) && n.lastError()==Error::Nack);
  puts("PASS ICODE DNA / system / paging / counter guard / Type 5 / slot and protection gates");
}
void desfireTests() {
  Device dev;
  dev.levels=2;
  dev.fault=Device::BAD_SAK;
  NfcLite reader(dev);
  NfcLiteDesfire d(reader);
  Card c;
  assert(reader.begin());
  auto frame=[&](V tx,V rx) {dev.dep.push_back({tx,rx});};
  auto start=[&]() {
    frame({0xE0,0x50},{6,0x75,0x77,0x81,2,0x80});
    assert(d.activate(c) && d.maxPayload()==55 && c.length==7);
  };
  start();
  frame({2,0x90,0x60,0,0,0},{2,4,1,1,1,0,26,5,0x91,0xAF});
  frame({3,0x90,0xAF,0,0,0},{3,4,1,1,1,4,26,5,0x91,0xAF});
  frame({2,0x90,0xAF,0,0,0},{2,1,2,3,4,5,6,7,8,9,10,11,12,13,14,0x91,0});
  NfcLiteDesfire::Version v;
  assert(d.getVersion(v) && v.is8K() && v.production[13]==14);
  // One WTX followed by two ISO-DEP I-blocks, including a split status word.
  frame({3,0x90,0x6A,0,0,0},{0xF2,3});
  frame({0xF2,3},{0x13,1,2,3,0x91});
  frame({0xA2},{2,0});
  U ids[6]={},aid[]={6,5,4},buf[4]={};
  auto proof=[](const U *challenge,U *token,U *expected) {
    assert(challenge[0]==8);
    memset(token,7,16);
    memset(expected,1,8);
    return true;
  };
  size_t count=0;
  assert(d.listApplications(ids,6,count) && count==1 && ids[2]==3);
  assert((dev.depTicks==std::vector<unsigned>{512,512,512,512,784,512}));
  assert(!dev.regs[0][0x2C] && !dev.delayIrq);
  assert(!d.deleteTestApplication(proof) && !d.writeTestData(1,0,buf,4));
  assert(!d.readData(1,0,buf,0) && !d.readData(1,0xFFFFFF,buf,4));
  auto create=[&](U pcb,U status,bool low=false) {
    frame({pcb,0x90,0x5A,0,0,3,0,0,0,0},{pcb,0x91,0});
    frame({U(pcb^1),0x90,0x45,0,0,0},{U(pcb^1),15,1,0x91,0});
    frame({pcb,0x90,0x6E,0,0,0},{pcb,64,U(low?0:1),0,0x91,0});
    if(!low) frame({U(pcb^1),0x90,0xCA,0,0,5,6,5,4,15,1,0},{U(pcb^1),0x91,status});
  };
  create(3,0,true);
  assert(!d.createTestApplication(aid) && d.lastError()==NfcLiteDesfire::Error::Capacity);
  create(2,14);
  assert(!d.createTestApplication(aid) && d.status()==0x910E);
  assert(!d.hasTestApplication() && !d.deleteTestApplication(proof));
  create(2,0xDE);
  assert(!d.createTestApplication(aid) && d.status()==0x91DE && !d.hasTestApplication());
  create(2,0);
  assert(d.createTestApplication(aid) && d.hasTestApplication());
  assert(!d.createTestFile(1,4) && !d.createTestApplication(aid));
  frame({2,0x90,0x5A,0,0,3,6,5,4,0},{2,0x91,0});
  assert(d.selectApplication(aid));
  frame({3,0x90,0xCD,0,0,7,1,0,0xEE,0xEE,4,0,0,0},{3,0x91,0});
  assert(d.createTestFile(1,4));
  const U data[]={9,8,7,6};
  frame({2,0x90,0x3D,0,0,11,1,0,0,0,4,0,0,9,8,7,6,0},{2,0x91,0});
  assert(d.writeTestData(1,0,data,4));
  frame({3,0x90,0xBD,0,0,7,1,0,0,0,4,0,0,0},{3,9,8,0x91,0xAF});
  frame({2,0x90,0xAF,0,0,0},{2,7,6,0x91,0});
  assert(d.readData(1,0,buf,4) && !memcmp(data,buf,4));
  frame({3,0x90,0x5A,0,0,3,1,2,3,0},{3,0x91,0});
  assert(d.selectApplication(ids) && !d.writeTestData(1,0,data,4));
  dev.uid=10;
  start();
  assert(!d.deleteTestApplication(proof) && d.hasTestApplication());
  dev.uid=1;
  start();
  auto authenticate=[&](U last) {
    frame({2,0x90,0x5A,0,0,3,6,5,4,0},{2,0x91,0});
    frame({3,0x90,0x0A,0,0,1,0,0},{3,8,7,6,5,4,3,2,1,0x91,0xAF});
    V tx={2,0x90,0xAF,0,0,16};
    tx.insert(tx.end(),16,7);
    tx.push_back(0);
    frame(tx,{2,1,1,1,1,1,1,1,last,0x91,0});
  };
  authenticate(0);
  assert(!d.deleteTestApplication(proof) && d.lastError()==NfcLiteDesfire::Error::Auth);
  assert(d.hasTestApplication() && dev.dep.empty());
  start();
  authenticate(1);
  frame({3,0x90,0xDA,0,0,3,6,5,4,0},{3,0x91,0});
  assert(d.deleteTestApplication(proof) && !d.hasTestApplication() && !d.deleteTestApplication(proof));
  NfcLiteDesfire::NdefInfo info;
  auto type4=[&](U hi) {
    frame({2,0x90,0xBD,0,0,7,1,0,0,0,15,0,0,0},
          {2,0,15,32,0,59,0,52,4,6,0xE1,4,30,0,0,0,0x91,0});
    frame({3,0x90,0xBD,0,0,7,2,0,0,0,2,0,0,0},{3,hi,5,0x91,0});
  };
  type4(0);
  assert(d.ndefInfo(info) && info.isoFile==0xE104 && info.size==7680 && info.length==5);
  type4(30);
  assert(!d.ndefInfo(info) && d.lastError()==NfcLiteDesfire::Error::Protocol);
  // Wrong block number poisons this session. No implicit replay.
  frame({2,0x90,0x6A,0,0,0},{3,0x91,0});
  assert(!d.listApplications(ids,6,count) && d.lastError()==NfcLiteDesfire::Error::Protocol);
  assert(!d.listApplications(ids,6,count) && d.lastError()==NfcLiteDesfire::Error::Inactive);
  start();
  frame({2,0x90,0x6A,0,0,0},{2,1,2,3,0x91,0});
  assert(!d.listApplications(ids,2,count) && d.lastError()==NfcLiteDesfire::Error::Capacity);
  start();
  frame({2,0x90,0x6A,0,0,0},{});
  assert(!d.listApplications(ids,6,count) && d.lastError()==NfcLiteDesfire::Error::Transport);
  assert(!dev.regs[0][0x2C]);
  start();
  assert(reader.inRelease() && !d.listApplications(ids,6,count));
  assert(d.lastError()==NfcLiteDesfire::Error::Inactive);
  frame({0xE0,0x50},{2,0x75});
  assert(!d.activate(c) && dev.dep.empty());
  frame({0xE0,0x50},{3,0x25,0xF1});
  assert(!d.activate(c) && dev.dep.empty());
  frame({0xE0,0x50},{3,0x25,0xA1});
  assert(d.activate(c));
  frame({2,0x90,0x6A,0,0,0},{2,0x91,0});
  assert(d.listApplications(ids,6,count) && !count && dev.depTicks.back()==1040);
  assert(!dev.regs[0][0x2C] && dev.dep.empty());
  puts("PASS DESFire / ISO-DEP / WTX / file I/O / temporary application guards");
}
void typeBTests() {
  Device dev;
  NfcLite n(dev);
  NfcLiteTypeB b(n);
  NfcLiteTypeB::Tag t;
  NfcLiteTypeB::Image image;
  NfcLiteTypeB::Block data={1,2,3,4},readback;
  assert(n.begin());
  dev.standardB=true;
  assert(b.request(t,false) && t.kind==NfcLiteTypeB::Kind::IsoB && t.atqb[4]==4);
  assert(!b.writeVerified(t,7,data) && !b.readImage(t,image));
  dev.standardB=false;
  dev.wrongEcho=true;
  assert(!b.poll(t) && n.lastError()==Error::Frame);
  dev.wrongEcho=false;
  dev.srMemory[20]=0xFE;
  assert(b.poll(t) && t.isSrt512() && t.uid[7]==1 && t.chipId==42);
  assert(b.readImage(t,image) && image.factoryBlank());
  assert(!b.setGain(8));
  dev.srCrc=2;
  assert(b.readBlock(t,7,readback) && b.readRetries()==2);
  dev.srCrc=3;
  assert(!b.readBlock(t,7,readback) && b.readRetries()==4 && n.lastRfError()==4);
  assert(dev.srCrc==0 && dev.writes==0);
  for(U address:V{5,6,16,255}) assert(!b.writeVerified(t,address,data));
  assert(!b.readBlock(t,16,readback));
  dev.srMemory[66]=0x7F;
  assert(!b.writeVerified(t,7,data) && n.lastError()==Error::Protected);
  assert(b.readImage(t,image) && image.locked(7) && !image.factoryBlank());
  dev.srMemory[66]=0xFF;
  dev.srUid[1]++;
  assert(!b.writeVerified(t,7,data) && n.lastError()==Error::WrongCard && !dev.writes);
  dev.srUid[1]--;
  dev.dropSrWrite=true;
  assert(!b.writeVerified(t,7,data) && n.lastError()==Error::Verify && dev.writes==1);
  dev.dropSrWrite=false;
  assert(b.writeVerified(t,7,data) && dev.writes==2);
  assert(b.readBlock(t,7,readback) && !memcmp(data,readback,4));
  assert(b.writeVerified(t,7,data) && dev.writes==2);
  assert(b.release() && !b.readImage(t,image));
  assert(b.selectSR(t));
  Card c;
  assert(n.poll(c) && c.isS50() && !b.writeVerified(t,7,data));
  assert(b.selectSR(t));
  dev.typeV=true;
  NfcLite::TagV v;
  assert(n.iso15693_Inventory(v) && !b.readImage(t,image));
  puts("PASS Type B / ATQB / SRT512 / protected blocks / verify / B to A and V");
}
#include "typeb_bench.inc"

void ntag424Tests() {
  Device dev;
  dev.firstUid=4;
  dev.levels=2;
  dev.fault=Device::BAD_SAK;
  NfcLite reader(dev);
  NfcLiteNtag424 tag(reader);
  assert(reader.begin());
  U pcb=2;
  auto step=[&](V tx,V rx,unsigned sw=0x9100) {
    tx.insert(tx.begin(),pcb);
    rx.insert(rx.begin(),pcb);
    rx.push_back(U(sw>>8)); rx.push_back(U(sw));
    dev.dep.push_back({tx,rx});
    pcb^=1;
  };
  auto start=[&](U option,U write) {
    pcb=2;
    dev.dep.push_back({{0xE0,0x50},{6,0x75,0x77,0x81,2,0x80}});
    step({0x90,0x60,0,0,0},{4,4,2,48,0,17,5},0x91AF);
    step({0x90,0xAF,0,0,0},{4,4,2,1,2,17,5},0x91AF);
    step({0x90,0xAF,0,0,0},{4,6,7,1,2,3,4,1,2,3,4,5,6,7});
    step({0,0xA4,4,0,7,0xD2,0x76,0,0,0x85,1,1,0},{},0x9000);
    step({0x90,0xF5,0,0,1,1,0},{0,0,0,0xE0,32,0,0});
    step({0x90,0xF5,0,0,1,2,0},{0,option,0,write,0,1,0});
    step({0x90,0xF5,0,0,1,3,0},{0,3,0x30,0x23,128,0,0});
    assert(tag.activate() && tag.info().fixedUid() && dev.dep.empty());
  };
  U uid[]={4,6,7,1,2,3,4},buf[256]={},sig[56]={};
  size_t length=0;
  start(0,0xEE);
  step({0x90,0x3C,0,0,1,0,0},V(56,0xBC),0x9190);
  assert(tag.readSignature(sig) && sig[55]==0xBC);
  assert(!tag.keyVersion(5,buf[0]));
  assert(!tag.readData(3,0,buf,1) && !tag.readSecure(0,buf,1));
  assert(!tag.readData(2,255,buf,2) && !tag.writeNdefBytes(uid,255,buf,2));
  assert(!tag.writeNdef(uid,buf,255));
  uid[1]^=1;
  assert(!tag.writeNdef(uid,buf,3));
  uid[1]^=1;
  step({0,0xA4,2,12,2,0xE1,4},{},0x9000);
  step({0,0xB0,0,254,2},{6,7},0x9000);
  assert(tag.readBinary(2,254,buf,2) && buf[1]==7);
  step({0x90,0xAD,0,0,7,2,0,0,0,2,0,0,0},{0,255});
  assert(!tag.readNdef(buf,256,length));
  step({0x90,0xAD,0,0,7,2,0,0,0,2,0,0,0},{0,2});
  step({0x90,0xAD,0,0,7,2,2,0,0,2,0,0,0},{6,7});
  assert(tag.readNdef(buf,2,length) && length==2 && buf[0]==6);
  auto write=[&](U off,V value) {
    U n=U(value.size());
    V cmd={0x90,0x8D,0,0,U(7+n),2,off,0,0,n,0,0};
    cmd.insert(cmd.end(),value.begin(),value.end());
    cmd.push_back(0);
    step(cmd,{});
  };
  write(0,{0,2,6,7});
  assert(tag.writeNdef(uid,buf,2));
  write(0,{0,0}); write(2,V(48,1)); write(50,{1}); write(0,{0,49});
  memset(buf,1,49);
  assert(tag.writeNdef(uid,buf,49));
  assert(tag.release() && !tag.writeNdef(uid,buf,3));
  start(0x40,0xEE);
  assert(tag.info().files[1].sdm() && !tag.readBinary(2,0,buf,2));
  assert(!tag.readNdef(buf,2,length) && !tag.writeNdef(uid,buf,3));
  assert(tag.release());
  start(0,0xEF);
  assert(!tag.writeNdef(uid,buf,3) && dev.dep.empty());
  assert(tag.release());
  puts("PASS NTAG 424 DNA / ISO SELECT / Read_Sig / NDEF / SDM / UID and permission gates");
}

#include "ntag21x.inc"
#include "ultralight_ev1.inc"
#include "ultralight_aes.inc"
#include "felica.inc"
#include "slix.inc"
#ifdef _WIN32
#include "felica_mac.inc"
#endif

int main() {
  ntag21xTests();
  ultralightEV1Tests();
  ultralightAESTests();
  felicaTests();
  slixTests();
#ifdef _WIN32
  felicaMacTests();
#endif
  ntag424Tests();
  typeb_bench_test::test();
  typeBTests();
  desfireTests();
  dnaTests();
  transports();
  classic();
  ndef();
  powerAndV();
}
