// Register-level NFC-F model with synthetic identifiers and user data.
void Device::typeF(const V &tx) {
  U *r=regs[0];
  assert(r[0x12]==r[0x13] && regs[1][16]==0x11 && !r[0x15] && r[0x11]==0x3D);
  assert(tx.size()==tx.at(0) && fMemory.size()==4096);
  auto id=fMemory.begin()+16*0x83;
  if(!tx[1]) {
    assert(tx.size()==6 && !tx[5] && (tx[4]==1 || tx[4]==2));
    fifo={20,1};
    fifo.insert(fifo.end(),id,id+16);
    if(tx[4]==2) fifo.insert(fifo.end(),{0,0x83});
    else if(tx[2]==255) fifo.insert(fifo.end(),{0x88,0xB4});
    else fifo.insert(fifo.end(),{tx[2],tx[3]});
    return;
  }
  assert(std::equal(id,id+8,tx.begin()+2) && tx[10]==1 && !tx[12]);
  fifo={12,U(tx[1]+1)};
  fifo.insert(fifo.end(),id,id+8);
  if(wrongEcho) fifo[2]^=1;
  fifo.insert(fifo.end(),{0,0});
  if(!fScript.empty()) {
    const auto &step=fScript.front();
    assert(tx==step.first);
    if(step.second.empty()) { r[4]=1; fifo.clear(); }
    else fifo=step.second;
    fScript.erase(fScript.begin());
    return;
  }
  U blocks=tx[13];
  if(tx[1]==6) {
    assert(tx[11]==11 && blocks>0 && blocks<=3 && tx.size()==14u+2u*blocks);
    fifo[0]=U(13+blocks*16);
    fifo.push_back(fault==BAD_READ ? 0 : blocks);
    for(int i=0;i<blocks;i++) {
      assert(tx[14+2*i]==0x80);
      auto start=fMemory.begin()+16*tx[15+2*i];
      fifo.insert(fifo.end(),start,start+16);
    }
  } else {
    assert(tx[1]==8 && tx[11]==9 && blocks==1 && tx[14]==0x80 && tx.size()==32 && tx[15]<14);
    if(++writes==failedWrite) { fifo[10]=1; fifo[11]=0xA2; return; }
    std::copy(tx.begin()+16,tx.end(),fMemory.begin()+tx[15]*16);
    ++fMemory[0x90*16];
    if(fWarning) { fifo[10]=0xFF; fifo[11]=0x71; }
    if(writes==lostAck) { fifo.clear(); r[4]=1; }
  }
}

void felicaTests() {
  using F=NfcLiteFelicaLiteS;
  Device dev;
  dev.fMemory.resize(4096);
  auto mem=dev.fMemory.data();
  mem[0x83*16]=4;
  mem[0x83*16+9]=0xF1;
  mem[0x85*16]=0x88;
  mem[0x85*16+1]=0xB4;
  U *mc=mem+0x88*16;
  mc[0]=mc[1]=mc[2]=255;
  mc[3]=1;
  mem[0]=0x10; mem[1]=4; mem[2]=1; mem[4]=13; mem[10]=1; mem[15]=35;
  NfcLite reader(dev);
  F tag(reader);
  F::Block block={21};
  F::Image original,check;
  assert(reader.begin() && !tag.poll(0x1234));
  assert(tag.poll(0xFFFF) && tag.card().systemCode==0x88B4);
  uint16_t perf=0;
  assert(tag.performance(perf) && perf==0x83);
  assert(tag.snapshot(original) && tag.snapshot(check,true) && !memcmp(&original,&check,400));
  assert(original.writable(13) && !original.writable(14) && original.counter()==0);
  size_t length=1,cap=0;
  assert(original.ndef(length,cap) && !length && cap==208);
  assert(tag.readNdef(nullptr,0,length) && !length);
  assert(!tag.readBlock(0x86,block) && !tag.writeVerified(original.idm,14,block));
  F::Idm wrong={1};
  assert(!tag.writeVerified(wrong,13,block) && reader.lastError()==Error::WrongCard);
  dev.wrongEcho=true;
  assert(!tag.readBlock(0,block) && reader.lastError()==Error::WrongCard);
  dev.wrongEcho=false;
  dev.fault=Device::BAD_READ;
  assert(!tag.readBlock(0,block) && reader.lastError()==Error::Frame);
  dev.fault=Device::OK;
  U buf[209]={};
  memset(buf,0xAB,sizeof(buf));
  assert(!tag.writeNdef(original.idm,buf,209));
  for(int i:{6,8,10}) {
    mc[i+1]=32;
    assert(!tag.writeNdef(original.idm,buf,208) && reader.lastError()==Error::Protected);
    mc[i+1]=0;
  }
  mc[0]=254;
  assert(!tag.writeNdef(original.idm,buf,208) && !dev.writes);
  mc[0]=255;
  dev.fWarning=true;
  assert(tag.writeNdef(original.idm,buf,208) && dev.writes==15 && mem[9]==0);
  assert(!tag.readNdef(buf,207,length) && !length);
  memset(buf,0,sizeof(buf));
  assert(tag.readNdef(buf,208,length) && length==208 && buf[0]==0xAB && buf[207]==0xAB);
  assert(tag.writeNdef(original.idm,buf,208) && dev.writes==15);
  const U *restore=reinterpret_cast<const U*>(original.user);
  assert(!tag.update(original,restore,224,true) && reader.lastError()==Error::Verify);
  assert(tag.snapshot(check) && check.counter()==15);
  assert(tag.update(check,restore,224,true) && dev.writes==30 && !memcmp(mem,restore,224));
  dev.fWarning=false;
  dev.failedWrite=31;
  assert(!tag.writeVerified(original.idm,13,block) && tag.status()==0x01A2 && !mem[208]);
  dev.lostAck=33;
  assert(!tag.writeNdef(original.idm,buf,50) && dev.writes==33 && mem[9]==15);
  assert(!tag.readNdef(buf,208,length) && !tag.writeNdef(original.idm,buf,10));
  assert(tag.snapshot(check) && tag.update(check,restore,224,true));
  assert(dev.writes==35 && !memcmp(mem,restore,224));
  assert(tag.poll(0x12FC,F::Rate::K424) && dev.regs[0][0x12]==0xA1);
  assert(tag.writeVerified(original.idm,13,block) && mem[208]==21 && dev.writes==36);
  assert(tag.writeVerified(original.idm,13,block) && dev.writes==36);
  assert(tag.release() && !tag.readBlock(1,block));
  mem[0x83*16+9]=0xF0;
  assert(!tag.poll() && reader.lastError()==Error::WrongCard);
  Card card;
  assert(reader.poll(card) && !tag.readBlock(1,block));
  puts("PASS FeliCa Lite-S / NFC-F rates / block checks / Type 3 NDEF / interrupted restore");
}
