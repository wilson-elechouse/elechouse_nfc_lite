void ntag21xTests() {
  using T=NfcLiteNtag21x;
  T::Uid uid={4,6,7,1,2,3,4};
  for (U size:V{15,17,19}) {
    Device dev;
    dev.ntagSize=size;
    dev.firstUid=4;
    dev.levels=2;
    const U last=size==15 ? 39 : size==17 ? 129 : 225;
    const U cc=size==15 ? 18 : size==17 ? 62 : 109;
    dev.pages.resize(4*(last+6));
    V prefix={4,6,7,0x8D,1,2,3,4,4,0x48,0,0,0xE1,0x10,cc,0};
    if (size==15) prefix.insert(prefix.end(),{1,3,0xA0,12,52});
    prefix.insert(prefix.end(),{3,0,0xFE});
    std::copy(prefix.begin(),prefix.end(),dev.pages.begin());
    auto *tail=dev.pages.data()+4*(last+1);
    tail[3]=0xBD; tail[4]=4; tail[7]=255;
    NfcLite reader(dev);
    T tag(reader);
    assert(reader.begin() && tag.select());
    const T::Model &m=tag.model();
    assert(m.lastUser==last && m.pages()==last+6 && m.ccBytes()==cc*8);
    T::Access access;
    U buf[928]={},data[]={1,2,3,4},sig[32];
    assert(tag.readSignature(sig) && sig[31]==0xAB);
    uint32_t value=0;
    assert(tag.readCounter(value) && value==0x030201);
    dev.corruptCount=true;
    assert(!tag.readCounter(value) && reader.lastError()==Error::Frame);
    dev.cntNak=true;
    assert(!tag.readCounter(value) && reader.lastError()==Error::Nack);
    dev.cntNak=false;
    assert(tag.readAccess(access));
    for (int p=0;p<m.pages();++p) assert(access.locked(m,U(p))==(p<4 || p>last));
    access.header[10]=16; access.header[11]=128; access.tail[0]=1;
    assert(access.locked(m,4) && access.locked(m,15) && access.locked(m,16));
    assert(access.locked(m,17) && access.locked(m,18)==(size!=15));
    if (size==17) {
      access.tail[0]=0x80;
      assert(access.locked(m,128) && access.locked(m,129) && !access.locked(m,127));
    } else if (size==19) {
      access.tail[1]=0x20;
      assert(access.locked(m,224) && access.locked(m,225) && !access.locked(m,223));
    }
    assert(!tag.readPage(m.pages(),buf) && !tag.fastRead(1,m.pages(),buf,sizeof(buf)));
    assert(!tag.fastRead(0,15,buf,59) && !tag.fastRead(0,0,buf,1));
    assert(tag.fastRead(0,m.pages(),buf,sizeof(buf)));
    assert(!memcmp(buf,dev.pages.data(),dev.pages.size()));
    assert(tag.readPage(m.pages()-1,buf));
    for (int p=0;p<256;++p)
      if (p<4 || p>last) assert(!tag.writeVerified(uid,U(p),data));
    uid[0]++;
    assert(!tag.writeVerified(uid,last,data) && reader.lastError()==Error::WrongCard);
    uid[0]--;
    tail[0]=1;
    assert(!tag.update(uid,15,2,buf,8));
    tail[0]=0;
    for (U opt:V{0x40,0x80,0xC0}) {
      tail[4]=opt;
      assert(!tag.writeVerified(uid,last,data));
    }
    tail[4]=4; tail[8]=0x10;
    assert(!tag.writeVerified(uid,last,data));
    tail[8]=0; tail[7]=last;
    assert(!tag.writeVerified(uid,last,data) && dev.writes==0);
    T::Page pwd={1,2,3,4};
    const U wrong[]={0,0},pack[]={0x12,0x34};
    assert(!tag.authenticate(pwd,wrong) && !tag.readPage(4,buf));
    assert(tag.select() && tag.authenticate(pwd,pack));
    assert(tag.writeVerified(uid,last,data) && dev.writes==1);
    assert(tag.writeVerified(uid,last,data) && dev.writes==1);
    tail[7]=255;
    dev.lostAck=2;
    assert(!tag.writeVerified(uid,last-1,data) && dev.writes==2);
    assert(tag.select() && tag.readPage(last-1,buf) && !memcmp(data,buf,4));
    dev.failedWrite=3;
    assert(!tag.writeVerified(uid,last-2,data) && reader.lastError()==Error::Nack);
    assert(reader.mifareultralight_WritePage(last-2,data));
    assert(reader.mifareultralight_ReadPage(last-2,buf) && !memcmp(buf,data,4));
    U scratch[872];
    size_t n=0;
    assert(tag.readNdef(buf,sizeof(buf),n,scratch,sizeof(scratch)) && n==0);
    if (size==17 || size==19) {
      // Preserve all pages after the CC data area, including ordinary user memory.
      const size_t end=16+cc*8;
      const size_t maximum=cc*8-4;
      V outside(dev.pages.begin()+end,dev.pages.end());
      for (size_t len: {size_t(254),size_t(255),maximum}) {
        V msg(len,U(len));
        assert(tag.writeNdef(uid,msg.data(),msg.size(),scratch,sizeof(scratch)));
        assert(tag.readNdef(buf,sizeof(buf),n,scratch,sizeof(scratch)) && n==len);
        assert(!memcmp(buf,msg.data(),len) && dev.pages[16]==3);
        if (len<255) assert(dev.pages[17]==254 && dev.pages[16+2+len]==0xFE);
        else {
          assert(dev.pages[17]==255 && size_t(dev.pages[18])*256+dev.pages[19]==len);
          if (len<maximum) assert(dev.pages[16+4+len]==0xFE);
        }
        assert(std::equal(outside.begin(),outside.end(),dev.pages.begin()+end));
        const int writes=dev.writes;
        assert(!tag.writeNdef(uid,buf,maximum+1,scratch,sizeof(scratch)) && dev.writes==writes);
      }
      assert(tag.writeNdef(uid,nullptr,0,scratch,sizeof(scratch)));
    }
    const int start=size==15?21:16;
    dev.pages[start+2]=0x45;
    assert(tag.readNdef(buf,sizeof(buf),n,scratch,sizeof(scratch)) && n==0);
    assert(!tag.writeNdef(uid,data,4,scratch,sizeof(scratch)));
    assert(tag.writeNdef(uid,data,4,scratch,sizeof(scratch),true));
    assert(tag.readNdef(buf,sizeof(buf),n,scratch,sizeof(scratch)) && n==4 && !memcmp(buf,data,4));
    assert(!tag.readNdef(buf,3,n,scratch,sizeof(scratch)));
    V full(size_t(8*cc)-(size==15?7:4),0x55);
    assert(tag.writeNdef(uid,full.data(),full.size(),scratch,sizeof(scratch)));
    assert(tag.readNdef(buf,sizeof(buf),n,scratch,sizeof(scratch)) && n==full.size());
    assert(!memcmp(buf,full.data(),n) && !memcmp(dev.pages.data(),prefix.data(),start+1));
    assert(!tag.writeNdef(uid,buf,n+1,scratch,sizeof(scratch)));
    assert(tag.writeNdef(uid,nullptr,0,scratch,sizeof(scratch)));
    assert(reader.inRelease() && !tag.readPage(4,buf));
    dev.ntagSize=16;
    assert(!tag.select() && reader.lastError()==Error::WrongCard);
  }
  puts("PASS NTAG21x / READ / FAST_READ / locks / PACK / NAK / Type 2 short and extended TLV");
}
