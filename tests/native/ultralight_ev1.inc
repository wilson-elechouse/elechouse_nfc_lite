void ultralightEV1Tests() {
  using E=NfcLiteUltralightEV1;
  const E::Uid uid={4,6,7,1,2,3,4};
  for (U size: V{11,14}) for (U subtype: V{1,2}) {
    Device dev;
    dev.firstUid=4; dev.levels=2;
    dev.type2Product=3; dev.type2Subtype=subtype; dev.ntagSize=size;
    const U last=size==11 ? 15 : 35;
    const U cfg=size==11 ? 16 : 37;
    const size_t capacity=4*(last-3);
    dev.pages.resize(4*(cfg+4));
    const V header={4,6,7,0x8D,1,2,3,4,4,0x48,0,0,0,0,0,0};
    std::copy(header.begin(),header.end(),dev.pages.begin());
    auto *p=dev.pages.data();
    if (size==14) p[4*36+3]=0xBD;
    p[4*cfg+3]=255; p[4*cfg+5]=5;
    NfcLite reader(dev);
    NfcLiteNtag21x other(reader);
    E tag(reader);
    assert(reader.begin() && !other.select() && reader.lastError()==Error::WrongCard);
    assert(tag.select());
    const auto &m=tag.model();
    assert(m.ultralightEV1() && m.configPage()==cfg && m.pages()==cfg+4);
    assert(m.lastUser==last && m.userBytes()==capacity && m.ccBytes()==capacity);
    assert(m.version[3]==subtype && (std::string(m.name()).find("H")!=std::string::npos)==(subtype==2));
    uint32_t count=0;
    U flag=0,buf[164],scratch[128],data[]={8,7,6,5};
    U sig[32];
    assert(tag.readSignature(sig) && sig[31]==0xAB);
    U iid[16]={0x12},caps[4]={0x56,0,0,0x78},vctid=0;
    iid[15]=0x34;
    assert(tag.virtualCardSelect(iid,caps,vctid) && vctid==5);
    for (U i=0;i<3;++i) {
      assert(tag.readCounter(i,count) && count==0x030201);
      assert(tag.checkTearingEvent(i,flag) && flag==0xBD);
    }
    dev.tearingFlag=0;
    assert(tag.checkTearingEvent(1,flag) && flag==0);
    assert(!tag.readCounter(3,count) && !tag.checkTearingEvent(3,flag));
    dev.corruptCount=true;
    assert(!tag.readCounter(0,count) && reader.lastError()==Error::Frame);
    dev.corruptCount=false;
    assert(tag.fastRead(0,m.pages(),buf,sizeof(buf)) && !memcmp(buf,p,dev.pages.size()));
    E::Access a;
    assert(tag.readAccess(a) && a.auth0()==255 && !a.authLimit() && a.tail[9]==5);
    for (int i=0;i<256;++i) {
      assert(a.locked(m,U(i))==(i<4 || i>last));
      if (i<4 || i>last) assert(!tag.writeVerified(uid,U(i),data));
    }
    if (size==14) {
      for (int bit=0;bit<10;++bit) {
        p[144+bit/8]=U(1u<<(bit%8));
        assert(tag.readAccess(a));
        for (U j=16;j<=35;++j) assert(a.locked(m,j)==((j-16)/2==bit));
        assert(!tag.writeVerified(uid,U(16+bit*2),data));
        p[144+bit/8]=0;
      }
    }
    p[11]=128;
    assert(!tag.writeVerified(uid,15,data));
    p[11]=0;
    p[4*cfg+3]=last;
    assert(!tag.writeVerified(uid,last,data) && dev.writes==0);
    const E::Page pwd={1,2,3,4};
    const U pack[]={0x12,0x34};
    assert(tag.authenticate(pwd,pack) && tag.writeVerified(uid,last,data));
    p[4*cfg+3]=255;
    assert(reader.mifareultralight_ReadPage(last,buf) && !memcmp(buf,data,4));
    assert(reader.mifareultralight_WritePage(4,data));
    assert(!reader.mifareultralight_WritePage(3,data));
    assert(!memcmp(p,header.data(),16));
    size_t length=0;
    assert(!tag.readNdef(buf,sizeof(buf),length,scratch,sizeof(scratch)));
    assert(!tag.writeNdef(uid,data,4,scratch,sizeof(scratch)));
    p[12]=0xE1; p[13]=0x10; p[14]=U(capacity/8); p[15]=15;
    assert(!tag.writeVerified(uid,4,data));
    p[15]=0;
    V tlv={3,0,0xFE};
    if (size==14 && subtype==2) tlv.insert(tlv.begin(),{1,3,0x90,10,0x34});
    std::copy(tlv.begin(),tlv.end(),p+16);
    V original=dev.pages;
    V full(capacity-(tlv.size()-3)-2,0x55);
    assert(tag.writeNdef(uid,full.data(),full.size(),scratch,sizeof(scratch)));
    assert(tag.readNdef(buf,sizeof(buf),length,scratch,sizeof(scratch)));
    assert(length==full.size() && !memcmp(buf,full.data(),length));
    const int writes=dev.writes;
    assert(!tag.writeNdef(uid,buf,length+1,scratch,sizeof(scratch)) && writes==dev.writes);
    assert(tag.update(uid,4,last-3,original.data()+16,capacity,int16_t(tlv.size()-2)));
    assert(dev.pages==original);
    assert(reader.inRelease() && !tag.readCounter(1,count));
    dev.type2Product=4; dev.type2Subtype=2; dev.ntagSize=15;
    assert(!tag.select() && reader.lastError()==Error::WrongCard);
    dev.type2Product=3; dev.type2Subtype=3; dev.ntagSize=size;
    assert(!tag.select());
  }
  puts("PASS Ultralight EV1 / 11 and 21 / counters / tearing / OTP / locks / NDEF / restore");
}
