// ELECHOUSE NFC Lite with ESP32-S3 SuperMini. USB 115200 baud, module UART 9600 baud.
#include <NfcLiteDesfire.h>
#include <esp_random.h>
#include <esp_rom_crc.h>

NfcLiteUART transport(Serial1);
NfcLite reader(transport);
NfcLiteDesfire df(reader);
using DF=NfcLiteDesfire;
constexpr int RESET_PIN=5;
constexpr int IRQ_PIN=4;
void holdReset() {
  if (RESET_PIN<0) return;
  pinMode(RESET_PIN,OUTPUT_OPEN_DRAIN);
  digitalWrite(RESET_PIN,LOW);
  delay(15);
}
void releaseReset() {
  if (RESET_PIN>=0) {
    digitalWrite(RESET_PIN,HIGH);
    pinMode(RESET_PIN,INPUT);
  }
  delay(40);
  while (Serial1.available()) Serial1.read();
}
void setup() {
  holdReset();
  if (IRQ_PIN>=0) pinMode(IRQ_PIN,INPUT_PULLUP);
  Serial.begin(115200);
  Serial.setTimeout(3000);
  Serial1.begin(9600,SERIAL_8N1,13,10);
  delay(10);
  releaseReset();
  rgbLedWrite(48,0,0,0);
}
bool probe() {
  uint8_t a=0,b=0,p=255,s=0;
  bool ok=transport.read(0x37,a) && transport.read(0x37,b) && a==0x82 && b==a &&
          transport.read(0x3F,p) && p==0 && transport.read(0x1F,s) && s==0xEB;
  Serial.printf("UART=%d version=%02X/%02X page=%02X speed=%02X\n",ok,a,b,p,s);
  return ok;
}
void hexLine(const char *label,const uint8_t *data,size_t n) {
  Serial.print(label);
  for (size_t i=0;i<n;i++) Serial.printf("%02X",data[i]);
  Serial.println();
}
bool result(const char *name,bool ok) {
  Serial.printf("%s=%d sw=%04X df=%u reader=%s rf=%02X\n",name,ok,df.status(),
                (unsigned)df.lastError(),reader.errorName(),reader.lastRfError());
  return ok;
}
uint32_t u24(const uint8_t *p) {
  return p[0]|(uint32_t(p[1])<<8)|(uint32_t(p[2])<<16);
}

// Print metadata and optionally a checksum. Never print existing file contents.
bool inspectFiles(const uint8_t aid[3],bool full) {
  hexLine("APP=",aid,3);
  if (!result("select",df.selectApplication(aid))) return false;
  uint8_t files[32],info[32];
  size_t n=0,len=0;
  if (!result("files",df.listFiles(files,sizeof(files),n))) return false;
  hexLine("FILES=",files,n);
  bool cc=false;
  uint32_t dataSize=0;
  for (size_t i=0;i<n;i++) {
    if (!result("fileSettings",df.fileSettings(files[i],info,sizeof(info),len))) return false;
    Serial.printf("FILE=%02X ",files[i]);
    hexLine("settings=",info,len);
    if (len!=7 || info[0]>1 || info[1]!=0 || ((info[2]>>4)!=14 && (info[3]>>4)!=14))
      continue;
    uint32_t size=u24(info+4);
    if (files[i]==1 && size==15) cc=true;
    if (files[i]==2) dataSize=size;
    Serial.printf("SIZE=%lu\n",(unsigned long)size);
    if (!full) continue;
    uint8_t chunk[192];
    uint32_t crc=0;
    for (uint32_t pos=0;pos<size;) {
      size_t bytes=size-pos;
      if (bytes>sizeof(chunk)) bytes=sizeof(chunk);
      if (!df.readData(files[i],pos,chunk,bytes)) return result("readData",false);
      crc=esp_rom_crc32_le(crc,chunk,bytes);
      pos+=bytes;
    }
    Serial.printf("CRC32=%08lX\n",(unsigned long)crc);
  }
  if (cc && dataSize>=2) {
    DF::NdefInfo infoNdef;
    if (df.ndefInfo(infoNdef) && infoNdef.size==dataSize)
      Serial.printf("TYPE4=%04X capacity=%u NLEN=%u write=%02X\n",infoNdef.isoFile,
                    infoNdef.size-2,infoNdef.length,infoNdef.writeAccess);
    else if (df.lastError()!=DF::Error::Protocol && df.lastError()!=DF::Error::None)
      return result("ndefInfo",false);
  }
  return true;
}

bool testProof(const uint8_t challenge[8],uint8_t token[16],uint8_t expected[8]) {
  hexLine("CHALLENGE=",challenge,8);
  return Serial.readBytes(token,16)==16 && Serial.readBytes(expected,8)==8;
}

bool verifyFile(const uint8_t aid[3]) {
  if (!result("selectTest",df.selectApplication(aid)) ||
      !result("createFile",df.createTestFile(1,4))) return false;
  uint8_t sent[4],got[4],info[32];
  size_t len=0;
  const uint8_t expected[]={0,0,0xEE,0xEE,4,0,0};
  if (!result("testSettings",df.fileSettings(1,info,sizeof(info),len)) ||
      len!=sizeof(expected) || memcmp(info,expected,len)) return false;
  for (int i=0;i<3;i++) {
    esp_fill_random(sent,sizeof(sent));
    if (!result("write",df.writeTestData(1,0,sent,sizeof(sent))) ||
        !result("read",df.readData(1,0,got,sizeof(got)))) return false;
    hexLine("TX=",sent,sizeof(sent));
    hexLine("RX=",got,sizeof(got));
    if (memcmp(sent,got,sizeof(sent))) return false;
  }
  const uint8_t root[3]={};
  return df.selectApplication(root) && df.selectApplication(aid) &&
         df.readData(1,0,got,sizeof(got)) && !memcmp(sent,got,sizeof(sent));
}

bool testApp(const uint8_t uid[7],const uint8_t *ids,size_t count,uint32_t bytes) {
  if (df.hasTestApplication()) return false;
  if (bytes<DF::MinTestBytes) {
    Serial.println("SKIP=insufficient free memory");
    return false;
  }
  uint8_t aid[3];
  esp_fill_random(aid,3);
  aid[2]|=0x80;
  for (size_t i=0;i<count;i++) if (!memcmp(aid,ids+i*3,3)) return false;
  hexLine("TEST_AID=",aid,3);
  if (!result("createApp",df.createTestApplication(aid))) return false;
  bool verified=verifyFile(aid);
  Serial.printf("VERIFIED=%d\n",verified);
  // A failed file test still needs cleanup. Re-select the same card if RF was lost.
  if (df.lastError()==DF::Error::Transport || df.lastError()==DF::Error::Protocol ||
      df.lastError()==DF::Error::Capacity) {
    NfcLite::Card again={};
    if (!df.release() || !df.activate(again) || again.length!=7 || memcmp(uid,again.uid,7))
      return false;
  }
  if (!result("deleteApp",df.deleteTestApplication(testProof))) return false;
  uint8_t after[3*64];
  size_t n=0;
  uint32_t freeBytes=0;
  if (!df.listApplications(after,sizeof(after),n) || !df.freeMemory(freeBytes)) return false;
  bool restored=n==count && !memcmp(ids,after,n*3);
  Serial.printf("DIRECTORY_OK=%d\nFREE_AFTER=%lu\n",restored,(unsigned long)freeBytes);
  return verified && restored;
}

bool inspect(bool full,const uint8_t *target) {
  NfcLite::Card card={};
  bool active=df.activate(card);
  hexLine("UID=",card.uid,card.length);
  hexLine("ATQA=",card.atqa,2);
  Serial.printf("SAK=%02X\n",card.sak);
  if (!result("activate",active)) return false;
  hexLine("ATS=",df.ats(),df.atsLength());
  DF::Version v;
  if (!result("getVersion",df.getVersion(v))) return false;
  hexLine("HW=",v.hardware,7);
  hexLine("SW=",v.software,7);
  Serial.printf("DESFire=%d 8K=%d\n",v.isDesfire(),v.is8K());
  if (!v.isDesfire()) return false;
  uint32_t bytes=0;
  uint8_t settings=0,keys=0,version=0,ids[3*64];
  size_t count=0;
  if (!result("free",df.freeMemory(bytes))) return false;
  Serial.printf("FREE=%lu\n",(unsigned long)bytes);
  if (!result("settings",df.keySettings(settings,keys))) return false;
  Serial.printf("PICC=%02X%02X\n",settings,keys);
  if (!result("keyVersion",df.keyVersion(0,version))) return false;
  Serial.printf("KEY_VERSION=%02X\n",version);
  if (!result("apps",df.listApplications(ids,sizeof(ids),count))) return false;
  Serial.printf("COUNT=%u\n",(unsigned)count);
  hexLine("APPS=",ids,3*count);
  if (target) {
    if (!v.is8K() || card.length!=7 || memcmp(card.uid,target,7) ||
        memcmp(card.uid,v.production,7) || (settings&6)!=6) return false;
    return testApp(target,ids,count,bytes);
  }
  for (size_t i=0;i<count;i++) if (!inspectFiles(ids+3*i,full)) return false;
  return true;
}

void loop() {
  int cmd=Serial.read();
  if (cmd!='i' && cmd!='p' && cmd!='h' && cmd!='T' && cmd!='C') {delay(2); return;}
  rgbLedWrite(48,0,0,0);
  uint8_t confirm[11];
  if ((cmd=='T' || cmd=='C') && (Serial.readBytes(confirm,sizeof(confirm))!=sizeof(confirm) ||
                   memcmp(confirm,cmd=='T'?"EST:":"LR!:",4))) {
    Serial.println("DONE=0");
    return;
  }
  bool ok=probe();
  if (!ok && RESET_PIN>=0) { holdReset(); releaseReset(); ok=probe(); }
  if (ok && cmd!='p') {
    if (cmd=='C') {
      NfcLite::Card card={};
      ok=df.hasTestApplication() && reader.begin() && df.activate(card) &&
         card.length==7 && !memcmp(card.uid,confirm+4,7) &&
         result("deleteApp",df.deleteTestApplication(testProof));
    } else ok=reader.begin() && inspect(cmd=='h',cmd=='T'?confirm+4:nullptr);
    if (!df.release()) ok=false;
    if (df.hasTestApplication()) { Serial.println("CLEANUP_REQUIRED=1"); ok=false; }
    rgbLedWrite(48,0,ok?20:0,0);
  }
  Serial.printf("DONE=%d\n",ok);
}
